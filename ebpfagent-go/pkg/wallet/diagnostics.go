package wallet

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"

	bolt "go.etcd.io/bbolt"
)

type BucketStatistics struct {
	Records       int64 `json:"records"`
	KeyValueBytes int64 `json:"key_value_bytes"`
}

type LedgerStatistics struct {
	FileBytes            int64                       `json:"file_bytes"`
	AllocatedBytes       int64                       `json:"allocated_bytes"`
	PageSize             int                         `json:"page_size"`
	FreePages            int                         `json:"free_pages"`
	PendingFreePages     int                         `json:"pending_free_pages"`
	OpenReadTransactions int                         `json:"open_read_transactions"`
	Buckets              map[string]BucketStatistics `json:"buckets,omitempty"`
	LogicalSHA256        string                      `json:"logical_sha256,omitempty"`
	Spent                int64                       `json:"recomputed_spent_micros,omitempty"`
	Unsettled            int64                       `json:"recomputed_unsettled_micros,omitempty"`
}

// Statistics samples file and allocator counters. The optional audit scans the
// logical records in a consistent read transaction and verifies financial totals.
func (l *Ledger) Statistics(audit bool) (LedgerStatistics, error) {
	var s LedgerStatistics
	file, err := os.Stat(l.cfg.Ledger)
	if err != nil {
		return s, err
	}
	db := l.db.Stats()
	s.FileBytes = file.Size()
	s.PageSize = l.db.Info().PageSize
	s.FreePages, s.PendingFreePages, s.OpenReadTransactions = db.FreePageN, db.PendingPageN, db.OpenTxN
	err = l.db.View(func(tx *bolt.Tx) error {
		s.AllocatedBytes = tx.Size()
		if !audit {
			return nil
		}
		return l.auditRecords(tx, &s)
	})
	return s, err
}

func (l *Ledger) auditRecords(tx *bolt.Tx, s *LedgerStatistics) error {
	t, err := l.readTotals(tx)
	if err != nil {
		return err
	}
	scoped := map[string]usageTotals{}
	var global usageTotals
	var pendingCount, unknownCount, uncoveredCount, pendingAmount, unknownAmount int64
	digest := sha256.New()
	s.Buckets = map[string]BucketStatistics{}
	err = tx.ForEach(func(name []byte, b *bolt.Bucket) error {
		key := string(name)
		if err := summarizeBucket(b, digest, name, key, s.Buckets); err != nil {
			return err
		}
		if key != string(attempts) {
			return nil
		}
		return b.ForEach(func(id, raw []byte) error {
			var a struct {
				Amount  int64          `json:"amount_micros"`
				State   string         `json:"state"`
				Day     string         `json:"budget_day"`
				Session string         `json:"session"`
				Project string         `json:"project"`
				Class   string         `json:"liability_state"`
				Ceiling int64          `json:"reservation_ceiling_micros"`
				Runtime *RuntimeReport `json:"runtime"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return err
			}
			if a.Amount < 0 {
				return errors.New("negative attempt balance")
			}
			spent, held := a.Amount, int64(0)
			switch a.State {
			case "reserved":
				spent, held = 0, a.Amount
				switch a.Class {
				case "in_flight":
					pendingCount++
					pendingAmount += a.Amount
					index := tx.Bucket([]byte("liability-pending-v1"))
					if index == nil || index.Get(id) == nil {
						return errors.New("missing pending attempt index")
					}
				case "unknown":
					unknownCount++
					unknownAmount += a.Amount
					if a.Ceiling == 0 || a.Amount < a.Ceiling || a.Runtime != nil &&
						(a.Runtime.EstimatedCost > a.Ceiling || a.Runtime.Reason == "provider_usage_bound_violated") {
						uncoveredCount++
					}
				case "":
				default:
					return errors.New("unrecognized liability class")
				}
			case "settled", "reconciled", "observed":
				if a.Class != "" {
					return errors.New("finalized attempt has unresolved liability")
				}
			default:
				return fmt.Errorf("unrecognized history state %q", a.State)
			}
			global, err = global.apply(spent, held)
			if err != nil {
				return err
			}
			if a.Project != "" {
				for _, key := range []string{"project/" + a.Project, "session/" + a.Session} {
					scoped[key], err = scoped[key].apply(spent, held)
					if err != nil {
						return err
					}
				}
			}
			if a.Day != "" {
				key := "day/" + a.Day
				scoped[key], err = scoped[key].apply(spent, 0)
			}
			return err
		})
	})
	if err != nil {
		return err
	}
	if global != t.usageTotals {
		return fmt.Errorf("global attempt totals disagree with recorded balance: attempts=%+v balance=%+v", global, t.usageTotals)
	}
	var extra struct {
		Liability *struct {
			InFlightCount  int64 `json:"in_flight_count"`
			InFlightMicros int64 `json:"in_flight_micros"`
			UnknownCount   int64 `json:"unknown_count"`
			UnknownMicros  int64 `json:"unknown_micros"`
			UncoveredCount int64 `json:"uncovered_count"`
		} `json:"liability"`
	}
	if err = json.Unmarshal(tx.Bucket(metadata).Get(totalsKey), &extra); err != nil {
		return err
	}
	if v := extra.Liability; v != nil {
		if held := s.Buckets["liability-pending-v1"].Records; held != pendingCount || v.InFlightCount != pendingCount ||
			v.InFlightMicros != pendingAmount || v.UnknownCount != unknownCount || v.UnknownMicros != unknownAmount ||
			v.UncoveredCount != uncoveredCount || global.Unsettled != pendingAmount+unknownAmount {
			return errors.New("liability audit disagrees with attempt records or pending index")
		}
	}
	b := tx.Bucket(budgetBucket)
	if b == nil {
		return errors.New("budget counters missing")
	}
	if err := b.ForEach(func(k, _ []byte) error {
		key := string(k)
		actual, err := readUsage(b, key)
		if err != nil {
			return err
		}
		if actual != scoped[key] {
			return fmt.Errorf("scope %q counters disagree with attempts", key)
		}
		delete(scoped, key)
		return nil
	}); err != nil {
		return err
	}
	for key, v := range scoped {
		if v != (usageTotals{}) {
			return fmt.Errorf("scope %q counter missing", key)
		}
	}
	s.LogicalSHA256 = hex.EncodeToString(digest.Sum(nil))
	s.Spent, s.Unsettled = global.Spent, global.Unsettled
	return nil
}

func summarizeBucket(b *bolt.Bucket, digest hash.Hash, name []byte, path string, stats map[string]BucketStatistics) error {
	digest.Write([]byte{1})
	digestPart(digest, name)
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], b.Sequence())
	digest.Write(size[:])
	var s BucketStatistics
	err := b.ForEach(func(k, v []byte) error {
		if nested := b.Bucket(k); nested != nil {
			return summarizeBucket(nested, digest, k, path+"/"+string(k), stats)
		}
		digest.Write([]byte{2})
		digestPart(digest, k)
		digestPart(digest, v)
		s.Records++
		s.KeyValueBytes += int64(len(k) + len(v))
		return nil
	})
	digest.Write([]byte{3})
	stats[path] = s
	return err
}

func digestPart(digest hash.Hash, b []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(b)))
	digest.Write(size[:])
	digest.Write(b)
}

// WriteSnapshot streams a consistent bbolt read transaction for an independently
// opened audit copy. Expose this only through a trusted maintenance surface.
func (l *Ledger) WriteSnapshot(w io.Writer) error {
	return l.db.View(func(tx *bolt.Tx) error {
		_, err := tx.WriteTo(w)
		return err
	})
}
