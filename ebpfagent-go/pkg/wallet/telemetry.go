package wallet

import (
	"encoding/json"
	"errors"
	"math"
	"time"

	bolt "go.etcd.io/bbolt"
)

var sources = []byte("sources-v2")

type sourceCursor struct {
	Instance  string    `json:"source_instance"`
	Sequence  uint64    `json:"highest_sequence"`
	Gaps      uint64    `json:"observed_missing_sequences"`
	Reordered uint64    `json:"out_of_order_events"`
	LastSeen  time.Time `json:"last_seen"`
}

func (l *Ledger) accept(e usageEvent) error {
	if (e.Version != 1 && e.Version != 2) || e.Type != "priced_usage" || e.Scope != l.cfg.Scope ||
		e.Currency != l.cfg.Currency || !validID(e.ID) || e.Amount == nil || *e.Amount < 0 ||
		e.OccurredAt.After(l.now().Add(5*time.Minute)) {
		return errors.New("invalid usage version, identity, currency, timestamp or amount")
	}
	if e.Version == 1 && (e.Source != "" || e.Sequence != 0 || e.Request != "") {
		return errors.New("source sequence and request identity require schema v2")
	}
	if e.Version == 2 && (!validID(e.Source) || e.Sequence == 0 || e.OccurredAt.IsZero() ||
		e.Request != "" && !validID(e.Request)) {
		return errors.New("usage v2 requires a source instance, sequence and occurrence timestamp")
	}
	return l.observe(e)
}

func (l *Ledger) updateSource(tx *bolt.Tx, e usageEvent) error {
	if e.Version != 2 {
		return nil
	}
	b, err := tx.CreateBucketIfNotExists(sources)
	if err != nil {
		return err
	}
	key := []byte(e.Source)
	cursor := sourceCursor{Instance: e.Source}
	if raw := b.Get(key); raw != nil {
		if err := json.Unmarshal(raw, &cursor); err != nil {
			return err
		}
	} else if b.Stats().KeyN >= 128 {
		return errors.New("usage source capacity exhausted")
	}
	if e.Sequence > cursor.Sequence {
		missing := e.Sequence - cursor.Sequence - 1
		cursor.Gaps += min(missing, math.MaxUint64-cursor.Gaps)
		cursor.Sequence = e.Sequence
	} else if cursor.Reordered < math.MaxUint64 {
		cursor.Reordered++
	}
	cursor.LastSeen = l.now().UTC()
	return putJSON(b, key, cursor)
}

func readSources(tx *bolt.Tx) ([]sourceCursor, error) {
	b := tx.Bucket(sources)
	if b == nil {
		return nil, nil
	}
	health := make([]sourceCursor, 0)
	err := b.ForEach(func(_, raw []byte) error {
		var cursor sourceCursor
		if err := json.Unmarshal(raw, &cursor); err != nil {
			return err
		}
		health = append(health, cursor)
		return nil
	})
	return health, err
}
