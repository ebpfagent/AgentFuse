package wallet

import (
	"encoding/json"
	"errors"
	"fmt"

	bolt "go.etcd.io/bbolt"
)

const (
	liabilityInFlight = "in_flight"
	liabilityUnknown  = "unknown"
)

var (
	liabilityPending    = []byte("liability-pending-v1")
	errUnknownLimit     = errors.New("unknown_liability_limit")
	errUnknownUncovered = errors.New("unknown_liability_uncovered")
	errUnknownPending   = errors.New("unknown_liability_pending")
)

// LiabilityStatus separates owned reservations from interrupted/crash exposure.
// The compatibility unsettled_micros counter is their sum.
type LiabilityStatus struct {
	Version        int   `json:"version"`
	InFlightCount  int64 `json:"in_flight_count"`
	InFlightMicros int64 `json:"in_flight_micros"`
	UnknownCount   int64 `json:"unknown_count"`
	UnknownMicros  int64 `json:"unknown_micros"`
	UncoveredCount int64 `json:"uncovered_count"`
}

func isLiabilityGate(err error) bool {
	return errors.Is(err, errUnknownLimit) || errors.Is(err, errUnknownUncovered) || errors.Is(err, errUnknownPending)
}

func (c ReservationOptions) controlsUnknown() bool {
	return c.BlockUncovered || c.MaxUnknownAttempts > 0 || c.MaxUnknownMicros > 0
}

func (c ReservationOptions) liabilityGate(s *LiabilityStatus) error {
	if s == nil {
		return nil
	}
	if c.BlockUncovered && s.UncoveredCount > 0 {
		return errUnknownUncovered
	}
	if c.MaxUnknownAttempts > 0 && s.UnknownCount >= c.MaxUnknownAttempts ||
		c.MaxUnknownMicros > 0 && s.UnknownMicros >= c.MaxUnknownMicros {
		return errUnknownLimit
	}
	return nil
}

func (s *LiabilityStatus) validate(unsettled int64) error {
	if s == nil {
		return nil // legacy read-only view, or a non-gateway ledger
	}
	if s.Version != 1 || s.InFlightCount < 0 || s.UnknownCount < 0 || s.UncoveredCount < 0 ||
		s.UncoveredCount > s.UnknownCount || s.InFlightMicros < 0 || s.UnknownMicros < 0 ||
		s.InFlightMicros > unsettled || s.UnknownMicros != unsettled-s.InFlightMicros {
		return errors.New("gateway liability counters are invalid; restore a verified ledger copy")
	}
	return nil
}

func (s *LiabilityStatus) add(a attempt, direction int64) {
	switch a.Liability {
	case liabilityInFlight:
		s.InFlightCount += direction
		s.InFlightMicros += direction * a.Amount
	case liabilityUnknown:
		s.UnknownCount += direction
		s.UnknownMicros += direction * a.Amount
		if uncoveredLiability(a.Amount, a.Ceiling, a.Runtime) {
			s.UncoveredCount += direction
		}
	}
}

func uncoveredLiability(amount, ceiling int64, report *RuntimeReport) bool {
	if ceiling == 0 || amount < ceiling {
		return true
	}
	// A hold that reaches the configured ceiling only covers the risk while
	// the observed stream remains consistent with that bound.
	return report != nil && (report.EstimatedCost > ceiling || report.Reason == "provider_usage_bound_violated")
}

func changeLiability(tx *bolt.Tx, t *totals, id string, before, after attempt) error {
	if t.Liability == nil {
		return nil
	}
	t.Liability.add(before, -1)
	t.Liability.add(after, 1)
	b := tx.Bucket(liabilityPending)
	if b == nil {
		return errors.New("gateway pending liability index is missing")
	}
	if after.Liability == liabilityInFlight {
		if before.Liability == liabilityInFlight {
			return nil
		}
		return b.Put([]byte(id), []byte{1})
	}
	if before.Liability == liabilityInFlight {
		return b.Delete([]byte(id))
	}
	return nil
}

func (l *Ledger) initializeLiability(tx *bolt.Tx, t totals) error {
	if t.Mode != "gateway" {
		return nil
	}
	b := tx.Bucket(attempts)
	meta := tx.Bucket(metadata)
	if t.Liability == nil {
		_, err := tx.CreateBucket(liabilityPending)
		if err != nil {
			return fmt.Errorf("cannot initialize legacy gateway liabilities: %w", err)
		}
		t.Liability = &LiabilityStatus{Version: 1}
		cursor := b.Cursor()
		for k, raw := cursor.First(); k != nil; k, raw = cursor.Next() {
			var a attempt
			if err := json.Unmarshal(raw, &a); err != nil {
				return fmt.Errorf("invalid legacy attempt %q: %w", k, err)
			}
			switch a.State {
			case "settled", "observed", "reconciled":
				if a.Liability != "" || a.Amount < 0 {
					return fmt.Errorf("invalid legacy finalized attempt %q", k)
				}
			case "reserved":
				if a.Liability != "" || a.Amount <= 0 || a.Amount > t.Unsettled-t.Liability.UnknownMicros {
					return fmt.Errorf("invalid legacy reservation %q", k)
				}
				if a.Runtime != nil && a.Runtime.ReservationCeiling > 0 {
					a.Ceiling = a.Runtime.ReservationCeiling
				}
				a.Liability = liabilityUnknown
				a.LiabilityReason = "legacy_reservation_without_owner"
				t.Liability.add(a, 1)
				if err := putJSON(b, k, a); err != nil {
					return err
				}
			default:
				return fmt.Errorf("cannot migrate unrecognized attempt state %q", a.State)
			}
		}
	} else {
		pending := tx.Bucket(liabilityPending)
		if pending == nil {
			return errors.New("gateway pending liability index is missing")
		}
		// Exclusive open means every old in-flight owner is gone. Walk only
		// outstanding owners, never the entire settled history on each start.
		for {
			id, _ := pending.Cursor().First()
			if id == nil {
				break
			}
			id = append([]byte(nil), id...)
			a, err := readAttempt(b, string(id))
			if err != nil || a.State != "reserved" || a.Liability != liabilityInFlight || a.Amount <= 0 {
				return fmt.Errorf("invalid pending gateway reservation %q: %v", id, err)
			}
			if err := l.markUnknown(tx, &t, string(id), a, 0, "owner_lost_on_restart", a.Runtime); err != nil {
				return err
			}
		}
		if t.Liability.InFlightCount != 0 || t.Liability.InFlightMicros != 0 {
			return errors.New("gateway pending liability index and counters disagree")
		}
	}
	if err := t.Liability.validate(t.Unsettled); err != nil {
		return err
	}
	return putJSON(meta, totalsKey, t)
}

func (l *Ledger) markUnknown(tx *bolt.Tx, t *totals, id string, a attempt, observed int64, reason string, evidence *RuntimeReport) error {
	after := a
	after.Amount = max(a.Amount, observed)
	if a.RetainBound && a.Ceiling > after.Amount {
		// The observed amount has already happened. Only the optional lift
		// to the configured ceiling is subject to budget availability.
		delta := a.Ceiling - a.Amount
		available, err := l.reservationAvailable(tx, t, a)
		if err != nil {
			return err
		}
		if delta <= available {
			after.Amount = a.Ceiling
		}
	}
	delta := after.Amount - a.Amount
	balance, err := t.usageTotals.apply(0, delta)
	if err != nil {
		return err
	}
	if delta != 0 {
		if err := l.adjustBudgets(tx.Bucket(budgetBucket), a, 0, delta); err != nil {
			return err
		}
		after.Revision++
	}
	t.usageTotals = balance
	after.Runtime = evidence
	after.Liability, after.LiabilityReason = liabilityUnknown, reason
	if err := changeLiability(tx, t, id, a, after); err != nil {
		return err
	}
	return putJSON(tx.Bucket(attempts), []byte(id), after)
}

func (l *Ledger) reservationAvailable(tx *bolt.Tx, t *totals, a attempt) (int64, error) {
	available := l.cfg.Limit - t.Spent - t.Unsettled
	limits := l.limits(a)
	if today := l.day(l.now()); today != "" && today != a.Day {
		limits = append(limits, budgetLimit{"day/" + today, l.cfg.DailyLimit})
	}
	for _, limit := range limits {
		s, err := limitStatus(tx.Bucket(budgetBucket), limit, t.Unsettled)
		if err != nil {
			return 0, err
		}
		available = min(available, s.Available)
	}
	return max(0, available), nil
}
