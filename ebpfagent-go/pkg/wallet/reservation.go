package wallet

import (
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Increase to an absolute target, never a replayable additive amount. All budget
// dimensions and the audit record commit in the same transaction.
func (l *Ledger) extendReservation(id string, required, target int64) (int64, error) {
	var reserved int64
	err := l.update(func(t *totals, tx *bolt.Tx) error {
		if t.Pause != nil {
			return errGatewayPaused
		}
		records := tx.Bucket(attempts)
		a, err := readAttempt(records, id)
		if err != nil {
			return err
		}
		if a.State != "reserved" || required < 0 || target < required {
			return errors.New("invalid reservation extension")
		}
		reserved = a.Amount
		if target <= a.Amount {
			return nil
		}
		if a.Liability == liabilityUnknown {
			return errUnknownPending
		}
		if gate := l.cfg.Reservation.liabilityGate(t.Liability); gate != nil {
			// An already-funded event can still be forwarded. It may not
			// acquire additional budget while the admission gate is closed.
			if required <= a.Amount {
				return nil
			}
			return gate
		}
		available, err := l.reservationAvailable(tx, t, a)
		if err != nil {
			return err
		}
		if required-a.Amount > available {
			return errBudget
		}
		delta := min(target-a.Amount, max(0, available))
		if delta == 0 {
			return nil
		}
		balance, err := t.usageTotals.apply(0, delta)
		if err != nil {
			return err
		}
		if err := l.adjustBudgets(tx.Bucket(budgetBucket), a, 0, delta); err != nil {
			return err
		}
		before := a
		a.Amount += delta
		a.Revision++
		t.usageTotals = balance
		if err := changeLiability(tx, t, id, before, a); err != nil {
			return err
		}
		reserved = a.Amount
		if err := putJSON(records, []byte(id), a); err != nil {
			return err
		}
		return putJSON(tx.Bucket(audit), []byte(fmt.Sprintf("topup/%s/%d", id, a.Revision)), struct {
			Before int64     `json:"before_micros"`
			After  int64     `json:"after_micros"`
			At     time.Time `json:"at"`
		}{before.Amount, a.Amount, l.now().UTC()})
	})
	return reserved, err
}

// Called with manager.mu held; no network operations occur inside this lock.
func (r *runningRequest) refillLocked() error {
	if !r.incremental || r.reserved >= r.ceiling {
		return nil
	}
	used := r.report.EstimatedTokens
	step := r.manager.ledger.cfg.Reservation.StepTokens
	if used+max(1, step/4) < r.reservedTokens && r.report.EstimatedCost <= r.reserved {
		return nil
	}
	required := max(r.price.reserveCost(min(used, r.output)), r.report.EstimatedCost)
	if required > r.ceiling {
		return errBudget
	}
	// Keep the cancellation margin inside the full ceiling. Existing funds
	// can cover this event even when the global unknown gate blocks growth.
	required = min(r.ceiling, required+r.margin)
	target := max(required, min(r.ceiling, r.price.reserveCost(min(r.output, used+step))+r.margin))
	if r.manager.pendingLiabilities != 0 && r.manager.ledger.cfg.Reservation.controlsUnknown() {
		if required > r.reserved {
			return errUnknownPending
		}
		return nil
	}
	previous := r.reserved
	amount, err := r.manager.ledger.extendReservation(r.report.ID, required, target)
	if err != nil {
		return err
	}
	r.reserved = amount
	if amount > previous {
		r.report.TopUps++
	}
	r.report.Reserved = amount
	// Convert rounded currency back to a conservative count of covered tokens.
	lo, hi := int64(0), r.output
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		if r.price.reserveCost(mid) <= amount {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	r.reservedTokens = lo
	return nil
}
