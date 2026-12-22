package wallet

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

var runtimePauses = []byte("runtime-pauses-v1")

type RuntimePause struct {
	Automatic        bool      `json:"automatic,omitempty"`
	AwaitingEvidence bool      `json:"awaiting_evidence,omitempty"`
	Tries            int       `json:"recovery_attempts,omitempty"`
	ID               string    `json:"pause_id"`
	Revision         uint64    `json:"revision"`
	State            string    `json:"state"`
	ProbeAttempt     string    `json:"probe_attempt,omitempty"`
	Expires          time.Time `json:"expires_at,omitempty"`
	Reference        string    `json:"reference,omitempty"`
	Scope            string    `json:"scope"`
	Attempt          string    `json:"attempt_id"`
	Reason           string    `json:"reason"`
	At               time.Time `json:"at"`
}

type RuntimeReport struct {
	CachedInput        int64         `json:"cached_input_tokens,omitempty"`
	Reserved           int64         `json:"reserved_micros"`
	ReservationCeiling int64         `json:"reservation_ceiling_micros"`
	TopUps             int           `json:"topups"`
	Probe              bool          `json:"probe"`
	WindowCost         int64         `json:"window_cost_micros"`
	BurnRate           int64         `json:"burn_micros_per_second"`
	RepeatCount        int           `json:"repeat_count"`
	ID                 string        `json:"attempt_id"`
	Session            string        `json:"session,omitempty"`
	Project            string        `json:"project,omitempty"`
	Started            time.Time     `json:"started_at"`
	Finished           time.Time     `json:"finished_at,omitempty"`
	Cancelled          time.Time     `json:"cancelled_at,omitempty"`
	Reason             string        `json:"reason,omitempty"`
	EstimatedTokens    int64         `json:"estimated_output_tokens"`
	EstimatedCost      int64         `json:"estimated_cost_micros"`
	ReportedOutput     int64         `json:"reported_output_tokens"`
	ReportedInput      int64         `json:"reported_input_tokens"`
	TextBytes          int64         `json:"output_text_bytes"`
	StreamBytes        int64         `json:"stream_bytes"`
	Settled            bool          `json:"settled"`
	Limits             RuntimeLimits `json:"limits"`
}

func (l *Ledger) RuntimePauses() ([]RuntimePause, error) {
	result := make([]RuntimePause, 0)
	err := l.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(runtimePauses)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, raw []byte) error {
			var p RuntimePause
			if err := json.Unmarshal(raw, &p); err != nil {
				return err
			}
			result = append(result, p)
			return nil
		})
	})
	return result, err
}

func (l *Ledger) pauseRuntime(p RuntimePause) error {
	return l.db.Update(func(tx *bolt.Tx) error { return writePause(tx, p) })
}

func (l *Ledger) saveRuntime(r RuntimeReport) error {
	return l.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(attempts)
		a, err := readAttempt(b, r.ID)
		if err != nil {
			return err
		}
		if a.State == "reserved" {
			t, err := l.readTotals(tx)
			if err != nil {
				return err
			}
			if err := l.markUnknown(tx, &t, r.ID, a, r.EstimatedCost, r.Reason, &r); err != nil {
				return err
			}
			return putJSON(tx.Bucket(metadata), totalsKey, t)
		}
		a.Runtime = &r
		return putJSON(b, []byte(r.ID), a)
	})
}

// Offline only: the exclusive ledger lock excludes running gateways.
func (l *Ledger) ResumeRuntime(scope, reference string) error {
	if reference == "" || len(reference) > 256 {
		return errors.New("a bounded operator reference is required")
	}
	return l.update(func(t *totals, tx *bolt.Tx) error {
		b := tx.Bucket(runtimePauses)
		if b == nil || b.Get([]byte(scope)) == nil {
			return errors.New("runtime scope is not paused")
		}
		p, err := readPause(tx, scope)
		if err != nil {
			return err
		}
		if p.Automatic {
			return errEvidence
		}
		if err := l.checkResumeBudget(tx, t, scope); err != nil {
			return err
		}
		if err := putJSON(tx.Bucket(audit), []byte("runtime-resume/"+newID()), struct {
			Scope     string    `json:"scope"`
			Reference string    `json:"reference"`
			At        time.Time `json:"at"`
		}{scope, reference, l.now().UTC()}); err != nil {
			return err
		}
		return b.Delete([]byte(scope))
	})
}

func (l *Ledger) checkResumeBudget(tx *bolt.Tx, t *totals, scope string) error {
	if t.Mode != "gateway" || t.Pause != nil {
		return errors.New("gateway must have no global halt")
	}
	if err := l.cfg.Reservation.liabilityGate(t.Liability); err != nil {
		return err
	}
	var balance usageTotals
	var limit int64
	switch {
	case scope == "global":
		balance, limit = t.usageTotals, l.cfg.Limit
	case strings.HasPrefix(scope, "session/"):
		id := strings.TrimPrefix(scope, "session/")
		limit = l.cfg.Sessions[id].Limit
	case strings.HasPrefix(scope, "project/"):
		id := strings.TrimPrefix(scope, "project/")
		limit = l.cfg.Projects[id]
	default:
		return errors.New("invalid pause scope")
	}
	if scope != "global" {
		var err error
		balance, err = readUsage(tx.Bucket(budgetBucket), scope)
		if err != nil {
			return err
		}
	}
	if limit <= 0 || balance.Unsettled > 0 || balance.Spent >= limit || t.Spent+t.Unsettled >= l.cfg.Limit {
		return errors.New("resolve unsettled usage and exhausted budgets before resuming")
	}
	if day := l.day(l.now()); day != "" {
		s, err := limitStatus(tx.Bucket(budgetBucket), budgetLimit{"day/" + day, l.cfg.DailyLimit}, t.Unsettled)
		if err != nil {
			return err
		}
		if s.Available == 0 {
			return errBudget
		}
	}
	if strings.HasPrefix(scope, "session/") {
		session := l.cfg.Sessions[strings.TrimPrefix(scope, "session/")]
		p, err := readUsage(tx.Bucket(budgetBucket), "project/"+session.Project)
		if err != nil {
			return err
		}
		if p.Spent+p.Unsettled >= l.cfg.Projects[session.Project] {
			return errBudget
		}
	}

	return nil
}
