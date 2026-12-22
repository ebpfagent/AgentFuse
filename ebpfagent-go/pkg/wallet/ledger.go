package wallet

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	errGatewayPaused = errors.New("gateway paused by a provider usage bound violation")
	errBudget        = errors.New("wallet budget exhausted")
	metadata         = []byte("metadata-v1")
	attempts         = []byte("attempts-v1")
	totalsKey        = []byte("totals")
	audit            = []byte("reconciliations-v2")
)

type totals struct {
	Scope     string           `json:"scope"`
	Currency  string           `json:"currency"`
	Mode      string           `json:"mode"`
	Target    string           `json:"target,omitempty"`
	Instance  string           `json:"instance"`
	Pause     *GatewayPause    `json:"gateway_pause,omitempty"`
	Liability *LiabilityStatus `json:"liability,omitempty"`
	usageTotals
}

type GatewayPause struct {
	Attempt string    `json:"attempt_id"`
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
}

type Status struct {
	totals
	Limit           int64          `json:"limit_micros"`
	Available       int64          `json:"available_micros"`
	State           string         `json:"state"`
	AdmissionReason string         `json:"admission_reason,omitempty"`
	OverLimit       int64          `json:"over_limit_micros"`
	Budgets         []BudgetStatus `json:"budgets,omitempty"`
	Control         *ControlStatus `json:"control,omitempty"`
	Sources         []sourceCursor `json:"sources,omitempty"`
}

type attempt struct {
	TaskID          string         `json:"task_id,omitempty"`
	TaskInstance    string         `json:"task_instance,omitempty"`
	AfterFailure    bool           `json:"after_tool_failure,omitempty"`
	Epoch           uint64         `json:"progress_epoch,omitempty"`
	Amount          int64          `json:"amount_micros"`
	State           string         `json:"state"`
	Model           string         `json:"model,omitempty"`
	Pricing         *Price         `json:"pricing,omitempty"`
	Project         string         `json:"project,omitempty"`
	Session         string         `json:"session,omitempty"`
	Day             string         `json:"budget_day,omitempty"`
	Revision        uint64         `json:"revision"`
	Evidence        string         `json:"evidence,omitempty"`
	Request         string         `json:"request_id,omitempty"`
	Runtime         *RuntimeReport `json:"runtime,omitempty"`
	Liability       string         `json:"liability_state,omitempty"`
	LiabilityReason string         `json:"liability_reason,omitempty"`
	Ceiling         int64          `json:"reservation_ceiling_micros,omitempty"`
	Margin          int64          `json:"cancellation_margin_micros,omitempty"`
	RetainBound     bool           `json:"retain_bound_on_cancel,omitempty"`
}

type Ledger struct {
	db  *bolt.DB
	cfg Config
	now func() time.Time
}

func OpenLedger(cfg Config, mode string) (*Ledger, error) {
	if err := cfg.validateProgress(); err != nil {
		return nil, err
	}
	if cfg.location == nil {
		cfg.location = time.UTC
		if cfg.Timezone != "" {
			loc, err := time.LoadLocation(cfg.Timezone)
			if err != nil {
				return nil, err
			}
			cfg.location = loc
		}
	}
	readOnly := mode == "status" || mode == "attempts" || mode == "incidents" || mode == "doctor"
	isExisting := readOnly || mode == "reconcile" || mode == "resume" || mode == "clear-halt" || mode == "resume-runtime"
	if isExisting {
		if _, err := os.Stat(cfg.Ledger); err != nil {
			return nil, err
		}
	}
	db, err := bolt.Open(cfg.Ledger, 0600, &bolt.Options{Timeout: time.Second, ReadOnly: readOnly})
	if err != nil {
		if errors.Is(err, bolt.ErrTimeout) {
			return nil, fmt.Errorf("wallet ledger %q is locked by another instance: %w", cfg.Ledger, err)
		}
		return nil, err
	}
	l := &Ledger{db: db, cfg: cfg, now: time.Now}
	if readOnly {
		err = db.View(func(tx *bolt.Tx) error {
			if _, err := l.readTotals(tx); err != nil {
				return err
			}
			return l.checkLayout(tx.Bucket(metadata), tx.Bucket(attempts), false)
		})
	} else {
		err = db.Update(func(tx *bolt.Tx) error {
			for _, name := range [][]byte{metadata, attempts, budgetBucket, audit} {
				if _, err := tx.CreateBucketIfNotExists(name); err != nil {
					return err
				}
			}
			meta := tx.Bucket(metadata)
			if meta.Get(totalsKey) == nil {
				if isExisting {
					return errors.New("wallet ledger does not exist")
				}
				if err := putJSON(meta, totalsKey, totals{Scope: cfg.Scope, Currency: cfg.Currency, Mode: mode, Target: cfg.Target, Instance: newID()}); err != nil {
					return err
				}
			} else {
				t, err := l.readTotals(tx)
				if err != nil {
					return err
				}
				if !isExisting && t.Mode != mode {
					return errors.New("ledger belongs to a different wallet mode")
				}
			}
			if err := l.checkLayout(meta, tx.Bucket(attempts), true); err != nil {
				return err
			}
			t, err := l.readTotals(tx)
			if err != nil {
				return err
			}
			return l.initializeLiability(tx, t)
		})
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return l, nil
}

func (l *Ledger) Close() error { return l.db.Close() }

func (l *Ledger) readTotals(tx *bolt.Tx) (totals, error) {
	var t totals
	b := tx.Bucket(metadata)
	if b == nil || tx.Bucket(attempts) == nil {
		return t, errors.New("wallet metadata or attempts are missing")
	}
	if err := json.Unmarshal(b.Get(totalsKey), &t); err != nil {
		return t, err
	}
	if t.Scope != l.cfg.Scope || t.Currency != l.cfg.Currency || (t.Mode == "guard" && t.Target != l.cfg.Target) || !validID(t.Instance) {
		return t, errors.New("wallet ledger metadata is invalid or belongs to another identity")
	}
	_, err := t.usageTotals.apply(0, 0)
	return t, errors.Join(err, t.Liability.validate(t.Unsettled))
}

func (l *Ledger) Status() (Status, error) {
	var s Status
	err := l.db.View(func(tx *bolt.Tx) error {
		t, err := l.readTotals(tx)
		if err != nil {
			return err
		}
		used := t.Spent + t.Unsettled
		s = Status{totals: t, Limit: l.cfg.Limit, Available: max(0, l.cfg.Limit-used), State: "normal"}
		s.OverLimit = max(0, used-s.Limit)
		if used >= s.Limit {
			s.State = "budget_exhausted"
		} else if l.cfg.Warn > 0 && used >= l.cfg.Warn {
			s.State = "warning"
		}
		if t.Pause != nil {
			s.State = "gateway_paused"
			s.AdmissionReason = t.Pause.Reason
		} else if gate := l.cfg.Reservation.liabilityGate(t.Liability); gate != nil {
			s.AdmissionReason = gate.Error()
		}
		s.Budgets, err = l.scopedStatus(tx.Bucket(budgetBucket), l.now(), t.Unsettled)
		if err != nil {
			return err
		}
		s.Sources, err = readSources(tx)
		if err != nil {
			return err
		}
		return readControlStatus(tx, &s)
	})
	return s, err
}

func (l *Ledger) reserve(id, model string, pricing Price, amount int64, session string) error {
	return l.reservePolicy(id, model, pricing, amount, session, attempt{}, nil)
}

func (l *Ledger) reservePolicy(id, model string, pricing Price, amount int64, session string, policy attempt, claim func(*bolt.Tx, *attempt) error) error {
	a, err := l.assign(session, l.now())
	if err != nil {
		return err
	}
	return l.update(func(t *totals, tx *bolt.Tx) error {
		if t.Pause != nil {
			return errGatewayPaused
		}
		if err := l.cfg.Reservation.liabilityGate(t.Liability); err != nil {
			return err
		}
		if amount <= 0 || amount > l.cfg.Limit-t.Spent-t.Unsettled {
			return errBudget
		}
		records := tx.Bucket(attempts)
		if records.Get([]byte(id)) != nil {
			return errors.New("duplicate attempt ID")
		}
		b := tx.Bucket(budgetBucket)
		if err := l.checkReserve(b, a, t.Unsettled, amount); err != nil {
			return err
		}
		if err := l.adjustBudgets(b, a, 0, amount); err != nil {
			return err
		}
		t.Unsettled += amount
		a.Amount, a.State, a.Model, a.Pricing, a.Evidence = amount, "reserved", model, &pricing, "estimated"
		a.Ceiling, a.Margin, a.RetainBound = policy.Ceiling, policy.Margin, policy.RetainBound
		if t.Liability != nil {
			a.Liability = liabilityInFlight
			if err := changeLiability(tx, t, id, attempt{}, a); err != nil {
				return err
			}
		}
		if claim != nil {
			if err := claim(tx, &a); err != nil {
				return err
			}
		}
		return putJSON(records, []byte(id), a)
	})
}

func (l *Ledger) releaseBeforeSend(id string) error {
	return l.settleEvidence(id, 0, "not_forwarded", false)
}

func (l *Ledger) settle(id string, amount int64, breach bool) error {
	return l.settleEvidence(id, amount, "provider_usage_priced", breach)
}

func (l *Ledger) settleEvidence(id string, amount int64, evidence string, breach bool) error {
	return l.settleWith(id, amount, evidence, breach, nil)
}

func (l *Ledger) settleWith(id string, amount int64, evidence string, breach bool, completed func(*bolt.Tx) error) error {
	return l.update(func(t *totals, tx *bolt.Tx) error {
		records := tx.Bucket(attempts)
		a, err := readAttempt(records, id)
		if err != nil {
			return err
		}
		if a.State == "settled" && a.Amount == amount {
			return nil
		}
		if a.State != "reserved" {
			return errors.New("attempt has already been finalized")
		}
		if (breach || amount > a.Amount) && t.Pause == nil {
			t.Pause = &GatewayPause{Attempt: id, Reason: "provider_usage_exceeds_configured_bound", At: l.now().UTC()}
		}
		if err := l.finalize(tx, t, id, a, amount, "settled", evidence); err != nil {
			return err
		}
		if completed != nil {
			return completed(tx)
		}
		return nil
	})
}

func (l *Ledger) finalize(tx *bolt.Tx, t *totals, id string, a attempt, amount int64, state, evidence string) error {
	if amount < 0 {
		return errors.New("invalid settlement amount")
	}
	spent, reserved := amount-a.Amount, int64(0)
	if a.State == "reserved" {
		spent, reserved = amount, -a.Amount
	}
	balance, err := t.usageTotals.apply(spent, reserved)
	if err != nil {
		return err
	}
	if err := l.adjustBudgets(tx.Bucket(budgetBucket), a, spent, reserved); err != nil {
		return err
	}
	t.usageTotals = balance
	final := a
	final.Amount, final.State, final.Evidence = amount, state, evidence
	final.Liability, final.LiabilityReason = "", ""
	if err := changeLiability(tx, t, id, a, final); err != nil {
		return err
	}
	final.Revision++
	if err := l.attribute(tx, a, spent); err != nil {
		return err
	}
	return putJSON(tx.Bucket(attempts), []byte(id), final)
}

func (l *Ledger) observe(e usageEvent) error {
	id, amount, session, at := e.ID, *e.Amount, e.Session, e.OccurredAt
	if at.IsZero() {
		at = l.now()
	}
	a, err := l.assign(session, at)
	if err != nil {
		return err
	}
	return l.update(func(t *totals, tx *bolt.Tx) error {
		records := tx.Bucket(attempts)
		if records.Get([]byte(id)) != nil {
			old, err := readAttempt(records, id)
			if err != nil {
				return err
			}
			if old.Session != session || (old.Request != "" && e.Request != "" && old.Request != e.Request) || (old.State != "observed" && old.State != "reconciled") {
				return errors.New("conflicting observed usage ID")
			}
			original := old.Amount
			if old.State == "reconciled" {
				raw := tx.Bucket(audit).Get([]byte("original/" + id))
				if err := json.Unmarshal(raw, &original); err != nil {
					return err
				}
			}
			if original != amount {
				return errors.New("conflicting observed usage amount")
			}
			return nil
		}
		if amount < 0 {
			return errors.New("invalid observed amount")
		}
		balance, err := t.usageTotals.apply(amount, 0)
		if err != nil {
			return err
		}
		if err := l.adjustBudgets(tx.Bucket(budgetBucket), a, amount, 0); err != nil {
			return err
		}
		t.usageTotals = balance
		if err := l.updateSource(tx, e); err != nil {
			return err
		}
		a.Amount, a.State, a.Evidence, a.Request = amount, "observed", "trusted_priced_usage", e.Request
		return putJSON(records, []byte(id), a)
	})
}

// ClearHalt is an offline operator acknowledgement after verifying or correcting
// the provider/model bounds. Existing spending continues to apply to admission.
func (l *Ledger) ClearHalt(reference string) error {
	if reference == "" || len(reference) > 256 {
		return errors.New("missing bounded operator reference")
	}
	return l.update(func(t *totals, tx *bolt.Tx) error {
		if t.Mode != "gateway" || t.Pause == nil {
			return errors.New("no gateway pause to clear")
		}
		if t.Liability != nil && t.Liability.UnknownCount != 0 {
			return errors.New("reconcile unknown liability before clearing gateway halt")
		}
		if err := putJSON(tx.Bucket(audit), []byte("cleared-pause/"+newID()), struct {
			Pause     *GatewayPause `json:"pause"`
			Reference string        `json:"reference"`
			At        time.Time     `json:"recorded_at"`
		}{t.Pause, reference, l.now().UTC()}); err != nil {
			return err
		}
		t.Pause = nil
		return nil
	})
}

type Correction struct {
	ID               string `json:"correction_id"`
	Attempt          string `json:"attempt_id"`
	ExpectedRevision uint64 `json:"expected_revision"`
	Amount           int64  `json:"amount_micros"`
	Reference        string `json:"reference"`
}

type correctionRecord struct {
	Correction
	At            time.Time `json:"recorded_at"`
	Previous      int64     `json:"previous_micros"`
	PreviousState string    `json:"previous_state"`
}

func (l *Ledger) Reconcile(c Correction) error {
	if !validID(c.ID) || !validID(c.Attempt) || c.Reference == "" || len(c.Reference) > 256 || c.Amount < 0 {
		return errors.New("reconciliation needs IDs, a nonnegative amount and an evidence reference of up to 256 bytes")
	}
	return l.update(func(t *totals, tx *bolt.Tx) error {
		b := tx.Bucket(audit)
		key := []byte("correction/" + c.ID)
		if raw := b.Get(key); raw != nil {
			var previous correctionRecord
			if err := json.Unmarshal(raw, &previous); err != nil {
				return err
			}
			if previous.Correction != c {
				return errors.New("conflicting correction ID")
			}
			return nil
		}
		a, err := readAttempt(tx.Bucket(attempts), c.Attempt)
		if err != nil {
			return err
		}
		if a.Revision != c.ExpectedRevision {
			return errors.New("attempt revision has changed")
		}
		if a.State == "observed" {
			if err := putJSON(b, []byte("original/"+c.Attempt), a.Amount); err != nil {
				return err
			}
		}
		if t.Mode == "gateway" && a.Ceiling > 0 && c.Amount > a.Ceiling && t.Pause == nil {
			t.Pause = &GatewayPause{Attempt: c.Attempt, Reason: "verified_invoice_exceeds_configured_bound", At: l.now().UTC()}
		}
		if err := l.finalize(tx, t, c.Attempt, a, c.Amount, "reconciled", "operator_reconciliation"); err != nil {
			return err
		}
		return putJSON(b, key, correctionRecord{Correction: c, At: l.now().UTC(), Previous: a.Amount, PreviousState: a.State})
	})
}

type AttemptStatus struct {
	ID string `json:"attempt_id"`
	attempt
}

func (l *Ledger) Attempts(after string, limit int) ([]AttemptStatus, error) {
	if limit < 1 || limit > 200 {
		return nil, errors.New("limit must be between 1 and 200")
	}
	result := make([]AttemptStatus, 0, limit)
	err := l.db.View(func(tx *bolt.Tx) error {
		cursor := tx.Bucket(attempts).Cursor()
		k, v := cursor.Seek([]byte(after))
		if string(k) == after && k != nil {
			k, v = cursor.Next()
		}
		for ; k != nil && len(result) < limit; k, v = cursor.Next() {
			var a attempt
			if err := json.Unmarshal(v, &a); err != nil {
				return err
			}
			result = append(result, AttemptStatus{ID: string(k), attempt: a})
		}
		return nil
	})
	return result, err
}

func readAttempt(b *bolt.Bucket, id string) (attempt, error) {
	var a attempt
	raw := b.Get([]byte(id))
	if raw == nil {
		return a, fmt.Errorf("attempt %q not found", id)
	}
	return a, json.Unmarshal(raw, &a)
}

func (l *Ledger) update(fn func(*totals, *bolt.Tx) error) error {
	return l.db.Update(func(tx *bolt.Tx) error {
		t, err := l.readTotals(tx)
		if err != nil {
			return err
		}
		if err := fn(&t, tx); err != nil {
			return err
		}
		return putJSON(tx.Bucket(metadata), totalsKey, t)
	})
}

func putJSON(b *bolt.Bucket, key []byte, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return b.Put(key, raw)
}

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Attempt returns a single immutable snapshot, including its reconciliation revision.
func (l *Ledger) Attempt(id string) (AttemptStatus, error) {
	out := AttemptStatus{ID: id}
	err := l.db.View(func(tx *bolt.Tx) error { a, err := readAttempt(tx.Bucket(attempts), id); out.attempt = a; return err })
	return out, err
}
