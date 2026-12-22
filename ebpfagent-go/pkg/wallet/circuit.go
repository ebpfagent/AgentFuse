package wallet

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

var errProbeLimits = errors.New("probe_request_exceeds_limits")

var errCircuitConflict = errors.New("circuit_state_conflict")
var errProbeRequired = errors.New("half_open_probe_required_or_busy")

type ResumeCommand struct {
	Scope     string `json:"scope"`
	PauseID   string `json:"pause_id"`
	Revision  uint64 `json:"expected_revision"`
	Reference string `json:"reference"`
}

func writePause(tx *bolt.Tx, p RuntimePause) error {
	b, err := tx.CreateBucketIfNotExists(runtimePauses)
	if err != nil {
		return err
	}
	if err := putJSON(b, []byte(p.Scope), p); err != nil {
		return err
	}
	return putJSON(tx.Bucket(audit), []byte(fmt.Sprintf("circuit/%s/%d", p.ID, p.Revision)), p)
}

func readPause(tx *bolt.Tx, scope string) (RuntimePause, error) {
	var p RuntimePause
	b := tx.Bucket(runtimePauses)
	if b == nil || b.Get([]byte(scope)) == nil {
		return p, errCircuitConflict
	}
	err := json.Unmarshal(b.Get([]byte(scope)), &p)
	return p, err
}

// manager.mu also serializes online reconciliation and admission. This never
// clears a pause outright: it grants a single explicitly marked, bounded probe.
func (m *runtimeManager) resume(cmd ResumeCommand) (RuntimePause, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed {
		return RuntimePause{}, errors.New("ledger_failure")
	}
	if cmd.Reference == "" || len(cmd.Reference) > 256 {
		return RuntimePause{}, errors.New("bounded reference required")
	}
	p, ok := m.paused[cmd.Scope]
	if p.Automatic {
		return p, errEvidence
	}
	if !ok || m.pending[cmd.Scope] || p.ID != cmd.PauseID || p.Revision != cmd.Revision || p.State != "paused" {
		return p, errCircuitConflict
	}
	if m.now().Before(p.At.Add(m.ledger.cfg.Recovery.cooldown)) {
		return p, errors.New("recovery_cooldown")
	}
	for _, r := range m.active {
		if matchesScope(r, cmd.Scope) {
			return p, errors.New("scope_has_active_requests")
		}
	}
	p.State = "half_open"
	p.Revision++
	p.ProbeAttempt = ""
	p.Expires = m.now().Add(m.ledger.cfg.Recovery.timeout)
	p.Reference = cmd.Reference
	err := m.ledger.update(func(t *totals, tx *bolt.Tx) error {
		saved, err := readPause(tx, cmd.Scope)
		if err != nil {
			return err
		}
		if saved.ID != cmd.PauseID || saved.Revision != cmd.Revision || saved.State != "paused" {
			return errCircuitConflict
		}
		if err := m.ledger.checkResumeBudget(tx, t, cmd.Scope); err != nil {
			return err
		}
		return writePause(tx, p)
	})
	if err != nil {
		return p, err
	}
	m.paused[cmd.Scope] = p
	for _, trend := range m.trends {
		if trend.scope == cmd.Scope {
			trend.buckets = [65]costBucket{}
			trend.lastTick = 0
		}
	}
	m.emitLocked(p, "half_open")
	return p, nil
}

func (m *runtimeManager) reconcile(c Correction) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed {
		return errors.New("ledger_failure")
	}
	if _, active := m.active[c.Attempt]; active {
		return errors.New("cannot_reconcile_active_attempt")
	}
	return m.ledger.Reconcile(c)
}

// Expiration is evaluated at admission/status time, and an active probe has an
// independent deadline watchdog. A crashed/abandoned probe never frees a permit.
func (m *runtimeManager) expireLocked() error {
	for key, p := range m.paused {
		if p.State != "half_open" || m.now().Before(p.Expires) || p.ProbeAttempt != "" && !p.AwaitingEvidence {
			continue
		}
		p.State = "paused"
		p.Revision++
		p.At = m.now()
		p.Reason = "probe_not_started"
		if p.AwaitingEvidence {
			p.Reason = "verification_timeout"
			p.ProbeAttempt = ""
			p.AwaitingEvidence = false
		}
		p.Expires = time.Time{}
		if err := m.ledger.pauseRuntime(p); err != nil {
			return err
		}
		m.paused[key] = p
		m.emitLocked(p, "paused")
	}
	return nil
}

func claimProbes(tx *bolt.Tx, id string, probes []RuntimePause) error {
	for _, expected := range probes {
		p, err := readPause(tx, expected.Scope)
		if err != nil {
			return err
		}
		if p.ID != expected.ID || p.Revision != expected.Revision || p.State != "half_open" || p.ProbeAttempt != "" {
			return errCircuitConflict
		}
		p.ProbeAttempt = id
		p.Revision++
		if err := writePause(tx, p); err != nil {
			return err
		}
	}
	return nil
}

func closeProbes(tx *bolt.Tx, id string, probes []RuntimePause) error {
	for _, expected := range probes {
		p, err := readPause(tx, expected.Scope)
		if err != nil {
			return err
		}
		if p.ID != expected.ID || p.State != "half_open" || p.ProbeAttempt != id {
			return errCircuitConflict
		}
		p.State = "closed"
		p.Revision++
		if err := writePause(tx, p); err != nil {
			return err
		}
		if err := tx.Bucket(runtimePauses).Delete([]byte(p.Scope)); err != nil {
			return err
		}
	}
	return nil
}

// Called with manager.mu, after the request has stopped. All failure paths,
// including client cancellation and missing usage, relinquish the probe as paused.
func (r *runningRequest) failProbesLocked(reason string) error {
	m := r.manager
	for _, expected := range r.probes {
		p, ok := m.paused[expected.Scope]
		if !ok || p.ID != expected.ID || p.State != "half_open" || p.ProbeAttempt != r.report.ID {
			continue
		}
		p.State = "paused"
		p.Revision++
		p.At = m.now()
		p.Reason = "probe_" + reason
		p.ProbeAttempt = ""
		p.Expires = time.Time{}
		if err := m.ledger.pauseRuntime(p); err != nil {
			return err
		}
		m.paused[p.Scope] = p
		m.emitLocked(p, "paused")
	}
	return nil
}
