package wallet

import (
	"encoding/hex"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Accepted only on the management interface, never from a model or session.
// CheckID pins the evaluator (including the test suite revision). Sequence
// orders reports across restarts, and pause revision fences delayed results.
type ProgressEvidence struct {
	Package   string    `json:"check_package,omitempty"`
	Observed  time.Time `json:"observed_at,omitempty"`
	Session   string    `json:"session"`
	TaskID    string    `json:"task_id"`
	Instance  string    `json:"task_instance"`
	Sequence  uint64    `json:"sequence"`
	Kind      string    `json:"kind"`
	CheckID   string    `json:"check_id,omitempty"`
	Workspace string    `json:"workspace_sha256,omitempty"`
	PauseID   string    `json:"pause_id,omitempty"`
	Revision  uint64    `json:"pause_revision,omitempty"`
}

func (m *runtimeManager) autoReady(session string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.paused["session/"+session]
	return p.Automatic && p.State == "half_open" && p.ProbeAttempt == "" && !p.AwaitingEvidence
}

// A priced response proves only that the service answered. Keep the scope
// closed to normal requests until a fresh independent check confirms progress.
func (m *runtimeManager) probation(tx *bolt.Tx, r *runningRequest) error {
	p, err := readPause(tx, r.probes[0].Scope)
	if err != nil {
		return err
	}
	if !p.Automatic || p.ID != r.probes[0].ID || p.ProbeAttempt != r.report.ID || p.State != "half_open" {
		return errCircuitConflict
	}
	p.Revision++
	p.AwaitingEvidence = true
	p.Expires = m.now().Add(m.ledger.cfg.Recovery.timeout)
	r.probes[0] = p
	return writePause(tx, p)
}

func (m *runtimeManager) progress(e ProgressEvidence) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed {
		return errors.New("ledger_failure")
	}
	if err := m.expireLocked(); err != nil {
		return err
	}
	l := m.ledger
	cfg := l.cfg.Sessions[e.Session]
	if cfg.TaskID == "" || cfg.TaskID != e.TaskID || e.Sequence == 0 {
		return errEvidence
	}
	scope := "session/" + e.Session
	for _, r := range m.active {
		if r.report.Session == e.Session {
			return errors.New("scope_has_active_requests")
		}
	}
	p, paused := m.paused[scope]
	if m.pending[scope] || p.ID != e.PauseID || p.Revision != e.Revision {
		return errCircuitConflict
	}
	now := m.now().UTC()
	policy := l.cfg.Recovery
	transition := false
	err := l.update(func(t *totals, tx *bolt.Tx) error {
		s, err := readTask(tx, e.Session, e.TaskID)
		if err != nil {
			return err
		}
		if s.Instance != e.Instance || !s.Finished.IsZero() || e.Sequence != s.Sequence+1 {
			return errEvidence
		}
		s.Sequence = e.Sequence
		switch e.Kind {
		case "finished", "abandon":
			u, err := readUsage(tx.Bucket(budgetBucket), scope)
			if err != nil {
				return err
			}
			if u.Unsettled != 0 || t.Pause != nil {
				return errEvidence
			}
			if e.Kind == "abandon" {
				if !p.Automatic || p.State != "paused" {
					return errEvidence
				}
				p.State = "closed"
				p.Reason = "task_abandoned"
				transition = true
			} else if paused {
				return errEvidence
			}
			s.Finished = now
		case "workspace_changed":
			digest, err := hex.DecodeString(e.Workspace)
			if err != nil || len(digest) != 32 {
				return errEvidence
			}
			normalized := hex.EncodeToString(digest)
			if s.WorkspaceChanged(normalized, l.cfg.Progress.CycleRepeats) && p.Automatic && p.State == "half_open" {
				// A successful pre-check covered the previous workspace only.
				// Revoke its probe permission and fence delayed reports.
				p.State = "paused"
				p.At = now
				p.Expires = time.Time{}
				p.Reason = "workspace_changed_during_recovery"
				p.ProbeAttempt = ""
				p.AwaitingEvidence = false
				transition = true
			}
		case "check_passed", "check_failed":
			if cfg.CheckID == "" || e.CheckID != cfg.CheckID || s.Check != cfg.CheckID || e.Package != s.CheckPackage || s.CheckPackage != "" && !s.Updated.Equal(e.Observed) {
				return errEvidence
			}
			if e.Kind == "check_failed" {
				s.CheckFailed = true
				s.CycleCheckFailed = s.WorkspacePeriod > 0 && s.ActionPeriod > 0
				if p.Automatic && p.State == "half_open" {
					p.State = "paused"
					p.At = now
					p.Expires = time.Time{}
					p.Reason = "verification_failed"
					p.ProbeAttempt = ""
					p.AwaitingEvidence = false
					transition = true
				}
			} else if p.Automatic {
				if !policy.Automatic || !s.CheckFailed || m.paused["global"].ID != "" || m.paused["project/"+cfg.Project].ID != "" {
					return errEvidence
				}
				if err := l.checkResumeBudget(tx, t, scope); err != nil {
					return err
				}
				switch {
				case p.State == "paused":
					if p.Tries >= policy.IncidentAttempts || s.RecoveryAttempts >= policy.TaskAttempts || s.RecoveryCost >= policy.TaskCost || s.RecoveryTokens >= policy.TaskTokens {
						return errRecoveryLimit
					}
					delay := min(time.Hour, policy.cooldown<<min(6, p.Tries))
					if now.Before(p.At.Add(delay)) {
						return errors.New("recovery_cooldown")
					}
					p.State = "half_open"
					p.Tries++
					p.Expires = now.Add(policy.timeout)
				case p.State == "half_open" && p.AwaitingEvidence:
					s.Verified(now)
					p.State = "closed"
					p.AwaitingEvidence = false
				default:
					return errEvidence
				}
				transition = true
			} else if s.CheckFailed {
				s.Verified(now)
			} else {
				s.ClearCycles()
			}
		default:
			return errEvidence
		}
		if transition {
			saved, err := readPause(tx, scope)
			if err != nil || saved.ID != p.ID || saved.Revision != p.Revision {
				return errCircuitConflict
			}
			p.Revision++
			if err = writePause(tx, p); err != nil {
				return err
			}
			if p.State == "closed" {
				if err = tx.Bucket(runtimePauses).Delete([]byte(scope)); err != nil {
					return err
				}
			}
		}
		return writeTask(tx, &s, now)
	})
	if err == nil && transition {
		if p.State == "closed" {
			delete(m.paused, scope)
		} else {
			m.paused[scope] = p
		}
		m.emitLocked(p, p.State)
	}
	return err
}
