package wallet

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/behavior"
	bolt "go.etcd.io/bbolt"
)

type ProgressConfig = behavior.Policy

var (
	checkpoints      = []byte("task-checkpoints-v1")
	activeTasks      = []byte("task-bindings-v1")
	digestKey        = []byte("task-hmac-v1")
	errTaskFinished  = errors.New("task_finished")
	errRecoveryLimit = errors.New("recovery_budget_exhausted")
	errEvidence      = errors.New("invalid_or_stale_evidence")
)

func (c *Config) validateProgress() error {
	p := &c.Progress
	if p.CycleRepeats == 0 {
		p.CycleRepeats = 3
	}
	if p.CycleRepeats < 2 || p.CycleRepeats > behavior.MaxRepeats {
		return errors.New("cycle_repeats must be between 2 and 8")
	}
	if p.Cost == 0 {
		p.Cost = 500000
	}
	if p.Tokens == 0 {
		p.Tokens = 30000
	}
	if p.Failures == 0 {
		p.Failures = 8
	}
	if p.ContextGrowth == 0 {
		p.ContextGrowth = 100
	}
	if p.RetentionDays == 0 {
		p.RetentionDays = 7
	}
	if p.Cost < 1 || p.Tokens < 1 || p.Failures < 2 || p.ContextGrowth < 1 || p.ContextGrowth > 10000 || p.RetentionDays < 1 || p.RetentionDays > 3650 {
		return errors.New("invalid task progress thresholds")
	}
	r := &c.Recovery
	if r.IncidentAttempts == 0 {
		r.IncidentAttempts = 3
	}
	if r.TaskAttempts == 0 {
		r.TaskAttempts = 5
	}
	if r.TaskTokens == 0 {
		r.TaskTokens = 65536
	}
	if r.TaskCost == 0 {
		r.TaskCost = 100000
	}
	if r.IncidentAttempts < 1 || r.IncidentAttempts > 10 || r.TaskAttempts < 1 || r.TaskAttempts > 100 || r.TaskCost < 1 || r.TaskTokens < 1 {
		return errors.New("invalid recovery limits")
	}
	tracked := false
	for _, s := range c.Sessions {
		if s.CheckPackage != "" && (!validID(s.CheckPackage) || s.CheckID == "") {
			return errors.New("check_package requires a pinned check_id")
		}
		if s.TaskID == "" && s.CheckID == "" {
			continue
		}
		if !validSegment(s.TaskID) || s.CheckID != "" && !validSegment(s.CheckID) {
			return errors.New("invalid task_id or check_id")
		}
		tracked = true
		if (r.Automatic || p.Pause || p.PauseCycle) && (s.CheckID == "" || r.AdminTokenEnv == "" || c.endpoint("responses") == "") {
			return errors.New("automatic recovery needs a pinned check_id, admin token and responses route")
		}
	}
	if (r.Automatic || p.Pause || p.PauseCycle) && !tracked {
		return errors.New("task protection requires a session with task_id")
	}
	return nil
}

func taskKey(session, task string) []byte { return []byte(session + "/" + task) }

func readTask(tx *bolt.Tx, session, task string) (behavior.State, error) {
	var state behavior.State
	b := tx.Bucket(checkpoints)
	if b == nil {
		return state, errors.New("missing task checkpoints")
	}
	if err := json.Unmarshal(b.Get(taskKey(session, task)), &state); err != nil {
		return state, err
	}
	if state.Session != session || state.Task != task || len(state.Seen) > 128 || len(state.History.Actions) > behavior.MaxHistory || len(state.History.States) > behavior.MaxHistory+1 {
		return state, errors.New("invalid checkpoint identity or history")
	}
	return state, nil
}

func writeTask(tx *bolt.Tx, s *behavior.State, now time.Time) error {
	s.Updated = now.UTC()
	return putJSON(tx.Bucket(checkpoints), taskKey(s.Session, s.Task), s)
}

// Session bindings are configuration-owned. A CLI restart or task ID supplied by
// a client cannot discard an active task's counters.
func (l *Ledger) prepareTasks(key *[32]byte) error {
	return l.db.Update(func(tx *bolt.Tx) error {
		active := tx.Bucket(activeTasks)
		tracked := false
		for _, s := range l.cfg.Sessions {
			if s.TaskID != "" {
				tracked = true
			}
		}
		if !tracked && active == nil {
			return nil
		}
		var err error
		if active == nil {
			active, err = tx.CreateBucket(activeTasks)
			if err != nil {
				return err
			}
			if _, err = tx.CreateBucket(checkpoints); err != nil {
				return err
			}
			rand.Read(key[:])
			if err = tx.Bucket(metadata).Put(digestKey, key[:]); err != nil {
				return err
			}
		}
		raw := tx.Bucket(metadata).Get(digestKey)
		b := tx.Bucket(checkpoints)
		if len(raw) != 32 || b == nil {
			return errors.New("incomplete task storage")
		}
		copy(key[:], raw)
		now := l.now()
		for session, s := range l.cfg.Sessions {
			previous := string(active.Get([]byte(session)))
			if previous != "" {
				old, err := readTask(tx, session, previous)
				if err != nil {
					return err
				}
				if previous == s.TaskID {
					if old.Check != s.CheckID || old.CheckPackage != s.CheckPackage {
						return errors.New("task check_id changed")
					}
					continue
				}
				if old.Finished.IsZero() {
					return errors.New("finish active task before rebinding session")
				}
				if err = active.Delete([]byte(session)); err != nil {
					return err
				}
			}
			if s.TaskID == "" {
				continue
			}
			if b.Get(taskKey(session, s.TaskID)) != nil {
				return errors.New("task id already used")
			}
			task := behavior.State{Summary: behavior.Summary{Instance: newID(), Session: session, Project: s.Project, Task: s.TaskID}, Check: s.CheckID, CheckPackage: s.CheckPackage}
			if err = writeTask(tx, &task, now); err != nil {
				return err
			}
			if err = active.Put([]byte(session), []byte(s.TaskID)); err != nil {
				return err
			}
		}
		// Only completed, detached records expire. Never age out live tasks or billing records.
		var expired [][]byte
		if err = b.ForEach(func(k, v []byte) error {
			var state behavior.Summary
			if err := json.Unmarshal(v, &state); err != nil {
				return err
			}
			if !state.Finished.IsZero() && string(active.Get([]byte(state.Session))) != state.Task && now.Sub(state.Finished) >= time.Duration(l.cfg.Progress.RetentionDays)*24*time.Hour {
				expired = append(expired, append([]byte(nil), k...))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range expired {
			if err = b.Delete(k); err != nil {
				return err
			}
		}
		return nil
	})
}

func (l *Ledger) captureTask(tx *bolt.Tx, a *attempt, id string, req preparedRequest, auto bool) (string, error) {
	task := l.cfg.Sessions[a.Session].TaskID
	if task == "" {
		return "", nil
	}
	s, err := readTask(tx, a.Session, task)
	if err != nil {
		return "", err
	}
	if !s.Finished.IsZero() {
		return "", errTaskFinished
	}
	s.SetThreshold(l.cfg.Progress.CycleRepeats)
	now := l.now()
	s.LastAttempt = id
	for i := len(req.steps) - 1; i >= 0 && !auto; i-- {
		step := req.steps[i]
		prev := s.ToolCalls
		s.Tool(hex.EncodeToString(step.id[:16]), hex.EncodeToString(step.signature[:16]), step.failed, now)
		if s.ToolCalls > prev {
			s.Action(hex.EncodeToString(step.action[:16]), step.failed, l.cfg.Progress.CycleRepeats)
		}
	}
	a.TaskID, a.Epoch, a.TaskInstance = task, s.Epoch, s.Instance
	a.AfterFailure = len(req.steps) > 0 && req.steps[0].failed
	if auto {
		r := l.cfg.Recovery
		tokens := req.price.InputBound + req.output
		if s.RecoveryAttempts >= r.TaskAttempts || a.Ceiling > r.TaskCost-s.RecoveryCost || tokens > r.TaskTokens-s.RecoveryTokens {
			return "", errRecoveryLimit
		}
		s.RecoveryAttempts++
		s.RecoveryCost += a.Ceiling
		s.RecoveryTokens += tokens
	}
	reason := ""
	if !auto && l.cfg.Progress.PauseCycle && s.CorroboratedCycle() {
		reason = "corroborated_cycle"
	} else if !auto && l.cfg.Progress.Pause && s.Stalled(l.cfg.Progress) {
		reason = "stalled_task"
	}
	return reason, writeTask(tx, &s, now)
}

// Adjust verified spending in the original progress epoch only. Post-hoc
// corrections never reset current progress or double count provider tokens.
func (l *Ledger) attribute(tx *bolt.Tx, a attempt, delta int64) error {
	if a.TaskID == "" || delta == 0 {
		return nil
	}
	b := tx.Bucket(checkpoints)
	if b != nil && b.Get(taskKey(a.Session, a.TaskID)) == nil && a.State != "reserved" {
		return nil
	}
	s, err := readTask(tx, a.Session, a.TaskID)
	if err != nil {
		return err
	}
	if s.Instance != a.TaskInstance {
		return nil
	}
	s.Spent += delta
	if a.AfterFailure {
		s.AfterFailure += delta
	}
	if a.Epoch == s.Epoch {
		s.SinceCost += delta
	}
	return writeTask(tx, &s, l.now())
}

func (l *Ledger) recordTokens(tx *bolt.Tx, r RuntimeReport, amount, outputRate int64) error {
	id := l.cfg.Sessions[r.Session].TaskID
	if id == "" {
		return nil
	}
	s, err := readTask(tx, r.Session, id)
	if err != nil {
		return err
	}
	s.Usage(r.ReportedInput, r.CachedInput, r.ReportedOutput)
	// The provider price formula rounds the two sides independently.
	output := rounded(r.ReportedOutput * outputRate)
	if output <= amount {
		s.InputCost = saturatedAdd(s.InputCost, amount-output)
		s.OutputCost = saturatedAdd(s.OutputCost, output)
	}
	return writeTask(tx, &s, l.now())
}

type TaskStatus struct {
	behavior.Summary
	Adjustments int64    `json:"invoice_adjustment_micros"`
	Advice      []string `json:"advice,omitempty"`
}

func (l *Ledger) taskStatus(session string) (*TaskStatus, error) {
	id := l.cfg.Sessions[session].TaskID
	if id == "" {
		return nil, nil
	}
	var out TaskStatus
	err := l.db.View(func(tx *bolt.Tx) error {
		s, err := readTask(tx, session, id)
		if err != nil {
			return err
		}
		s.SetThreshold(l.cfg.Progress.CycleRepeats)
		out.Summary = s.Summary
		out.Adjustments = s.Spent - s.InputCost - s.OutputCost
		out.Pressure = s.Weight(l.now())
		out.Advice = s.Advice(l.cfg.Progress)
		return nil
	})
	return &out, err
}
