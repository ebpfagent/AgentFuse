package wallet

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	controlKey     = []byte("control-v2")
	controlHistory = []byte("incidents-v2")
)

const (
	blockEgress  = "ensure_egress_blocked"
	freezeTarget = "ensure_target_frozen"
	thawTarget   = "ensure_target_thawed"
	allowEgress  = "ensure_egress_allowed"
)

type ActionResult struct {
	Action string `json:"action"`
	State  string `json:"state"`
}

type ControlStatus struct {
	Behavior *BehaviorEvidence `json:"behavior,omitempty"`
	ID       string            `json:"incident_id"`
	State    string            `json:"state"`
	Freeze   bool              `json:"freeze_on_trip,omitempty"`
	// Nil denotes a legacy ledger. Once a freeze may have reached the
	// executor, a later probe or retry cannot erase the need to thaw.
	ThawRequired *bool          `json:"thaw_required,omitempty"`
	Trigger      string         `json:"trigger"`
	Opened       time.Time      `json:"opened_at"`
	Checked      time.Time      `json:"checked_at,omitempty"`
	Capabilities []string       `json:"capabilities,omitempty"`
	Actions      []ActionResult `json:"actions,omitempty"`
	Error        string         `json:"error,omitempty"`
}

type commandV2 struct {
	Version  int       `json:"schema_version"`
	ID       string    `json:"command_id"`
	Target   string    `json:"target"`
	Type     string    `json:"type"`
	Actions  []string  `json:"actions,omitempty"`
	Deadline time.Time `json:"deadline"`
}

type replyV2 struct {
	Version      int            `json:"schema_version"`
	ID           string         `json:"command_id"`
	Target       string         `json:"target"`
	Capabilities []string       `json:"capabilities,omitempty"`
	Actions      []ActionResult `json:"actions,omitempty"`
}

func readControlStatus(tx *bolt.Tx, s *Status) error {
	raw := tx.Bucket(metadata).Get(controlKey)
	if raw == nil {
		return nil
	}
	var c ControlStatus
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	s.Control = &c
	return nil
}

func (l *Ledger) saveControl(c ControlStatus) error {
	return l.db.Update(func(tx *bolt.Tx) error {
		history, err := tx.CreateBucketIfNotExists(controlHistory)
		if err != nil {
			return err
		}
		if err := putJSON(history, []byte(c.Opened.Format(time.RFC3339Nano)+"/"+c.ID), c); err != nil {
			return err
		}
		return putJSON(tx.Bucket(metadata), controlKey, c)
	})
}

func (s Status) tripReason() string {
	if s.State == "budget_exhausted" {
		return "global_budget"
	}
	for _, b := range s.Budgets {
		if b.exhausted() {
			return b.Key
		}
	}
	return ""
}

func (c *ControlStatus) behaviorOnly() bool {
	return c != nil && c.Behavior != nil && c.Trigger == "behavior/"+c.Behavior.Rule
}

func ensureGuard(ctx context.Context, cfg Config, l *Ledger, s Status) error {
	return ensureGuardFor(ctx, cfg, l, s, nil, nil)
}

func ensureGuardFor(ctx context.Context, cfg Config, l *Ledger, s Status, g *BehaviorGuard, hit *BehaviorEvidence) error {
	c := s.Control
	if c == nil || c.State == "resolved" {
		trigger := s.tripReason()
		if trigger == "" {
			if hit == nil {
				return nil
			}
			trigger = "behavior/" + hit.Rule
		} else {
			hit = nil
		}
		// v1 retains the original stable command ID for backwards compatibility.
		id := s.Instance
		if cfg.ControlVersion == 2 {
			id = newID()
		}
		c = &ControlStatus{ID: id, State: "tripping", Trigger: trigger, Behavior: hit, Freeze: hit == nil && cfg.Freeze, Opened: l.now().UTC()}
		if cfg.ControlVersion == 2 {
			c.ThawRequired = new(bool)
		}
	}
	if c.behaviorOnly() {
		// An independent budget violation always takes precedence, even if
		// the behavioral lease expired while the guard was running.
		if reason := s.tripReason(); reason != "" {
			c.Trigger, c.Freeze = reason, cfg.Freeze
		} else if !g.authorized(c, cfg, l.now()) {
			return errors.New("behavior guard binding expired, changed or not loaded; incident remains latched")
		}
	}
	if cfg.ControlVersion == 2 {
		c.restoreThawRequirement()
	}
	// Save desired state before sending any IPC. A restart can safely reassert it.
	if c.State == "recovering" {
		c.State = "tripping"
	}
	if err := l.saveControl(*c); err != nil {
		return fmt.Errorf("persist desired control state: %w", err)
	}
	var err error
	if cfg.ControlVersion < 2 {
		err = applyBlock(ctx, cfg, controlCommand{Version: 1, ID: c.ID, Target: cfg.Target, Action: blockEgress})
		c.Actions = []ActionResult{{Action: blockEgress, State: "unknown"}}
		if err == nil {
			c.Actions[0].State = "applied"
		}
	} else {
		c.Capabilities, c.Actions, err = l.tripV2(ctx, cfg, c)
	}
	c.Checked, c.Error, c.State = l.now().UTC(), "", "block_verified"
	if err != nil {
		c.Error, c.State = err.Error(), "block_unconfirmed"
	}
	if saveErr := l.saveControl(*c); saveErr != nil {
		return fmt.Errorf("persist control result: %w", saveErr)
	}
	return err
}

// ResumeGuard is an explicit operator action. Guard remains latched across a daily reset
// and reasserts a block on restart if an interrupted resume never reached a resolved state.
func (l *Ledger) ResumeGuard(ctx context.Context, cfg Config) error {
	s, err := l.Status()
	if err != nil {
		return err
	}
	if s.Mode != "guard" || cfg.ControlVersion != 2 || s.Control == nil || s.Control.State == "resolved" {
		return errors.New("resume requires an unresolved v2 guard incident")
	}
	if s.tripReason() != "" || s.Unsettled > 0 {
		return errors.New("resolve exhausted budgets and unsettled usage before resuming")
	}
	c := s.Control
	c.restoreThawRequirement()
	c.State = "recovering"
	if err := l.saveControl(*c); err != nil {
		return err
	}
	actions := []string{allowEgress}
	if *c.ThawRequired {
		actions = []string{thawTarget, allowEgress}
	}
	c.Capabilities, c.Actions, err = runRecovery(ctx, cfg, c.ID+"/resume", actions)
	c.Checked, c.Error = l.now().UTC(), ""
	if err == nil {
		c.State = "resolved"
	} else {
		c.Error = err.Error()
		// Keep the recovery pending with its exact outcome for the operator.
	}
	if saveErr := l.saveControl(*c); saveErr != nil {
		return saveErr
	}
	return err
}

// Older incidents only kept the last reply. A local unsupported result
// on the trip itself proves that freeze was omitted from that plan. Missing
// replies, interrupted trips and recovery results cannot provide that proof.
func (c *ControlStatus) restoreThawRequirement() {
	if c.ThawRequired != nil {
		return
	}
	required := c.Freeze
	if c.State == "block_unconfirmed" && slices.Contains(c.Actions, ActionResult{freezeTarget, "unsupported"}) {
		required = false
	}
	c.ThawRequired = &required
}

// CheckGuardCapabilities also powers the read-only doctor command. Never
// apply a restriction for which the executor has no matching undo action.
func CheckGuardCapabilities(caps []string, freeze bool) error {
	actions := []string{blockEgress, allowEgress}
	if freeze {
		actions = append(actions, freezeTarget, thawTarget)
	}
	for _, action := range actions {
		if !slices.Contains(caps, action) {
			return fmt.Errorf("executor lacks required capability %s", action)
		}
	}
	return nil
}

func (l *Ledger) tripV2(ctx context.Context, cfg Config, c *ControlStatus) ([]string, []ActionResult, error) {
	caps, err := ProbeControl(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	if err := CheckGuardCapabilities(caps, false); err != nil {
		return caps, []ActionResult{{blockEgress, "unsupported"}}, err
	}
	actions := []string{blockEgress}
	var degraded error
	if c.Freeze {
		degraded = CheckGuardCapabilities(caps, true)
		if degraded == nil {
			actions = append(actions, freezeTarget)
			if !*c.ThawRequired {
				// Persist before sending: even a crash or a lost ACK must
				// leave the next resume on the conservative path.
				*c.ThawRequired = true
				if err := l.saveControl(*c); err != nil {
					return caps, nil, fmt.Errorf("persist freeze intent: %w", err)
				}
			}
		}
	}
	if c.behaviorOnly() && !l.now().Before(c.Behavior.Binding.ExpiresAt) {
		return caps, nil, errors.New("task binding expired during control probe")
	}
	results, err := sendPlan(ctx, cfg, c.ID+"/block", actions)
	if degraded != nil {
		// Preserve the network protection and report the incomplete trip.
		results = append(results, ActionResult{freezeTarget, "unsupported"})
		err = errors.Join(err, degraded)
	}
	return caps, results, err
}

// Recovery is all-or-nothing at dispatch. Never send allow while a
// required thaw is unavailable.
func runRecovery(ctx context.Context, cfg Config, id string, actions []string) ([]string, []ActionResult, error) {
	caps, err := ProbeControl(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	var missing []ActionResult
	for _, action := range actions {
		if !slices.Contains(caps, action) {
			missing = append(missing, ActionResult{action, "unsupported"})
		}
	}
	if len(missing) > 0 {
		return caps, missing, fmt.Errorf("executor lacks required recovery capability %s", missing[0].Action)
	}
	results, err := sendPlan(ctx, cfg, id, actions)
	return caps, results, err
}

func sendPlan(ctx context.Context, cfg Config, id string, actions []string) ([]ActionResult, error) {
	ack, err := requestControl(ctx, cfg, commandV2{ID: id + planSuffix(actions), Target: cfg.Target, Type: "ensure", Actions: actions})
	if err != nil {
		return unknownControlResults(actions), err
	}
	if len(ack.Actions) != len(actions) {
		return unknownControlResults(actions), errors.New("executor returned incomplete action results")
	}
	for i, a := range ack.Actions {
		if a.Action != actions[i] || (a.State != "applied" && a.State != "failed" && a.State != "accepted" && a.State != "unknown") {
			return unknownControlResults(actions), errors.New("executor returned mismatched action results")
		}
	}
	for _, a := range ack.Actions {
		if a.State != "applied" {
			return ack.Actions, fmt.Errorf("executor did not verify %s", a.Action)
		}
	}
	return ack.Actions, nil
}

func unknownControlResults(actions []string) []ActionResult {
	results := make([]ActionResult, 0, len(actions))
	for _, action := range actions {
		results = append(results, ActionResult{Action: action, State: "unknown"})
	}
	return results
}

func planSuffix(actions []string) string {
	return "/" + strings.Join(actions, "+")
}

func (l *Ledger) Incidents() ([]ControlStatus, error) {
	history := make([]ControlStatus, 0)
	err := l.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(controlHistory)
		if b == nil {
			return nil
		}
		cursor := b.Cursor()
		for key, raw := cursor.Last(); key != nil && len(history) < 50; key, raw = cursor.Prev() {
			var c ControlStatus
			if err := json.Unmarshal(raw, &c); err != nil {
				return err
			}
			history = append(history, c)
		}
		return nil
	})
	return history, err
}

func ProbeControl(ctx context.Context, cfg Config) ([]string, error) {
	if cfg.ControlVersion != 2 {
		return nil, errors.New("capability handshake requires control protocol v2")
	}
	ack, err := requestControl(ctx, cfg, commandV2{ID: newID(), Target: cfg.Target, Type: "capabilities"})
	if err != nil {
		return nil, err
	}
	if ack.Actions != nil || len(ack.Capabilities) > 32 {
		return nil, errors.New("invalid capabilities reply")
	}
	return ack.Capabilities, nil
}

func requestControl(ctx context.Context, cfg Config, cmd commandV2) (replyV2, error) {
	cmd.Version, cmd.Deadline = 2, time.Now().UTC().Add(2*time.Second)
	var ack replyV2
	if err := exchangeControl(ctx, cfg, cmd, &ack); err != nil {
		return ack, err
	}
	if ack.Version != 2 || ack.ID != cmd.ID || ack.Target != cmd.Target {
		return ack, errors.New("executor acknowledgement does not match command or target")
	}
	return ack, nil
}

func exchangeControl(ctx context.Context, cfg Config, cmd, ack any) error {
	dir, err := os.Stat(filepath.Dir(cfg.ControlSocket))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return errors.New("control socket requires a private parent directory")
	}
	entry, err := os.Lstat(cfg.ControlSocket)
	if err != nil || entry.Mode()&os.ModeSocket == 0 {
		return errors.New("control socket unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", cfg.ControlSocket)
	if err != nil {
		return err
	}
	defer conn.Close()
	uid := uint32(os.Geteuid())
	if cfg.ControlPeerUID != nil {
		uid = *cfg.ControlPeerUID
	}
	if err := verifyPeer(conn.(*net.UnixConn), uid); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := json.NewEncoder(conn).Encode(cmd); err != nil {
		return err
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, maxControlFrame), maxControlFrame)
	if !scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("control acknowledgement interrupted: %w", err)
		}
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("cannot read control acknowledgement: %w", err)
		}
		return errors.New("missing control acknowledgement")
	}
	return decodeFrame(scanner.Bytes(), ack)
}
