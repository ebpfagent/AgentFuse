package wallet

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// BehaviorEvidence is kept in the local incident ledger only. The Rust
// command continues to address the pre-registered target in the guard config.
type BehaviorEvidence struct {
	Binding   model.TaskBinding `json:"binding"`
	Rule      string            `json:"rule_id"`
	TGID      uint32            `json:"tgid"`
	Start     uint64            `json:"process_start_boottime_ns"`
	EventNS   uint64            `json:"event_monotonic_ns"`
	Sequence  uint64            `json:"sequence"`
	Observed  uint64            `json:"observed"`
	Threshold uint64            `json:"threshold"`
	Window    time.Duration     `json:"window_ns"`
}

func (c Config) validateBehavior() error {
	for i, rule := range c.BehaviorBlockRules {
		switch rule {
		case "network.port_attempts", "io.requests", "system.syscall_period":
		default:
			return errors.New("unknown behavior_block_rules entry")
		}
		if c.ControlVersion != 2 || slices.Contains(c.BehaviorBlockRules[:i], rule) {
			return errors.New("behavior_block_rules requires distinct rules and control_version 2")
		}
	}
	return nil
}

// A guard owns exactly one target. Only explicit offline resume can clear
// its latch, so one mailbox slot suffices for all concurrent detector hits.
type BehaviorGuard struct {
	binding model.TaskBinding
	rules   []string
	once    sync.Once
	trips   chan BehaviorEvidence
}

func NewBehaviorGuard(cfg Config, bindings model.TaskBindings) (*BehaviorGuard, error) {
	if err := cfg.validateBehavior(); err != nil {
		return nil, err
	}
	if len(cfg.BehaviorBlockRules) == 0 {
		return nil, errors.New("guard event input requires explicit behavior_block_rules")
	}
	for _, b := range bindings {
		if b.Target == cfg.Target {
			if !time.Now().Before(b.ExpiresAt) {
				return nil, errors.New("guard task binding expired")
			}
			return &BehaviorGuard{binding: b, rules: slices.Clone(cfg.BehaviorBlockRules), trips: make(chan BehaviorEvidence, 1)}, nil
		}
	}
	return nil, errors.New("no trusted task binding for guard target")
}

func (g *BehaviorGuard) OnAlert(e *model.AggregatedEvent, r solution.DetectionResult) {
	m := e.V2
	if m == nil || m.Kind != model.ProcessEventKind || m.EventType == model.ThreadExit || e.SyscallName() == "unknown" || e.Count != 1 ||
		m.TaskStatus != model.TaskVerified || g.binding.Verify(m, time.Now()) != model.TaskVerified ||
		r.Incomplete || r.Status != solution.EvidenceComplete || r.Measurement != solution.Exact || len(r.Reasons) != 0 ||
		r.Level != solution.EvidenceSystem || r.Category != solution.AlertResource || r.Window <= 0 || r.Threshold == 0 || r.Observed < r.Threshold ||
		!slices.Contains(g.rules, r.RuleID) {
		return
	}
	switch r.RuleID {
	case "network.port_attempts":
		if m.EventType != "connect" || m.DstPort == nil || *m.DstPort == 0 || r.Observed <= r.Threshold {
			return
		}
	case "io.requests":
		if m.EventType != "read" && m.EventType != "write" {
			return
		}
	case "system.syscall_period":
		if len(r.Evidence) != 1 || r.Evidence[0].Kind != "period" || r.Evidence[0].Value < 2 {
			return
		}
	default:
		return
	}
	g.once.Do(func() {
		g.trips <- BehaviorEvidence{Binding: g.binding, Rule: r.RuleID, TGID: m.Key.TGID, Start: m.Key.ProcessStartBoottimeNs, EventNS: *m.EventMonotonicNs, Sequence: m.Sequence, Observed: r.Observed, Threshold: r.Threshold, Window: r.Window}
	})
}

// CloseInput follows pipeline.Close, after all worker callbacks have returned.
func (g *BehaviorGuard) CloseInput() { close(g.trips) }

func (g *BehaviorGuard) Run(ctx context.Context, ledger *Ledger, input io.Reader) error {
	s, err := ledger.Status()
	if err != nil {
		return err
	}
	if s.Mode != "guard" || s.Target != g.binding.Target || ledger.cfg.ControlVersion != 2 {
		return errors.New("behavior guard requires a matching v2 guard ledger")
	}
	return runTelemetry(ctx, "guard", ledger.cfg, ledger, input, g)
}

func (g *BehaviorGuard) authorized(c *ControlStatus, cfg Config, now time.Time) bool {
	b := c.Behavior
	return g != nil && cfg.ControlVersion == 2 && g.binding.Target == cfg.Target && b.Binding == g.binding &&
		now.Before(g.binding.ExpiresAt) && slices.Contains(g.rules, b.Rule) && slices.Contains(cfg.BehaviorBlockRules, b.Rule)
}
