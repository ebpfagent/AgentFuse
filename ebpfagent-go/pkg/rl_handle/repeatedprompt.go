package rl_handle

import (
	"context"
	"errors"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

var (
	ErrRepeatedOperation  = errors.New("连续记录中同一系统操作次数超过阈值")
	ErrOperationBurst     = errors.New("窗口内同一系统操作累计次数达到阈值")
	ErrSamePromptExceeded = ErrRepeatedOperation // legacy aliases
	ErrTotalLoopExceeded  = ErrOperationBurst
	errCycle              = errors.New("观察到重复的系统操作序列")
	errMissing            = errors.New("缺少主体、次数或操作目标，无法判断")
)

type RepeatedOperation struct {
	*windows
	limits limits
}

type Waste = RepeatedOperation

func NewWaste(cfg *settings.DetectConfig) *Waste { return NewRepeatedOperation(cfg) }
func NewRepeatedOperation(cfg *settings.DetectConfig) *RepeatedOperation {
	n := cfg.CycleRepeats
	if n == 0 {
		n = 3
	}
	return &RepeatedOperation{newWindows(cfg.LogicWindow), limits{
		run:    rule{"system.repeated", ErrRepeatedOperation, cfg.MaxSamePrompt},
		target: rule{"system.burst", ErrOperationBurst, cfg.MaxTotalLoops}, strictRun: true, cycles: n}}
}

func (w *RepeatedOperation) Init(context.Context) error { return nil }
func (w *RepeatedOperation) DealEvent(ctx context.Context, e *model.AggregatedEvent) error {
	if e.V2 != nil {
		name := e.SyscallName()
		if name == "unknown" {
			w.windows.gap(e)
			return nil
		}
		if e.V2.Kind != model.ProcessEventKind || name == model.ThreadExit {
			return nil
		}
		// Only the type sequence is observable. No path/FD equivalence.
		return w.windows.observe(e, solution.Arrival(ctx), fingerprint(name, ""), limits{cycles: w.limits.cycles})
	}
	switch e.SyscallName() {
	case "openat", "unlinkat", "execve":
		if e.Path == "" || e.Count == 0 || !e.Subject().Valid() {
			w.windows.Interrupt(e, solution.MissingField, solution.Arrival(ctx))
			return insufficient("system.missing", errMissing)
		}
		return w.windows.observe(e, solution.Arrival(ctx), fingerprint(e.SyscallName(), e.Path), w.limits)
	default:
		w.windows.gap(e)
		return nil
	}
}

func (*RepeatedOperation) DetectorID() string { return "system" }

func (w *RepeatedOperation) Interrupt(e *model.AggregatedEvent, reason solution.EvidenceReason, at time.Time) {
	if e.V2 != nil {
		w.windows.Interrupt(e, reason, at)
		return
	}
	switch e.SyscallName() {
	case "openat", "unlinkat", "execve":
		w.windows.Interrupt(e, reason, at)
	default:
		w.windows.gap(e)
	}
}
