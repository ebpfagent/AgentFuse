package rl_handle

import (
	"context"
	"errors"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

var (
	errIORequests      = errors.New("进程的 read/write 请求次数达到阈值，实际传输量与结果未知")
	ErrIOCountExceeded = errors.New("窗口内同一文件连续同类 IO 次数达到阈值")
	ErrTotalIOExceeded = errors.New("窗口内 IO 总次数达到阈值")
)

type IOWaste struct {
	*windows
	repeat, total int
}

func NewIOWaste(cfg *settings.DetectConfig) *IOWaste {
	return &IOWaste{newWindows(cfg.ResourceWindow), cfg.MaxIOCounts, cfg.MaxTotalIO}
}

func (w *IOWaste) Init(context.Context) error { return nil }

func (w *IOWaste) DealEvent(ctx context.Context, e *model.AggregatedEvent) error {
	return w.ObserveIO(ctx, e, e.SyscallName())
}

// ObserveIO is for sources that actually identify read/write. The current
// numeric protocol supplies neither operation.
func (w *IOWaste) ObserveIO(ctx context.Context, e *model.AggregatedEvent, op string) error {
	if op != "read" && op != "write" {
		return nil
	}
	if e.V2 != nil {
		if w.total <= 0 {
			return nil
		}
		return w.windows.observe(e, solution.Arrival(ctx), 0, limits{total: rule{"io.requests", errIORequests, w.total}})
	}
	if e.Path == "" {
		w.windows.Interrupt(e, solution.MissingField, solution.Arrival(ctx))
		return insufficient("io.missing", errMissing)
	}
	return w.windows.observe(e, solution.Arrival(ctx), fingerprint(op, e.Path), limits{run: rule{"io.repeated", ErrIOCountExceeded, w.repeat}, total: rule{"io.total", ErrTotalIOExceeded, w.total}})
}

func (*IOWaste) DetectorID() string { return "io" }
