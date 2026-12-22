// Package pipeline dispatches each process to one FIFO worker.
package pipeline

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

type Options struct {
	Health            settings.HealthConfig
	DisableMonitoring bool // comparison benchmarks only
	ReservedPercent   int  // zero retains the shared FIFO scheduler
	QueueSize         int
	Timeout           time.Duration
}

type item struct {
	reserved bool
	ctx      context.Context
	event    model.AggregatedEvent
	at       time.Time
	done     chan struct{}
}

type Pipeline struct {
	mapper        solution.AgentMapper
	checks        []check
	eventTimeouts atomic.Uint64
	printer       solution.Printer
	minAlertLevel solution.Severity
	promptContext bool
	timeout       time.Duration
	queues        []worker
	started       time.Time
	depth, peak   atomic.Int64
	slots         chan struct{}
	gate          sync.RWMutex
	closed        bool
	workers       sync.WaitGroup

	received, processed, failed, unknown atomic.Uint64
	faults, incomplete, blocked          atomic.Uint64
	latency                              latency
}

func New(mapper solution.AgentMapper, printer solution.Printer, solvers []solution.Solver, dealers []solution.Dealwith, minSev solution.Severity, workers int, promptContext bool, opts ...Options) *Pipeline {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.QueueSize <= 0 {
		o.QueueSize = 32
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	p := &Pipeline{
		mapper: mapper, printer: printer,
		minAlertLevel: minSev, promptContext: promptContext, timeout: o.Timeout,
		queues: make([]worker, max(workers, 1)), started: time.Now(),
	}
	p.register(o, solvers, dealers)
	n := len(p.queues)
	reserve := 0
	if o.ReservedPercent > 0 && n > 1 && o.QueueSize >= n {
		reserve = max(1, o.QueueSize*min(o.ReservedPercent, 100)/100/n)
	}
	shared := o.QueueSize - reserve*n
	p.slots = make(chan struct{}, shared)
	for i := range p.queues {
		w := &p.queues[i]
		w.inbox = make(chan item, shared+reserve)
		if reserve > 0 {
			w.reserved = make(chan struct{}, reserve)
		}
		if o.ReservedPercent > 0 {
			w.pending = newPending(cap(w.inbox))
		}
		p.workers.Go(func() { p.work(w) })
	}
	return p
}

// Close drains all accepted items, including synchronous callers.
func (p *Pipeline) Close() {
	p.gate.Lock()
	if !p.closed {
		p.closed = true
		for i := range p.queues {
			close(p.queues[i].inbox)
		}
	}
	p.gate.Unlock()
	p.workers.Wait()
}

// Submit blocks when both the target reserve and shared pool are full. Input order is the send order
// of the single ingress reader. Concurrent callers must order related events.
func (p *Pipeline) Submit(ctx context.Context, e model.AggregatedEvent) error {
	return p.enqueue(item{ctx: ctx, event: e, at: time.Now()})
}

// ProcessEvent retains the original synchronous API.
func (p *Pipeline) ProcessEvent(ctx context.Context, e *model.AggregatedEvent) {
	done := make(chan struct{})
	if p.enqueue(item{ctx: ctx, event: *e, at: time.Now(), done: done}) == nil {
		<-done
	}
}

func (p *Pipeline) enqueue(v item) error {
	p.gate.RLock()
	defer p.gate.RUnlock()
	if p.closed {
		return errors.New("pipeline closed")
	}
	p.received.Add(1)
	if v.event.SyscallName() == "unknown" {
		p.unknown.Add(1)
	}
	if err := v.ctx.Err(); err != nil {
		return err
	}
	w := &p.queues[v.event.Subject().Hash()%uint64(len(p.queues))]
	w.received.Add(1)
	if err := p.admit(w, &v); err != nil {
		return err
	}
	maximum(&p.peak, p.depth.Add(1))
	maximum(&w.peak, w.depth.Add(1))
	w.inbox <- v
	return nil
}

type Stats struct {
	EventTimeouts                                     uint64
	Received, Processed, Failed, Unfinished           uint64
	Unknown, DetectorFaults, Incomplete, Backpressure uint64
	Queue, Peak                                       int
	Average, P95, P99                                 time.Duration
}

func (p *Pipeline) Stats() Stats {
	s := Stats{EventTimeouts: p.eventTimeouts.Load(),
		Processed: p.processed.Load(), Failed: p.failed.Load(), Unknown: p.unknown.Load(),
		DetectorFaults: p.faults.Load(), Incomplete: p.incomplete.Load(),
		Backpressure: p.blocked.Load(), Queue: int(p.depth.Load()), Peak: int(p.peak.Load()),
	}
	s.Received = p.received.Load()
	s.Unfinished = s.Received - s.Processed - s.Failed
	s.Average, s.P95, s.P99 = p.latency.summary()
	return s
}

func (p *Pipeline) process(v *item, w *worker) {
	deadline := time.Now().Add(p.timeout)
	if upstream, ok := v.ctx.Deadline(); ok && upstream.Before(deadline) {
		deadline = upstream
	}
	base := &callBudget{parent: v.ctx, deadline: deadline}
	defer base.stop()
	ctx := &solution.EventContext{Context: base, Arrival: v.at}
	e := &v.event
	failed := false
	defer func() {
		if recover() != nil {
			p.faults.Add(1)
			failed = true
		}
		if v.ctx.Err() != nil {
			return
		} // interrupted events remain unfinished
		if base.Err() != nil {
			p.eventTimeouts.Add(1)
			failed = true
		}
		if failed {
			w.failed.Add(1)
			p.failed.Add(1)
		} else {
			w.processed.Add(1)
			p.processed.Add(1)
		}
		p.latency.record(time.Since(v.at))
	}()
	if e.SyscallName() == "unknown" && p.minAlertLevel == solution.SevInfo {
		p.emit(ctx, e, solution.DetectionResult{RuleID: "input.unknown", Status: solution.EvidenceUnknown, Reasons: []solution.EvidenceReason{solution.Unsupported}, Category: solution.AlertResource, Message: "未支持的事件类型"})
	}
	if p.mapper != nil && e.Subject().Valid() {
		prompt := ""
		if p.promptContext && e.EventType == 6 && e.SSLDirection == model.SSLDirPrompt {
			prompt = strings.Clone(e.SSLData[:min(len(e.SSLData), 4096)])
		}
		if err := p.mapper.Isolation(ctx, e.Comm, e.PID, prompt, 0); err != nil {
			failed = true
		}
	}
	for i := range p.checks {
		if !p.detect(ctx, v, &p.checks[i]) {
			failed = true
		}
	}
}

// Limit even malformed or cyclic error trees from extensions.
func (p *Pipeline) results(ctx context.Context, e *model.AggregatedEvent, err error, res *outcome, left *int) {
	if *left <= 0 {
		res.failed = true
		return
	}
	*left--
	switch v := err.(type) {
	case nil:
		return
	case *solution.DetectionResult:
		if v == nil {
			res.failed = true
			return
		}
		normalized := *v
		normalized.NormalizeEvidence()
		if normalized.Incomplete {
			res.insufficient = true
		}
		if !normalized.Incomplete || normalized.Status == solution.EvidencePartial {
			res.hit = true
		}
		p.emit(ctx, e, normalized)
		return
	case interface{ Unwrap() []error }:
		for _, child := range v.Unwrap() {
			if *left == 0 {
				res.failed = true
				break
			}
			p.results(ctx, e, child, res, left)
		}
		return
	case interface{ Unwrap() error }:
		if cause := v.Unwrap(); cause != nil {
			p.results(ctx, e, cause, res, left)
			return
		}
	}
	res.failed = true
}

func (p *Pipeline) emit(ctx context.Context, e *model.AggregatedEvent, r solution.DetectionResult) {
	r.NormalizeEvidence()
	if r.Incomplete {
		p.incomplete.Add(1)
	}
	if r.Severity < p.minAlertLevel || ctx.Err() != nil || p.printer == nil {
		return
	}
	if r.DetectedAt.IsZero() {
		r.DetectedAt = time.Now()
	}
	if out, ok := p.printer.(solution.ResultPrinter); ok {
		out.PrintResult(ctx, e, r)
	} else {
		p.printer.Print(ctx, e, r.Message, r.Severity, r.Category)
	}
}
