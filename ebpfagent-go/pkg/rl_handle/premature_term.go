package rl_handle

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

var ErrPrematureTerm = errors.New("未观察到新的进程事件，任务状态未知")

type observation struct {
	at   time.Time
	meta *model.Metadata
}
type activity struct {
	sync.Mutex
	emit sync.Mutex
	seen map[model.Subject]observation
}

type PrematureTermDetector struct {
	shards        [windowShards]activity
	silenceThresh time.Duration
}

func NewPrematureTermDetector(_ solution.AgentMapper, seconds int) *PrematureTermDetector {
	if seconds <= 0 {
		seconds = 30
	}
	p := &PrematureTermDetector{silenceThresh: time.Duration(seconds) * time.Second}
	for i := range p.shards {
		p.shards[i].seen = make(map[model.Subject]observation)
	}
	return p
}

// The main status ticker owns expiry. No detached logging goroutine.
func (p *PrematureTermDetector) Init(context.Context) error { return nil }
func (p *PrematureTermDetector) DealEvent(ctx context.Context, e *model.AggregatedEvent) error {
	k := e.Subject()
	if !k.Valid() {
		return nil
	}
	s := &p.shards[k.Hash()%windowShards]
	s.Lock()
	defer s.Unlock()
	if _, ok := s.seen[k]; !ok && len(s.seen) >= detectorStateLimit/windowShards {
		return insufficient("silence.capacity", ErrWindowCapacity)
	}
	s.seen[k] = observation{solution.Arrival(ctx), e.V2}
	return nil
}

func (p *PrematureTermDetector) Check(now time.Time, emit func(model.Subject, solution.DetectionResult)) {
	p.CheckEvent(now, func(e model.AggregatedEvent, r solution.DetectionResult) { emit(e.Subject(), r) })
}

// Use the last observed task context for diagnostics only. Silence never trips guard.
func (p *PrematureTermDetector) CheckEvent(now time.Time, emit func(model.AggregatedEvent, solution.DetectionResult)) {
	for i := range p.shards {
		s := &p.shards[i]
		s.emit.Lock()
		var idle []model.AggregatedEvent
		s.Lock()
		for k, last := range s.seen {
			if now.Sub(last.at) >= p.silenceThresh {
				e := model.AggregatedEvent{PID: k.PID, Comm: k.Comm}
				if m := last.meta; m != nil {
					e.V2 = &model.Metadata{Key: k.ProcessKey, TaskID: m.TaskID, TaskStatus: m.TaskStatus, CgroupID: m.CgroupID, EventMonotonicNs: m.EventMonotonicNs}
				}
				idle = append(idle, e)
				delete(s.seen, k)
			}
		}
		s.Unlock()
		for _, e := range idle {
			emit(e, solution.DetectionResult{RuleID: "process.silence", Cause: ErrPrematureTerm, Category: solution.AlertLogic, Severity: solution.SevLow, Message: ErrPrematureTerm.Error(), Window: p.silenceThresh, DetectedAt: now})
		}
		s.emit.Unlock()
	}
}

func (*PrematureTermDetector) DetectorID() string { return "silence" }

func (p *PrematureTermDetector) Interrupt(e *model.AggregatedEvent, _ solution.EvidenceReason, _ time.Time) {
	k := e.Subject()
	s := &p.shards[k.Hash()%windowShards]
	s.Lock()
	delete(s.seen, k)
	s.Unlock()
}
