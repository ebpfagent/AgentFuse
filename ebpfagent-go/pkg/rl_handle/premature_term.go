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

type activity struct {
	sync.Mutex
	seen map[model.Subject]time.Time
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
		p.shards[i].seen = make(map[model.Subject]time.Time)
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
	s.seen[k] = solution.Arrival(ctx)
	return nil
}

func (p *PrematureTermDetector) Check(now time.Time, emit func(model.Subject, solution.DetectionResult)) {
	for i := range p.shards {
		s := &p.shards[i]
		var idle []model.Subject
		s.Lock()
		for k, at := range s.seen {
			if now.Sub(at) >= p.silenceThresh {
				idle = append(idle, k)
				delete(s.seen, k)
			}
		}
		s.Unlock()
		for _, k := range idle {
			emit(k, solution.DetectionResult{RuleID: "process.silence", Cause: ErrPrematureTerm, Category: solution.AlertLogic, Severity: solution.SevLow, Message: ErrPrematureTerm.Error(), Window: p.silenceThresh, DetectedAt: now})
		}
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
