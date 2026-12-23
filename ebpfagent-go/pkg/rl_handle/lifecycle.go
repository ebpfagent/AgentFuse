package rl_handle

import (
	"context"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func (w *windows) OnStreamGap(e *model.AggregatedEvent, reason solution.EvidenceReason, at time.Time) {
	w.Interrupt(e, reason, at)
}

func (w *windows) OnProcessExit(_ context.Context, k model.Subject) error {
	w.OnTaskChange(k)
	return nil
}

func (w *windows) OnTaskChange(k model.Subject) {
	s := w.shard(k)
	s.Lock()
	defer s.Unlock()
	if s.processes[k] != nil {
		delete(s.processes, k)
		w.active.Add(-1)
	}
	delete(s.summaries, k)
}

func (g *GoalAnchor) OnProcessExit(_ context.Context, k model.Subject) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.deviationCount, k)
	delete(g.expectedPatterns, k)
	return nil
}

func (v *InfoVerifier) OnProcessExit(_ context.Context, k model.Subject) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for path := range v.paths[k] {
		delete(v.resourceAccess, path)
	}
	delete(v.paths, k)
	return nil
}

func (p *PrematureTermDetector) OnProcessExit(_ context.Context, k model.Subject) error {
	s := &p.shards[k.Hash()%windowShards]
	s.emit.Lock()
	defer s.emit.Unlock()
	s.Lock()
	delete(s.seen, k)
	s.Unlock()
	return nil
}
