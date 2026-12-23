package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/repo/maprepo"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func process(start, seq uint64, op string) model.AggregatedEvent {
	m := &model.Metadata{Kind: model.ProcessEventKind, Key: model.ProcessKey{BootID: "boot-a", TGID: 100, ProcessStartBoottimeNs: start}, StreamID: "stream", Sequence: seq, EventType: op, TID: 100, EventMonotonicNs: &seq}
	e := model.AggregatedEvent{V2: m, Count: 1}
	if op == model.ProcessExit || op == model.FuseTriggered {
		m.Kind = op
		m.EventType = ""
		e.Count = 0
	}
	if op == model.ThreadExit {
		e.Count = 0
	}
	return e
}

func TestExitBarrierAndReuse(t *testing.T) {
	m := maprepo.New()
	defer m.Shutdown(t.Context())
	first, release := make(chan struct{}), make(chan struct{})
	d := detector(func(ctx context.Context, e *model.AggregatedEvent) error {
		if e.V2.Sequence == 1 {
			close(first)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	idle := rl_handle.NewPrematureTermDetector(m, 1)
	p := New(m, nil, nil, []solution.Dealwith{d, idle}, 0, 4, false, Options{QueueSize: 32, ReservedPercent: 25})
	a := process(1000, 1, "write")
	b := process(2000, 5, "write")
	p.Submit(t.Context(), a)
	<-first
	for _, e := range []model.AggregatedEvent{process(1000, 2, "read"), process(1000, 3, model.ThreadExit), process(1000, 4, model.ProcessExit), b, process(1000, 6, "write"), process(1000, 7, model.ProcessExit), process(2000, 8, "write")} {
		if err := p.Submit(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	close(release)
	p.Close()
	if got, _ := m.Get(t.Context(), a.Subject()); got != nil {
		t.Fatal(got)
	}
	if got, _ := m.Get(t.Context(), b.Subject()); got == nil {
		t.Fatal("new instance removed")
	}
	s := p.Lifecycle()
	if s.Created != 2 || s.Active != 1 || s.Exited != 1 || s.Late != 1 || s.DuplicateExits != 1 || s.ThreadExits != 1 || p.Health()[0].Calls != 4 {
		t.Fatal(s, p.Health())
	}
	idle.Check(time.Now().Add(time.Minute), func(k model.Subject, _ solution.DetectionResult) {
		if k != b.Subject() {
			t.Fatal(k)
		}
	})
}

func TestTombstoneBoundaries(t *testing.T) {
	now := time.Now()
	p := New(nil, nil, nil, nil, 0, 1, false, Options{Now: func() time.Time { return now }, MaxTombstones: 1, TombstoneTTL: time.Second, IdleTTL: time.Minute})
	defer p.Close()
	send := func(s, n uint64, op string) { e := process(s, n, op); p.ProcessEvent(t.Context(), &e) }
	send(1, 1, model.ProcessExit)
	send(1, 2, "write")
	if s := p.Lifecycle(); s.Late != 1 || s.Active != 0 {
		t.Fatal(s)
	}
	send(2, 3, model.ProcessExit)
	if s := p.Lifecycle(); s.Tombstones != 1 || s.TombstoneEvicted != 1 {
		t.Fatal(s)
	}
	now = now.Add(time.Second)
	send(2, 4, "write")
	send(2, 5, model.ThreadExit)
	if s := p.Lifecycle(); s.Active != 1 || s.Tombstones != 0 || s.TombstoneExpired != 1 {
		t.Fatal(s)
	}
	now = now.Add(time.Hour)
	send(3, 6, "read")
	if s := p.Lifecycle(); s.Active != 1 || s.Expired != 1 {
		t.Fatal(s)
	}
}

func TestIdleMaintenanceWithoutExit(t *testing.T) {
	now := time.Now()
	repo := maprepo.New()
	defer repo.Shutdown(t.Context())
	p := New(repo, nil, nil, nil, 0, 1, false, Options{Now: func() time.Time { return now }, IdleTTL: time.Minute})
	defer p.Close()
	e := process(1, 1, "read")
	p.ProcessEvent(t.Context(), &e)
	now = now.Add(time.Hour)
	p.Maintain()
	end := time.Now().Add(time.Second)
	for {
		v, _ := repo.Get(t.Context(), e.Subject())
		if v == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("idle state retained")
		}
		time.Sleep(time.Millisecond)
	}
	if s := p.Lifecycle(); s.Expired != 1 || s.Exited != 0 || s.Tombstones != 0 || s.Active != 0 {
		t.Fatal(s)
	}
}

type cleanupFault struct{ detector }

func (cleanupFault) OnProcessExit(context.Context, model.Subject) error { panic("failed hook") }

func TestCleanupFaultIsolated(t *testing.T) {
	m := maprepo.New()
	defer m.Shutdown(t.Context())
	d := rl_handle.NewPrematureTermDetector(m, 1)
	p := New(m, nil, nil, []solution.Dealwith{cleanupFault{func(context.Context, *model.AggregatedEvent) error { return nil }}, d}, 0, 1, false)
	for _, e := range []model.AggregatedEvent{process(1, 1, "read"), process(1, 2, model.ProcessExit), process(1, 3, "write")} {
		p.ProcessEvent(t.Context(), &e)
	}
	p.Close()
	if s := p.Lifecycle(); s.Late != 1 || s.CleanupFailures != 1 || p.Stats().Failed != 1 || p.Health()[0].Calls != 1 {
		t.Fatal(s, p.Stats())
	}
	d.Check(time.Now().Add(time.Hour), func(model.Subject, solution.DetectionResult) { t.Fatal("cleanup aborted") })
}
