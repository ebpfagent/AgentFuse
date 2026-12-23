package pipeline

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

type detector func(context.Context, *model.AggregatedEvent) error

func (d detector) Init(context.Context) error                                  { return nil }
func (d detector) DealEvent(c context.Context, e *model.AggregatedEvent) error { return d(c, e) }
func testPipe(d detector, n, q int) *Pipeline {
	return New(nil, discardedAlert{}, nil, []solution.Dealwith{d}, 0, n, false, Options{QueueSize: q})
}

func TestShardOrderAndDrain(t *testing.T) {
	var last [129]uint64
	var bad atomic.Bool
	p := testPipe(func(_ context.Context, e *model.AggregatedEvent) error {
		if last[e.PID]+1 != e.Count {
			bad.Store(true)
		}
		last[e.PID] = e.Count
		return nil
	}, 4, 8)
	var sent [129]uint64
	for i := range 20000 {
		pid := 1
		if i%5 == 0 {
			pid = i%128 + 1
		}
		sent[pid]++
		if err := p.Submit(t.Context(), model.AggregatedEvent{EventType: 2, Comm: "app", PID: uint32(pid), Count: sent[pid]}); err != nil {
			t.Fatal(err)
		}
	}
	p.Close()
	if s := p.Stats(); bad.Load() || last != sent || s.Processed != 20000 || s.Unfinished != 0 || s.Peak > 8 || s.P99 < s.P95 {
		t.Fatal(s)
	}
	if p.Submit(t.Context(), model.AggregatedEvent{}) == nil {
		t.Fatal("accepted after close")
	}
}

func TestConcurrentShards(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	a := model.AggregatedEvent{Comm: "x", PID: 1}
	b := a
	for a.Subject().Hash()%2 == b.Subject().Hash()%2 {
		b.PID++
	}
	p := testPipe(func(ctx context.Context, e *model.AggregatedEvent) error {
		if e.PID == 1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-done:
			}
		} else {
			close(done)
		}
		return nil
	}, 2, 3)
	for _, e := range []model.AggregatedEvent{a, a, a, b} {
		if err := p.Submit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	p.Close()
	if s := p.Stats(); s.Processed != 4 || s.Unknown != 4 {
		t.Fatal(s)
	}
}

func TestBackpressureCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	p := testPipe(func(c context.Context, _ *model.AggregatedEvent) error { close(started); <-c.Done(); return c.Err() }, 1, 1)
	e := model.AggregatedEvent{}
	p.Submit(ctx, e)
	<-started
	p.Submit(ctx, e)
	blocked := make(chan error, 1)
	go func() { blocked <- p.Submit(ctx, e) }()
	deadline := time.Now().Add(time.Second)
	for p.Stats().Backpressure == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if s := p.Stats(); s.Queue != 1 || s.Backpressure != 1 {
		t.Fatal(s)
	}
	cancel()
	if !errors.Is(<-blocked, context.Canceled) {
		t.Fatal("blocked send not canceled")
	}
	p.Close()
	if s := p.Stats(); s.Unfinished != 3 || s.Queue != 0 || s.Failed != 0 {
		t.Fatal(s)
	}
}

type capture struct {
	discardedAlert
	mu  sync.Mutex
	ids []string
}

func (c *capture) PrintResult(_ context.Context, _ *model.AggregatedEvent, r solution.DetectionResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ids = append(c.ids, r.RuleID)
}

func TestFaultsAndJoinedResults(t *testing.T) {
	c := &capture{}
	p := New(nil, c, nil, []solution.Dealwith{
		detector(func(context.Context, *model.AggregatedEvent) error { panic("fault") }),
		detector(func(context.Context, *model.AggregatedEvent) error {
			return fmt.Errorf("wrapped: %w", errors.Join(&solution.DetectionResult{RuleID: "a"}, errors.New("API"), &solution.DetectionResult{RuleID: "b", Incomplete: true}))
		}),
		detector(func(ctx context.Context, _ *model.AggregatedEvent) error { <-ctx.Done(); return ctx.Err() }),
	}, 0, 1, false, Options{Timeout: time.Second, Health: settings.HealthConfig{Timeout: 30 * time.Millisecond}})
	p.ProcessEvent(t.Context(), &model.AggregatedEvent{EventType: 2})
	p.Close()
	if s := p.Stats(); s.Failed != 1 || s.DetectorFaults != 3 || s.Incomplete != 1 || fmt.Sprint(c.ids) != "[a b]" {
		t.Fatal(s, c.ids)
	}
}

func TestLatencyBuckets(t *testing.T) {
	var h latency
	for i := 1; i <= 100; i++ {
		h.record(time.Duration(i))
	}
	avg, p95, p99 := h.summary()
	if avg != 50 || p95 != 95 || p99 != 103 {
		t.Fatal(avg, p95, p99)
	}
}
