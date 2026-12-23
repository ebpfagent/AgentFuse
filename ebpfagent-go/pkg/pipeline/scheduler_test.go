package pipeline

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func onShard(i, n int, start uint32) model.AggregatedEvent {
	e := model.AggregatedEvent{Comm: "app", PID: start, Count: 1, EventType: 2}
	for e.Subject().Hash()%uint64(n) != uint64(i) {
		e.PID++
	}
	return e
}
func TestReservedAndRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	hot := onShard(0, 2, 1)
	same := onShard(0, 2, hot.PID+1)
	other := onShard(1, 2, 1)
	first, release, cold := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var order []uint32
	d := detector(func(c context.Context, e *model.AggregatedEvent) error {
		if e.PID == other.PID {
			close(cold)
			return nil
		}
		if len(order) == 0 {
			close(first)
			select {
			case <-release:
			case <-c.Done():
				return c.Err()
			}
		}
		order = append(order, e.PID)
		return nil
	})
	p := New(nil, nil, nil, []solution.Dealwith{d}, 0, 2, false, Options{QueueSize: 8, ReservedPercent: 50})
	defer p.Close()
	p.Submit(ctx, hot)
	<-first
	for range 5 {
		p.Submit(ctx, hot)
	}
	p.Submit(ctx, same)
	if s := p.Schedule(); s.SharedUsed != 4 || s.ReservedUsed != 2 || s.ReservedCapacity != 4 {
		t.Fatal(s)
	}
	back, stop := context.WithTimeout(ctx, 10*time.Millisecond)
	defer stop()
	if !errors.Is(p.Submit(back, hot), context.DeadlineExceeded) {
		t.Fatal("other reserve consumed")
	}
	if err := p.Submit(ctx, other); err != nil {
		t.Fatal(err)
	}
	select {
	case <-cold:
	case <-ctx.Done():
		t.Fatal("cold shard blocked")
	}
	close(release)
	p.Close()
	if len(order) != 7 || order[2] != same.PID {
		t.Fatal(order)
	}
	if s := p.Schedule(); s.SharedUsed+s.ReservedUsed != 0 || s.Shards[0].Backpressure != 1 || s.Shards[0].BlockedDuration <= 0 {
		t.Fatal(s)
	}
}
func TestFairLimits(t *testing.T) {
	for _, q := range []int{1, 3, 4, 7, 32} {
		for _, pct := range []int{0, 25, 100} {
			var last [129]uint64
			d := detector(func(_ context.Context, e *model.AggregatedEvent) error {
				if last[e.PID]+1 != e.Count {
					return errors.New("reordered")
				}
				last[e.PID]++
				return nil
			})
			p := New(nil, nil, nil, []solution.Dealwith{d}, 0, 4, false, Options{QueueSize: q, ReservedPercent: pct})
			var sent [129]uint64
			for i := range 3000 {
				pid := 1
				if i%100 == 0 {
					pid = 2 + i%127
				}
				sent[pid]++
				if err := p.Submit(t.Context(), model.AggregatedEvent{PID: uint32(pid), Comm: "a", Count: sent[pid]}); err != nil {
					t.Fatal(err)
				}
			}
			p.Close()
			s := p.Stats()
			sched := p.Schedule()
			if sent != last || s.Queue != 0 || s.Peak > q || s.Failed != 0 || sched.ReservedUsed+sched.SharedUsed != 0 || sched.ReservedCapacity+sched.SharedCapacity != q {
				t.Fatal(q, pct, s, sched)
			}
		}
	}
}
