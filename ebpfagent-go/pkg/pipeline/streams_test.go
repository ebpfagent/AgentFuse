package pipeline

import (
	"math"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

func TestSequenceBitmap(t *testing.T) {
	for _, tc := range []struct {
		seq                                   []uint64
		dups, missing, filled, unordered, old uint64
	}{
		{[]uint64{1, 2, 3, 4, 5}, 0, 0, 0, 0, 0},
		{[]uint64{1, 2, 2, 3, 4}, 1, 0, 0, 0, 0},
		{[]uint64{1, 2, 5, 6, 7}, 0, 2, 0, 0, 0},
		{[]uint64{1, 3, 2, 4, 5}, 0, 1, 1, 1, 0},
		{[]uint64{100, 101, 105, 104, 104}, 1, 3, 1, 1, 0},
		{[]uint64{0, math.MaxUint64, math.MaxUint64, math.MaxUint64 - 1, 0}, 1, math.MaxUint64 - 1, 1, 1, 1},
	} {
		p := New(nil, nil, nil, nil, 0, 4, false)
		for _, n := range tc.seq {
			e := process(1, n, "write")
			p.ProcessEvent(t.Context(), &e)
		}
		p.Close()
		s := p.Streams()
		if s.Duplicates != tc.dups || s.Missing != tc.missing || s.Filled != tc.filled || s.OutOfOrder != tc.unordered || s.TooOld != tc.old || p.Stats().Processed != uint64(len(tc.seq))-tc.dups-tc.old || p.Stats().Unfinished != 0 {
			t.Fatal(tc, s, p.Stats())
		}
	}
}

func TestStreamCloseAndRestart(t *testing.T) {
	now := time.Now()
	p := New(nil, nil, nil, nil, 0, 2, false, Options{Now: func() time.Time { return now }, MaxStreams: 2})
	defer p.Close()
	send := func(id string, n uint64, op string) {
		e := process(1, n, op)
		e.V2.StreamID = id
		if op == model.ProcessExit {
			e.V2.Key = model.ProcessKey{}
		}
		p.ProcessEvent(t.Context(), &e)
	}
	for i := range uint64(3) {
		send("a", 100+i, "read")
		send("b", 1+i, "write")
	}
	if s := p.Streams(); s.Active != 2 || s.Missing != 0 || s.OutOfOrder != 0 || p.Lifecycle().Created != 1 {
		t.Fatal(s)
	}
	send("empty", 0, model.ProcessExit)
	send("empty", 1, "write")
	send("b", 4, "read")
	if s := p.Streams(); s.Closed != 1 || s.Active != 2 || s.Evicted != 0 || s.Late != 1 || p.Lifecycle().Exited != 0 || p.Lifecycle().Active != 1 {
		t.Fatal(s, p.Lifecycle())
	}
	for i := range 1000 {
		send(string(rune(1000+i)), 0, "read")
	}
	if s := p.Streams(); s.Active > 2 || s.Evicted < 998 {
		t.Fatal(s)
	}
	now = now.Add(time.Hour)
	if s := p.Streams(); s.Active+s.Closed != 0 {
		t.Fatal(s)
	}
}

func TestOldPidfdExit(t *testing.T) {
	p := New(nil, nil, nil, nil, 0, 1, false)
	for _, e := range []model.AggregatedEvent{process(1, 1000, "read"), process(1, 1, model.ProcessExit), process(1, 1001, "read")} {
		p.Submit(t.Context(), e)
	}
	p.Close()
	if s := p.Lifecycle(); s.Active != 0 || s.Late != 1 || p.Streams().TooOld != 1 {
		t.Fatal(s)
	}
}
