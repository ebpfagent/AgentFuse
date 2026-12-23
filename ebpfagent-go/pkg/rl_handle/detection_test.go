package rl_handle

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func event(path string, n uint64) model.AggregatedEvent {
	return model.AggregatedEvent{EventType: 2, Comm: "cli", PID: 1, Count: 1, Path: path, FirstTimeNs: n, LastTimeNs: n}
}

func at(sec int) *solution.EventContext {
	return &solution.EventContext{Context: context.Background(), Arrival: time.Unix(10000+int64(sec), 0)}
}

func TestSequences(t *testing.T) {
	for _, tc := range []struct {
		seq    string
		period uint64
		change string
	}{
		{"ABABAB", 2, ""}, {"ABCABCABC", 3, ""}, {"ABABAC", 0, ""}, {"ABABAB", 0, "aggregate"}, {"ABABAB", 0, "missing"}, {"ABABAB", 0, "reverse"}, {"ABABAB", 0, "overlap"}, {"ABABAB", 0, "unknown"}, {"ABABAB", 0, "expired"}, {"ABABAB", 0, "equal"},
	} {
		w := NewWaste(&settings.DetectConfig{LogicWindow: "10s"})
		for i, ch := range tc.seq {
			e := event(string(ch), uint64(i+1))
			sec := 0
			if i == 3 {
				switch tc.change {
				case "aggregate":
					e.Count = 10
				case "missing":
					e.FirstTimeNs = 0
					e.LastTimeNs = 0
				case "reverse":
					e.FirstTimeNs = 1
					e.LastTimeNs = 1
				case "overlap":
					e.LastTimeNs = 9
				case "equal":
					e.FirstTimeNs = 3
					e.LastTimeNs = 3
				case "unknown":
					e.EventType = 1234
				case "expired":
					sec = 10
				}
			}
			err := w.DealEvent(at(sec), &e)
			if tc.period != 0 && i == len(tc.seq)-1 {
				var r *solution.DetectionResult
				if !errors.As(err, &r) || r.RuleID != "system.periodic" || r.Evidence[0].Value != tc.period {
					t.Fatal(tc, err)
				}
			} else if err != nil {
				t.Fatal(tc, i, err)
			}
		}
	}
}

func TestRepeatAndTraversal(t *testing.T) {
	cfg := settings.DetectConfig{MaxSamePrompt: 5, MaxTotalLoops: 100}
	w := NewWaste(&cfg)
	for i := range 10000 {
		e := event(fmt.Sprintf("/tree/%d", i), uint64(i+1))
		if err := w.DealEvent(at(0), &e); err != nil && !errors.Is(err, ErrWindowCapacity) {
			t.Fatal(i, err)
		}
	}
	w = NewWaste(&cfg)
	for i := range 6 {
		e := event("/same", uint64(i+1))
		if errors.Is(w.DealEvent(at(0), &e), ErrRepeatedOperation) != (i == 5) {
			t.Fatal(i)
		}
	}
	e := event("/same", 7)
	e.PID = 2
	e.Count = 5
	if err := w.DealEvent(at(0), &e); err != nil {
		t.Fatal(err)
	}
	e.Comm = "other"
	if err := w.DealEvent(at(0), &e); err != nil {
		t.Fatal(err)
	}
	e.Path = ""
	var r *solution.DetectionResult
	if !errors.As(w.DealEvent(at(0), &e), &r) || !r.Incomplete {
		t.Fatal("missing path")
	}
	e.Path = "x"
	e.Count = math.MaxUint64
	err := w.DealEvent(at(0), &e)
	if !errors.Is(err, ErrRepeatedOperation) || !errors.Is(err, ErrOperationBurst) || errors.Is(err, errCycle) {
		t.Fatal(err)
	}
}

func TestNetworkTargetsAndOverflowExpiry(t *testing.T) {
	w := NewNetWorker(&settings.DetectConfig{MaxAPICalls: 3, ResourceWindow: "10s"})
	e := event("", 1)
	e.EventType = 3
	e.DstIP = "192.0.2.1"
	e.DstPort = 443
	e.Count = math.MaxUint64
	if !errors.Is(w.DealEvent(at(0), &e), ErrHighConnections) {
		t.Fatal("maximum")
	}
	e.Count = 2
	e.DstIP = "::ffff:192.0.2.1"
	if !errors.Is(w.DealEvent(at(1), &e), ErrHighConnections) {
		t.Fatal("normalization")
	}
	e.DstPort = 444
	if err := w.DealEvent(at(2), &e); err != nil {
		t.Fatal(err)
	}
	e.DstPort = 443
	e.Count = 1
	if err := w.DealEvent(at(10), &e); err != nil {
		t.Fatal("saturation did not expire", err)
	}
	if !errors.Is(w.DealEvent(at(10), &e), ErrHighConnections) {
		t.Fatal("lost carry or interleaved target")
	}
	e.DstIP = ""
	if !errors.Is(w.DealEvent(at(10), &e), errMissing) {
		t.Fatal("missing IP")
	}
}

func TestIOCapability(t *testing.T) {
	w := NewIOWaste(&settings.DetectConfig{MaxIOCounts: 2, MaxTotalIO: 3})
	e := event("/file", 1)
	e.Count = 2
	for i := range 10 {
		e.EventType = uint32(i)
		if err := w.DealEvent(at(0), &e); err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(w.ObserveIO(at(0), &e, "read"), ErrIOCountExceeded) {
		t.Fatal("read")
	}
	err := w.ObserveIO(at(1), &e, "write")
	if !errors.Is(err, ErrIOCountExceeded) || !errors.Is(err, ErrTotalIOExceeded) {
		t.Fatal(err)
	}
}

func TestSilenceAndGoal(t *testing.T) {
	p := NewPrematureTermDetector(nil, 2)
	e := event("a", 1)
	p.DealEvent(at(0), &e)
	n := 0
	for i := range 4 {
		p.Check(at(i).Arrival, func(k model.Subject, r solution.DetectionResult) {
			if i != 2 || k != e.Subject() || r.RuleID != "process.silence" {
				t.Fatal(i, k, r)
			}
			n++
		})
	}
	if n != 1 {
		t.Fatal(n)
	}
	g := NewGoalAnchor(nil, 2)
	for range 10 {
		if g.DealEvent(at(0), &e) != nil {
			t.Fatal("implicit goal")
		}
	}
	g.RegisterExpected(e.Subject(), []string{"allowed"})
	if g.DealEvent(at(0), &e) != nil || !errors.Is(g.DealEvent(at(0), &e), ErrGoalDeviation) {
		t.Fatal("explicit goal")
	}
}

func TestRingAgainstReference(t *testing.T) {
	// Force head wrap, growth, expiry, different operation runs and carries.
	var h history
	var ref []occurrence
	for i := range 4000 {
		count := uint64(i%5 + 1)
		if i%97 == 0 {
			count = math.MaxUint64
		}
		v := occurrence{at: time.Unix(int64(i), 0), count: count, hash: uint64((i / 3) % 11)}
		if len(ref) == maxRecords || i%7 == 6 {
			ref = ref[1:]
			h.pop()
		}
		h.push(v, &model.AggregatedEvent{Count: count}, true)
		ref = append(ref, v)
		var total, same, target uint64
		add := func(a, b uint64) uint64 {
			if math.MaxUint64-a < b {
				return math.MaxUint64
			}
			return a + b
		}
		for j := len(ref) - 1; j >= 0; j-- {
			x := ref[j]
			total = add(total, x.count)
			if x.hash == v.hash {
				target = add(target, x.count)
			}
			if j >= len(ref)-1-i%3 {
				same = add(same, x.count)
			}
		}
		if h.all.value() != total || h.consecutive.value() != same || h.byTarget[v.hash].value() != target || h.size != len(ref) {
			t.Fatal(i, h.all, h.consecutive, total, same, target)
		}
	}
}
