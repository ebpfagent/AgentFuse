package rl_handle

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func TestLayerOracle(t *testing.T) {
	base := time.Unix(1000, 0)
	for _, step := range []time.Duration{0, 3 * time.Millisecond, 13 * time.Millisecond} {
		w := newWindows("10s")
		e := event("/one", 1)
		var ref []occurrence
		l := limits{target: rule{"burst", ErrOperationBurst, 20000}, run: rule{"run", ErrRepeatedOperation, 20000}}
		var widest, maxError, exact int
		for i := range 10000 {
			now := base.Add(time.Duration(i) * step)
			key := uint64(1)
			if step != 0 {
				key = uint64(i / 1100 % 3)
			}
			e.FirstTimeNs = uint64(i + 1)
			e.LastTimeNs = e.FirstTimeNs
			err := w.observe(&e, now, key, l)
			if err != nil && !errors.Is(err, ErrWindowCapacity) {
				t.Fatal(i, err)
			}
			ref = append(ref, occurrence{now, 1, key})
			if i%37 != 0 && i != 255 && i != 999 && i != 9999 {
				continue
			}
			var want [3]int
			for j := len(ref) - 1; j >= 0 && now.Sub(ref[j].at) < w.width; j-- {
				want[2]++
				if ref[j].hash == key {
					want[1]++
					if want[0] == len(ref)-1-j {
						want[0]++
					}
				}
			}
			h := w.shard(e.Subject()).processes[e.Subject()]
			a, b, c := h.counts(now, w.width, key)
			for j, v := range []bounds{a, b, c} {
				lo, hi := int(v.lo.value()), int(v.hi.value())
				if v.lost || lo > want[j] || hi < want[j] || i < 256 && lo != hi {
					t.Fatalf("i=%d metric=%d [%d,%d] want %d", i, j, lo, hi, want[j])
				}
				widest = max(widest, hi-lo)
				maxError = max(maxError, want[j]-lo)
				if hi == lo {
					exact++
				}
			}
			if h.size > 256 || i < 256 && h.archive != nil {
				t.Fatal(i)
			}
		}
		t.Logf("step=%s exact=%d max_interval_width=%d max_lower_error=%d", step, exact, widest, maxError)
		last := base.Add(9999 * step)
		if s, ok := w.Summary(e.Subject(), last); !ok || s.Operations != 10000 {
			t.Fatal(s)
		}
		if _, ok := w.Summary(e.Subject(), last.Add(summaryTTL)); ok {
			t.Fatal("summary did not expire")
		}
	}
}
func TestBucketAmbiguityAndThreshold(t *testing.T) {
	w := newWindows("10s")
	now := time.Unix(1000, 0)
	e := event("/one", 1)
	l := limits{target: rule{"burst", ErrOperationBurst, 900}}
	for i := range 1000 {
		err := w.observe(&e, now.Add(time.Duration(i)*time.Millisecond), 1, l)
		if i == 999 && !errors.Is(err, ErrOperationBurst) {
			t.Fatal(err)
		}
	}
	err := w.observe(&e, now.Add(10500*time.Millisecond), 1, l)
	var hit *solution.DetectionResult
	if !errors.As(err, &hit) || hit.Status != solution.EvidenceInsufficient || hit.Measurement != solution.Interval || hit.Observed > 500 || hit.UpperBound < 500 || errors.Is(err, ErrOperationBurst) {
		t.Fatal(err, hit)
	}
	l.target.threshold = 100
	err = w.observe(&e, now.Add(10500*time.Millisecond), 1, l)
	if !errors.As(err, &hit) || hit.Status != solution.EvidencePartial || !errors.Is(err, ErrOperationBurst) {
		t.Fatal(err)
	}
	if err = w.observe(&e, now.Add(2*time.Hour), 1, l); err != nil {
		t.Fatal(err)
	}
}
func TestBucketExtremeAndDiversity(t *testing.T) {
	w := newWindows("10s")
	now := time.Unix(1000, 0)
	e := event("x", 1)
	e.Count = math.MaxUint64
	e.LastTimeNs = 10_000_000_000
	l := limits{target: rule{"burst", ErrOperationBurst, 5}}
	for i := range 10000 {
		w.observe(&e, now, uint64(i), l)
	}
	h := w.shard(e.Subject()).processes[e.Subject()]
	_, target, total := h.counts(now, w.width, 9999)
	if !target.lost || total.lo.hi != 9999 || h.archive.keys > 256 || w.Stats().TargetLoss == 0 || h.ordered != 0 {
		t.Fatal(target, total, w.Stats())
	}
	e.Count = 0
	if !errors.Is(w.observe(&e, now, 1, l), errMissing) {
		t.Fatal("zero count")
	}
	e.Count = 1
	if err := w.observe(&e, now.Add(10*time.Second), 1, l); err != nil {
		t.Fatal(err)
	}
}
func TestSubjectCapacityAndRecovery(t *testing.T) {
	w := newWindows("10s")
	now := time.Unix(1000, 0)
	e := event("a", 1)
	for i := range detectorStateLimit + 100 {
		e.PID = uint32(i + 1)
		w.observe(&e, now, 1, limits{})
	}
	if s := w.Stats(); s.Active != 4096 || s.Refused != 100 {
		t.Fatal(s)
	}
	if err := w.observe(&e, now.Add(time.Minute), 1, limits{}); err != nil {
		t.Fatal(err)
	}
	w = newWindows("1s")
	for i, pid := 0, uint32(1); i < shardLimit+1; pid++ {
		e.PID = pid
		if w.shard(e.Subject()) != &w.shards[0] {
			continue
		}
		w.observe(&e, now, 1, limits{})
		i++
	}
	if s := w.Stats(); s.Active != shardLimit || s.Refused != 1 {
		t.Fatal(s)
	}
}
func TestGapResetsSpilledRun(t *testing.T) {
	w := newWindows("10s")
	now := time.Unix(1000, 0)
	e := model.AggregatedEvent{Comm: "app", PID: 1, Count: 1}
	for range 1000 {
		w.observe(&e, now, 1, limits{})
	}
	w.gap(&e)
	w.observe(&e, now, 1, limits{})
	a, _, c := w.shard(e.Subject()).processes[e.Subject()].counts(now, w.width, 1)
	if a.lo.value() != 1 || c.lo.value() != 1001 {
		t.Fatal(a, c)
	}
}

func TestEvidenceReasons(t *testing.T) {
	for _, reason := range []solution.EvidenceReason{solution.AggregatedOrder, solution.MissingTime, solution.Unordered, solution.DetectorOpen, solution.DetectorTimeout} {
		w := newWindows("10s")
		l := limits{run: rule{"system.repeated", ErrRepeatedOperation, 1}, strictRun: true}
		e := event("x", 1)
		now := time.Unix(1, 0)
		w.observe(&e, now, 1, l)
		switch reason {
		case solution.AggregatedOrder:
			e.Count = 3
		case solution.MissingTime:
			e.FirstTimeNs = 0
		case solution.Unordered:
		default:
			w.Interrupt(&e, reason, now)
			e.FirstTimeNs = 2
			e.LastTimeNs = 2
			if err := w.observe(&e, now, 1, l); err != nil {
				t.Fatal(err)
			}
			e.FirstTimeNs = 3
			e.LastTimeNs = 3
		}
		var r *solution.DetectionResult
		if !errors.As(w.observe(&e, now, 1, l), &r) || r.Status != solution.EvidencePartial || len(r.Reasons) != 1 || r.Reasons[0] != reason {
			t.Fatal(reason, r)
		}
	}
}

func TestGapBeforeHistory(t *testing.T) {
	w := newWindows("10s")
	e := event("x", 1)
	now := time.Unix(900, 0)
	w.Interrupt(&e, solution.DetectorOpen, now)
	l := limits{target: rule{"burst", ErrOperationBurst, 1}}
	var r *solution.DetectionResult
	if !errors.As(w.observe(&e, now, 1, l), &r) || r.Measurement != solution.LowerBound || r.Observed != 1 || r.Reasons[0] != solution.DetectorOpen {
		t.Fatal(r)
	}
	if !errors.As(w.observe(&e, now.Add(10*time.Second), 1, l), &r) || r.Measurement != solution.Exact || r.Observed != 1 {
		t.Fatal(r)
	}
	w.Interrupt(&e, solution.MissingField, now.Add(time.Minute))
	w.observe(&e, now.Add(time.Hour), 1, l)
	if w.Stats().Active != 1 {
		t.Fatal(w.Stats())
	}
}
