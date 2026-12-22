package rl_handle

import (
	"math"
	"math/bits"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// Only entries displaced from the exact ring move here. With step=ceil(W/10)
// a window intersects at most eleven buckets, including both edges.
const bucketSlots = 11

type bucket struct {
	first, last time.Time
	tick        int64
	all, run    counter
	generation  uint64
	targets     map[uint64]counter
}
type archive struct {
	origin    time.Time
	step      time.Duration
	bins      [bucketSlots]bucket
	keys      int
	lostUntil time.Time
}

func (c counter) plus(other counter) counter {
	lo, carry := bits.Add64(c.lo, other.lo, 0)
	hi, overflow := bits.Add64(c.hi, other.hi, carry)
	if overflow != 0 {
		return counter{math.MaxUint64, math.MaxUint64}
	}
	return counter{lo, hi}
}
func (h *history) spill(width time.Duration, targets bool) {
	v := h.at(0)
	if h.archive == nil {
		h.archive = &archive{origin: v.at, step: 1 + (width-1)/10}
	}
	a := h.archive
	tick := int64(v.at.Sub(a.origin) / a.step)
	b := &a.bins[tick%bucketSlots]
	if b.all == (counter{}) || b.tick != tick {
		a.keys -= len(b.targets)
		*b = bucket{first: v.at, tick: tick}
	}
	b.last = v.at
	b.all = b.all.add(v.count)
	if h.run == h.size {
		if b.generation != h.generation {
			b.generation = h.generation
			b.run = counter{}
		}
		b.run = b.run.add(v.count)
	}
	if targets {
		if b.targets == nil {
			b.targets = make(map[uint64]counter)
		}
		c, ok := b.targets[v.hash]
		if !ok {
			if a.keys >= maxRecords {
				a.lostUntil = v.at.Add(width)
				return
			}
			a.keys++
		}
		b.targets[v.hash] = c.add(v.count)
	}
}

type bounds struct {
	lo, hi counter
	lost   bool
}

func (b *bounds) add(c counter, complete bool) {
	b.hi = b.hi.plus(c)
	if complete {
		b.lo = b.lo.plus(c)
	}
}
func (h *history) counts(now time.Time, width time.Duration, key uint64) (run, target, total bounds) {
	run.lo = h.consecutive
	run.hi = run.lo
	target.lo = h.byTarget[key]
	target.hi = target.lo
	total.lo = h.all
	total.hi = total.lo
	if a := h.archive; a != nil {
		target.lost = now.Before(a.lostUntil)
		edge := now.Add(-width)
		for i := range a.bins {
			b := &a.bins[i]
			if !b.last.After(edge) {
				continue
			}
			full := b.first.After(edge)
			total.add(b.all, full)
			target.add(b.targets[key], full)
			if b.generation == h.generation {
				run.add(b.run, full)
			}
		}
	}
	return
}
func (b bounds) annotate(r *solution.DetectionResult) {
	r.Measurement = solution.Exact
	if b.lo != b.hi {
		r.Measurement = solution.Interval
		r.UpperBound = b.hi.value()
		r.Degrade(solution.EvidencePartial, solution.BucketBoundary)
	}
	if b.lost {
		r.Measurement = solution.LowerBound
		r.UpperBound = 0
		r.Degrade(solution.EvidencePartial, solution.TargetCapacity)
	}
	if b.hi.hi != 0 {
		r.Measurement = solution.LowerBound
		r.UpperBound = 0
		r.Degrade(solution.EvidencePartial, solution.Saturated)
	}
}
