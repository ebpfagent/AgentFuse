package rl_handle

import (
	"errors"
	"hash/maphash"
	"math"
	"math/bits"
	"sync"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/behavior"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

var ErrWindowCapacity = errors.New("检测窗口容量已满，证据不完整")

const (
	windowShards = 16
	maxRecords   = 256
)

var fingerprintSeed = maphash.MakeSeed()

func fingerprint(op, path string) uint64 {
	return maphash.Comparable(fingerprintSeed, [2]string{op, path})
}

// At most 256 uint64 counts are live. Keeping the carry makes expiry
// reversible, even if the displayed count was saturated.
type counter struct{ lo, hi uint64 }

func (c counter) add(n uint64) counter {
	lo, carry := bits.Add64(c.lo, n, 0)
	return counter{lo, c.hi + carry}
}

func (c counter) sub(n uint64) counter {
	lo, borrow := bits.Sub64(c.lo, n, 0)
	return counter{lo, c.hi - borrow}
}

func (c counter) value() uint64 {
	if c.hi != 0 {
		return math.MaxUint64
	}
	return c.lo
}

type occurrence struct {
	at          time.Time
	count, hash uint64
}

type history struct {
	events                   []occurrence
	head, size, run, ordered int
	lastKernel               uint64
	consecutive, all         counter
	byTarget                 map[uint64]counter
	overflow                 time.Time
	generation               uint64
	archive                  *archive
	summary                  *Summary
	missing                  solution.EvidenceReason
	orderGap                 solution.EvidenceReason
	until                    time.Time
}

func (h *history) at(i int) occurrence { return h.events[(h.head+i)%len(h.events)] }
func (h *history) pop() {
	old := h.at(0)
	if h.run == h.size {
		h.consecutive = h.consecutive.sub(old.count)
		h.run--
	}
	h.all = h.all.sub(old.count)
	if h.byTarget != nil {
		n := h.byTarget[old.hash].sub(old.count)
		if n == (counter{}) {
			delete(h.byTarget, old.hash)
		} else {
			h.byTarget[old.hash] = n
		}
	}
	h.size--
	h.head = (h.head + 1) % len(h.events)
	h.ordered = min(h.ordered, h.size)
}

func (h *history) push(v occurrence, e *model.AggregatedEvent, targets bool) {
	if h.size == len(h.events) {
		next := make([]occurrence, max(4, h.size*2))
		for i := range h.size {
			next[i] = h.at(i)
		}
		h.events = next
		h.head = 0
	}
	if h.size == 0 || h.at(h.size-1).hash != v.hash {
		h.generation++
		h.run = 0
		h.consecutive = counter{}
	}
	h.run++
	h.consecutive = h.consecutive.add(v.count)
	h.all = h.all.add(v.count)
	if targets {
		if h.byTarget == nil {
			h.byTarget = make(map[uint64]counter)
		}
		h.byTarget[v.hash] = h.byTarget[v.hash].add(v.count)
	}
	h.events[(h.head+h.size)%len(h.events)] = v
	h.size++
	// V2 supplies one syscall per line. Compare only monotonic timestamps
	// in this process instance. Equal timestamps do not imply duplicates.
	if e.V2 != nil {
		t := e.V2.EventMonotonicNs
		switch {
		case t == nil:
			h.ordered = 0
			h.orderGap = solution.MissingTime
		case h.size > 1 && *t <= h.lastKernel:
			h.ordered = 0
			h.orderGap = solution.Unordered
		default:
			h.ordered++
		}
		if t != nil {
			h.lastKernel = max(h.lastKernel, *t)
		}
		return
	}
	// A gap, an aggregate or an ambiguous timestamp breaks the chain.
	switch {
	case e.Count != 1:
		h.ordered = 0
		h.orderGap = solution.AggregatedOrder
	case e.FirstTimeNs == 0 || e.LastTimeNs == 0:
		h.ordered = 0
		h.orderGap = solution.MissingTime
	case e.LastTimeNs != e.FirstTimeNs || e.FirstTimeNs <= h.lastKernel:
		h.ordered = 0
		h.orderGap = solution.Unordered
	default:
		h.ordered++
	}
	h.lastKernel = max(h.lastKernel, e.LastTimeNs, e.FirstTimeNs)
}

func (h *history) period(repeats int, keys *[behavior.MaxHistory]uint64) int {
	if repeats < 2 || repeats > behavior.MaxRepeats || h.ordered < 2*repeats || h.run >= repeats {
		return 0
	}

	n := min(h.ordered, behavior.MaxPeriod*repeats)
	for i := range n {
		keys[i] = h.at(h.size - n + i).hash
	}
	return behavior.OperationPeriod(keys[:n], repeats)
}

type windowShard struct {
	sync.Mutex
	processes                          map[model.Subject]*history
	nextSweep, nextSummary, nextExpiry time.Time
	summaries                          map[model.Subject]*Summary
	// Only used under the shard lock. No per-event suffix allocation.
	scratch [behavior.MaxHistory]uint64
}

type windows struct {
	windowCounters
	reclaimMu   sync.Mutex
	nextReclaim time.Time
	shards      [windowShards]windowShard
	width       time.Duration
}

func newWindows(duration string) *windows {
	d, err := time.ParseDuration(duration)
	if err != nil || d <= 0 {
		d = 10 * time.Second
	}
	w := &windows{width: d}
	for i := range w.shards {
		w.shards[i].summaries = make(map[model.Subject]*Summary)
		w.shards[i].processes = make(map[model.Subject]*history)
	}
	return w
}

func (w *windows) shard(key model.Subject) *windowShard { return &w.shards[key.Hash()%windowShards] }

func (h *history) breakRun() { h.generation++; h.run = 0; h.consecutive = counter{}; h.ordered = 0 }

// Break adjacency even when an intervening record is unsupported.
func (w *windows) gap(e *model.AggregatedEvent) {
	s := w.shard(e.Subject())
	s.Lock()
	defer s.Unlock()
	if h := s.processes[e.Subject()]; h != nil {
		h.breakRun()
		h.lastKernel = max(h.lastKernel, e.FirstTimeNs, e.LastTimeNs)
	}
}

type rule struct {
	id        string
	cause     error
	threshold int
}

type limits struct {
	run, target, total      rule
	strictRun, strictTarget bool
	cycles                  int
}

func result(id string, cause error, observed, threshold uint64, width time.Duration) *solution.DetectionResult {
	return &solution.DetectionResult{Level: solution.EvidenceSystem, Status: solution.EvidenceComplete, Measurement: solution.Exact, RuleID: id, Cause: cause, Message: cause.Error(), Category: solution.AlertResource, Severity: solution.SevLow, Observed: observed, Threshold: threshold, Window: width}
}

func insufficient(id string, cause error) *solution.DetectionResult {
	r := result(id, cause, 0, 0, 0)
	reason := solution.MissingField
	switch id {
	case "window.history_capacity":
		reason = solution.HistoryCapacity
	case "window.subject_capacity", "silence.capacity":
		reason = solution.SubjectCapacity
	case "window.target_capacity":
		reason = solution.TargetCapacity
	}
	r.Degrade(solution.EvidenceInsufficient, reason)
	r.Measurement = solution.Unavailable
	r.Severity = solution.SevInfo
	return r
}

func combine(a, b error) error {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	return errors.Join(a, b)
}

// Local arrival window (now-width,now]. Never expand a batch into a sequence.
func (w *windows) observe(e *model.AggregatedEvent, now time.Time, hash uint64, l limits) error {
	key := e.Subject()
	if e.Count == 0 || !key.Valid() {
		w.Interrupt(e, solution.MissingField, now)
		return insufficient("input.identity_count", errMissing)
	}
	s := w.shard(key)
	s.Lock()
	defer s.Unlock()
	h := w.state(s, key, now)
	if h == nil {
		w.refused.Add(1)
		return insufficient("window.subject_capacity", ErrWindowCapacity)
	}
	if h.size > 0 {
		if last := h.at(h.size - 1).at; now.Before(last) {
			now = last
			h.breakRun()
			h.missing = solution.Unordered
			h.until = now.Add(w.width)
		}
	}
	for h.size > 0 && now.Sub(h.at(0).at) >= w.width {
		h.pop()
	}
	if h.size == 0 {
		h.lastKernel = 0
		h.archive = nil
	}
	var out error
	if h.size == maxRecords {
		w.overwrites.Add(1)
		if !now.Before(h.overflow) {
			out = insufficient("window.history_capacity", ErrWindowCapacity)
		}
		h.overflow = h.at(0).at.Add(w.width)
		var previous time.Time
		if h.archive != nil {
			previous = h.archive.lostUntil
		}
		h.spill(w.width, l.target.threshold > 0)
		if h.archive.lostUntil.After(previous) {
			w.targetLoss.Add(1)
			if !now.Before(previous) {
				out = combine(out, insufficient("window.target_capacity", ErrWindowCapacity))
			}
		}
		h.pop()
	}
	h.push(occurrence{now, e.Count, hash}, e, l.target.threshold > 0)
	run, target, total := h.counts(now, w.width, hash)
	partial := out != nil
	var hit bool
	check := func(r rule, b bounds, strict bool) {
		if r.threshold <= 0 {
			return
		}
		threshold := uint64(r.threshold)
		crossed := func(n uint64) bool { return n > threshold || !strict && n == threshold }
		confirmed := crossed(b.lo.value())
		if !confirmed && !crossed(b.hi.value()) {
			return
		}
		v := result(r.id, r.cause, b.lo.value(), threshold, w.width)
		if r.id != "io.total" && r.id != "io.requests" {
			v.Target = hash
		}
		b.annotate(v)
		if (r.id == "system.repeated" || r.id == "io.repeated") && h.run > h.ordered && h.orderGap != "" {
			v.Degrade(solution.EvidencePartial, h.orderGap)
			v.Message = "相邻同指纹记录的累计操作次数超过阈值，无法确认逐次操作顺序"
		}
		if now.Before(h.until) {
			v.Degrade(solution.EvidencePartial, h.missing)
			v.Measurement = solution.LowerBound
			v.UpperBound = 0
		}
		if !confirmed {
			v.Status = solution.EvidenceInsufficient
			v.Severity = solution.SevInfo
			v.Cause = nil
			v.Message = "窗口边界不确定，无法确认是否达到阈值"
		} else {
			hit = true
		}
		partial = partial || v.Incomplete
		out = combine(out, v)
	}
	check(l.run, run, l.strictRun)
	check(l.target, target, l.strictTarget)
	check(l.total, total, false)
	if period := h.period(l.cycles, &s.scratch); period >= 2 {
		r := result("system.periodic", errCycle, uint64(l.cycles), uint64(l.cycles), w.width)
		if e.V2 != nil {
			r.RuleID = "system.syscall_period"
			r.Severity = solution.SevInfo
			r.Message = "观察到重复的系统调用类型序列，操作目标与执行结果未知"
			if now.Before(h.until) {
				r.Degrade(solution.EvidencePartial, h.missing)
			}
		}
		r.Evidence = []solution.Evidence{{Kind: "period", Value: uint64(period)}}
		hit = true
		out = combine(out, r)
	}
	if v := h.summary; v != nil {
		v.LastSeen = now
		v.Operations = counter{lo: v.Operations}.add(e.Count).value()
		v.PeakWindow = max(v.PeakWindow, total.lo.value())
		if hit {
			v.Hits = increment(v.Hits)
			v.LastHit = now
		}
		if partial || out != nil && !hit {
			v.Insufficient = increment(v.Insufficient)
		}
	}
	return out
}
