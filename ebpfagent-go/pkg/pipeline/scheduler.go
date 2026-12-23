package pipeline

import (
	"sync/atomic"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// The worker alone owns this list. A subject has a circular FIFO whose tail
// is in tails. The active ring contains one link per nonempty subject.
type pending struct {
	pool        []link
	free        *link
	tails       map[model.Subject]*link
	active      []*link
	first, size int
}

type link struct {
	value item
	next  *link
}

func newPending(n int) *pending {
	r := &pending{pool: make([]link, n), active: make([]*link, n), tails: make(map[model.Subject]*link)}
	for i := range r.pool {
		r.pool[i].next = r.free
		r.free = &r.pool[i]
	}
	return r
}

func (r *pending) push(v item) {
	x := r.free
	r.free = x.next
	x.value = v
	k := v.event.Subject()
	if tail := r.tails[k]; tail != nil {
		x.next = tail.next
		tail.next = x
	} else {
		x.next = x
		r.active[(r.first+r.size)%len(r.active)] = x
		r.size++
	}
	r.tails[k] = x
}

func (r *pending) pop() item {
	x := r.active[r.first]
	v := x.value
	r.active[r.first] = nil
	r.first = (r.first + 1) % len(r.active)
	r.size--
	k := v.event.Subject()
	if x.next == x {
		delete(r.tails, k)
	} else {
		r.tails[k].next = x.next
		r.active[(r.first+r.size)%len(r.active)] = x.next
		r.size++
	}
	x.value = item{}
	x.next = r.free
	r.free = x
	return v
}

type worker struct {
	maintenance                                    chan struct{}
	instances                                      index[model.ProcessKey, processState]
	maxInstances                                   int
	inbox                                          chan item
	reserved                                       chan struct{}
	pending                                        *pending
	received, processed, failed, blocked           atomic.Uint64
	depth, peak, blockedNS, waitNS, runNS, maxWait atomic.Int64
}

func maximum(dst *atomic.Int64, v int64) {
	for old := dst.Load(); old < v && !dst.CompareAndSwap(old, v); old = dst.Load() {
	}
}

// Schedule a bounded idle sweep without touching state from the ticker.
func (p *Pipeline) Maintain() {
	for i := range p.queues {
		select {
		case p.queues[i].maintenance <- struct{}{}:
		default:
		}
	}
}

func (p *Pipeline) receive(w *worker) (item, bool) {
	for {
		if len(w.inbox) != 0 {
			v, ok := <-w.inbox
			return v, ok
		}
		select {
		case v, ok := <-w.inbox:
			return v, ok
		case <-w.maintenance:
			p.expireIdle(w, p.life.now())
		}
	}
}

func (p *Pipeline) next(w *worker) (item, bool) {
	r := w.pending
	if r == nil {
		return p.receive(w)
	}
	// Pull one snapshot, not an endless stream. Pending entries still own
	// their original credits. A closed inbox must also drain this local ring.
	if r.size == 0 {
		v, ok := p.receive(w)
		if !ok || len(w.inbox) == 0 {
			return v, ok
		}
		r.push(v)
	}
	for range len(w.inbox) {
		r.push(<-w.inbox)
	}
	return r.pop(), true
}

func (p *Pipeline) work(w *worker) {
	for {
		v, ok := p.next(w)
		if !ok {
			return
		}
		w.depth.Add(-1)
		p.depth.Add(-1)
		if v.reserved {
			<-w.reserved
		} else {
			<-p.slots
		}
		if v.ctx.Err() == nil {
			start := time.Now()
			wait := start.Sub(v.at).Nanoseconds()
			w.waitNS.Add(wait)
			maximum(&w.maxWait, wait)
			p.process(&v, w)
			w.runNS.Add(time.Since(start).Nanoseconds())
		} else if m := v.event.V2; m != nil {
			// A canceled record must not join two successive runs. Never
			// initialize a process or a detector window for a canceled item.
			if state := w.instances.entries[m.Key]; state != nil {
				state.value.generation = 0
			}
		} else {
			// A canceled item may be followed by a different live context.
			for i := range p.checks {
				p.cancelGap(&p.checks[i], &v)
			}
		}
		if v.done != nil {
			close(v.done)
		}
	}
}

func (p *Pipeline) cancelGap(c *check, v *item) {
	defer func() {
		if recover() != nil {
			p.faults.Add(1)
		}
	}()
	c.gap(v, solution.UpstreamCanceled)
}

func (p *Pipeline) admit(w *worker, v *item) error {
	if w.reserved != nil {
		select {
		case w.reserved <- struct{}{}:
			v.reserved = true
			return nil
		default:
		}
	}
	select {
	case p.slots <- struct{}{}:
		return nil
	default:
	}
	w.blocked.Add(1)
	p.blocked.Add(1)
	start := time.Now()
	defer func() { w.blockedNS.Add(time.Since(start).Nanoseconds()) }()
	select {
	case w.reserved <- struct{}{}:
		v.reserved = true
	case p.slots <- struct{}{}:
	case <-v.ctx.Done():
		return v.ctx.Err()
	}
	return nil
}

type ShardStats struct {
	Received, Processed, Failed, Backpressure                        uint64
	QueueDepth, PeakQueueDepth, ReservedUsed                         int
	WaitDuration, ProcessTime, BlockedDuration, MaxWait, AverageWait time.Duration
	EventsPerSecond, Utilization                                     float64
	Hot                                                              bool
}

type ScheduleStats struct {
	Shards                                                     []ShardStats
	SharedUsed, SharedCapacity, ReservedUsed, ReservedCapacity int
	SharedUtilization, ReservedUtilization                     float64
}

func (p *Pipeline) Schedule() ScheduleStats {
	s := ScheduleStats{SharedUsed: len(p.slots), SharedCapacity: cap(p.slots), Shards: make([]ShardStats, len(p.queues))}
	elapsed := max(time.Since(p.started).Seconds(), 1e-9)
	total := p.received.Load()
	for i := range p.queues {
		w := &p.queues[i]
		v := ShardStats{Received: w.received.Load(), Processed: w.processed.Load(), Failed: w.failed.Load(), Backpressure: w.blocked.Load(),
			QueueDepth: int(w.depth.Load()), PeakQueueDepth: int(w.peak.Load()), ReservedUsed: len(w.reserved),
			WaitDuration: time.Duration(w.waitNS.Load()), ProcessTime: time.Duration(w.runNS.Load()), BlockedDuration: time.Duration(w.blockedNS.Load()), MaxWait: time.Duration(w.maxWait.Load())}
		v.AverageWait = v.WaitDuration / time.Duration(max(1, v.Processed+v.Failed))
		v.EventsPerSecond = float64(v.Processed) / elapsed
		v.Utilization = float64(v.QueueDepth) / float64(cap(w.inbox))
		// Diagnostic only: at least 1.5 times the mean share after warmup.
		v.Hot = total >= uint64(len(p.queues)*16) && float64(v.Received)*float64(len(p.queues)) > 1.5*float64(total)
		s.ReservedCapacity += cap(w.reserved)
		s.ReservedUsed += v.ReservedUsed
		s.Shards[i] = v
	}
	s.SharedUtilization = float64(s.SharedUsed) / float64(max(1, s.SharedCapacity))
	s.ReservedUtilization = float64(s.ReservedUsed) / float64(max(1, s.ReservedCapacity))
	return s
}
