package pipeline

import (
	"container/list"
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// Fixed TTL within each index. Its owner serializes all operations. No scan
// over unrelated identities on exit, no process-specific timers.
type timedEntry[K comparable, V any] struct {
	key    K
	value  V
	expiry time.Time
	link   *list.Element
}

type index[K comparable, V any] struct {
	entries map[K]*timedEntry[K, V]
	order   list.List
}

func (x *index[K, V]) put(k K, until time.Time) *V {
	if x.entries == nil {
		x.entries = make(map[K]*timedEntry[K, V])
	}
	a := x.entries[k]
	if a == nil {
		a = &timedEntry[K, V]{key: k}
		a.link = x.order.PushBack(a)
		x.entries[k] = a
	} else {
		x.order.MoveToBack(a.link)
	}
	a.expiry = until
	return &a.value
}

func (x *index[K, V]) remove(k K) bool {
	a := x.entries[k]
	if a == nil {
		return false
	}
	delete(x.entries, k)
	x.order.Remove(a.link)
	return true
}

func (x *index[K, V]) oldest() *timedEntry[K, V] {
	if f := x.order.Front(); f != nil {
		return f.Value.(*timedEntry[K, V])
	}
	return nil
}

func (x *index[K, V]) expire(now time.Time, limit int) int {
	n := 0
	for n < limit {
		a := x.oldest()
		if a == nil || now.Before(a.expiry) {
			break
		}
		x.remove(a.key)
		n++
	}
	return n
}

type processState struct {
	task               string
	verified           bool
	stream             string
	generation, kernel uint64
	hasKernel          bool
}

type LifecycleStats struct {
	Active, Tombstones                                           int
	Created, Exited, Late, DuplicateExits                        uint64
	CleanupFailures, Expired, TombstoneExpired, TombstoneEvicted uint64
	CapacityRefused, ThreadExits, Fuses, MissingIdentity         uint64
}

type lifecycle struct {
	mu                                    sync.Mutex
	tomb                                  index[model.ProcessKey, struct{}]
	active                                atomic.Int64
	created, exited, late, duplicates     atomic.Uint64
	failures, expired, evicted, forgotten atomic.Uint64
	refused, threads, fuses, missing      atomic.Uint64
	now                                   func() time.Time
	ttl, idle                             time.Duration
	max                                   int
}

func (l *lifecycle) init(o Options) {
	l.now = o.Now
	if l.now == nil {
		l.now = time.Now
	}
	l.ttl = o.TombstoneTTL
	if l.ttl <= 0 {
		l.ttl = 30 * time.Second
	}
	l.idle = o.IdleTTL
	if l.idle <= 0 {
		l.idle = 15 * time.Minute
	}
	l.max = o.MaxTombstones
	if l.max <= 0 {
		l.max = 4096
	}
}

func (p *Pipeline) Lifecycle() LifecycleStats {
	l := &p.life
	l.mu.Lock()
	l.forgotten.Add(uint64(l.tomb.expire(l.now(), l.max)))
	n := len(l.tomb.entries)
	l.mu.Unlock()
	return LifecycleStats{Active: int(l.active.Load()), Tombstones: n, Created: l.created.Load(), Exited: l.exited.Load(), Late: l.late.Load(), DuplicateExits: l.duplicates.Load(), CleanupFailures: l.failures.Load(), Expired: l.expired.Load(), TombstoneExpired: l.forgotten.Load(), TombstoneEvicted: l.evicted.Load(), CapacityRefused: l.refused.Load(), ThreadExits: l.threads.Load(), Fuses: l.fuses.Load(), MissingIdentity: l.missing.Load()}
}

// Only the owning worker may call this for k. A previous event and its exit
// cannot race, even when the ingress has already read a later event.
func (l *lifecycle) closed(k model.ProcessKey, exit bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.forgotten.Add(uint64(l.tomb.expire(now, 32)))
	if a := l.tomb.entries[k]; a != nil {
		if now.Before(a.expiry) {
			if exit {
				l.duplicates.Add(1)
			} else {
				l.late.Add(1)
			}
			return true
		}
		l.tomb.remove(k)
		l.forgotten.Add(1)
	}
	if exit {
		if len(l.tomb.entries) >= l.max {
			l.tomb.remove(l.tomb.oldest().key)
			l.evicted.Add(1)
		}
		l.tomb.put(k, now.Add(l.ttl))
		l.exited.Add(1)
	}
	return false
}

func (p *Pipeline) cleanup(ctx context.Context, k model.Subject) bool {
	ok := true
	invoke := func(fn func(context.Context, model.Subject) error) {
		defer func() {
			if recover() != nil {
				ok = false
				p.life.failures.Add(1)
			}
		}()
		if fn(ctx, k) != nil {
			ok = false
			p.life.failures.Add(1)
		}
	}
	if p.mapper != nil {
		invoke(p.mapper.Delete)
	}
	for i := range p.checks {
		c := &p.checks[i]
		if h, yes := c.dealer.(solution.ProcessLifecycleHandler); yes {
			invoke(h.OnProcessExit)
		}
		if h, yes := c.solver.(solution.ProcessLifecycleHandler); yes {
			invoke(h.OnProcessExit)
		}
	}
	if h, yes := p.printer.(solution.ProcessLifecycleHandler); yes {
		invoke(h.OnProcessExit)
	}
	return ok
}

// Expiry forgets inactive observations. It never asserts a pidfd exit.
func (p *Pipeline) expireIdle(w *worker, now time.Time) {
	for range 16 {
		a := w.instances.oldest()
		if a == nil || now.Before(a.expiry) {
			return
		}
		w.instances.remove(a.key)
		p.life.active.Add(-1)
		p.life.expired.Add(1)
		ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
		p.cleanup(ctx, model.Subject{ProcessKey: a.key})
		cancel()
	}
}

func (p *Pipeline) lifecycleEvent(ctx context.Context, w *worker, v *item) (handled, failed bool) {
	m := v.event.V2
	l := &p.life
	now := l.now()
	p.expireIdle(w, now)
	if m.Kind == model.FuseTriggered {
		l.fuses.Add(1)
		p.auditFuse(ctx, &v.event)
		return true, false
	}
	k := m.Key
	if !k.Valid() {
		l.missing.Add(1)
		return true, true
	}
	exit := m.Kind == model.ProcessExit
	if l.closed(k, exit, now) {
		return true, false
	}
	if exit {
		if w.instances.remove(k) {
			l.active.Add(-1)
		}
		return true, !p.cleanup(ctx, v.event.Subject())
	}
	if m.EventType == model.ThreadExit {
		l.threads.Add(1)
	}
	a := w.instances.entries[k]
	if a != nil && !now.Before(a.expiry) {
		// The bounded sweep may not have reached this key yet.
		w.instances.remove(k)
		l.active.Add(-1)
		l.expired.Add(1)
		if !p.cleanup(ctx, v.event.Subject()) {
			return true, true
		}
		a = nil
	}
	if a == nil {
		if len(w.instances.entries) >= w.maxInstances {
			l.refused.Add(1)
			return true, true
		}
		l.created.Add(1)
		l.active.Add(1)
	}
	state := w.instances.put(k, now.Add(l.idle))
	// A single process can change task. Never use a prior task's samples
	// (including unverified samples) as evidence against the new owner.
	if m.EventType != model.ThreadExit {
		verified := m.TaskStatus == model.TaskVerified
		if a != nil && (state.verified != verified || state.task != m.TaskID) {
			for i := range p.checks {
				if h, ok := p.checks[i].dealer.(interface{ OnTaskChange(model.Subject) }); ok {
					h.OnTaskChange(v.event.Subject())
				}
			}
		}
		state.task, state.verified = m.TaskID, verified
	}
	reason := v.gap
	if a != nil {
		if state.stream != m.StreamID {
			reason = solution.StreamChanged
		} else if state.generation != v.generation && reason == "" {
			reason = solution.SequenceGap
		}
	}
	state.stream = m.StreamID
	state.generation = v.generation
	if m.EventMonotonicNs != nil {
		t := *m.EventMonotonicNs
		if state.hasKernel && t < state.kernel && reason == "" {
			reason = solution.Unordered
		}
		state.kernel = max(state.kernel, t)
		state.hasKernel = true
	}
	if reason != "" {
		p.incomplete.Add(1)
		for i := range p.checks {
			if h, ok := p.checks[i].dealer.(interface {
				OnStreamGap(*model.AggregatedEvent, solution.EvidenceReason, time.Time)
			}); ok {
				h.OnStreamGap(&v.event, reason, v.at)
			}
		}
	}
	return m.EventType == model.ThreadExit, false
}

func (p *Pipeline) auditFuse(ctx context.Context, e *model.AggregatedEvent) {
	r := solution.DetectionResult{RuleID: "rust.fuse_triggered", Category: solution.AlertResource, Severity: solution.SevInfo, Message: "收到 Rust 熔断通知，原因和执行结果未知", DetectedAt: time.Now(), Measurement: solution.Unavailable}
	r.NormalizeEvidence()
	if out, ok := p.printer.(solution.ResultPrinter); ok {
		out.PrintResult(ctx, e, r)
	} else if p.printer != nil {
		p.printer.Print(ctx, e, r.Message, r.Severity, r.Category)
	}
}
