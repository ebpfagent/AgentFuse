package rl_handle

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// Retain compact summaries independently of the short window. Only inactive
// entries expire. Refusal to allocate is visible even for info-filtered rules.
const summaryTTL = 15 * time.Minute
const shardLimit = 2 * detectorStateLimit / windowShards

type Summary struct {
	Operations, Hits, Insufficient, PeakWindow uint64
	LastSeen, LastHit                          time.Time
}

func increment(n uint64) uint64 {
	if n == math.MaxUint64 {
		return n
	}
	return n + 1
}

type WindowStats struct {
	Active                                          int64
	Refused, SummaryRefused, Overwrites, TargetLoss uint64
}
type windowCounters struct {
	active                                          atomic.Int64
	refused, summaryRefused, overwrites, targetLoss atomic.Uint64
}

func (w *windows) Stats() WindowStats {
	return WindowStats{w.active.Load(), w.refused.Load(), w.summaryRefused.Load(), w.overwrites.Load(), w.targetLoss.Load()}
}
func (w *windows) Summary(k model.Subject, now time.Time) (Summary, bool) {
	s := w.shard(k)
	s.Lock()
	defer s.Unlock()
	if v := s.summaries[k]; v != nil && now.Sub(v.LastSeen) < summaryTTL {
		return *v, true
	}
	return Summary{}, false
}
func (w *windows) sweep(s *windowShard, now time.Time, force bool) {
	if !now.Before(s.nextSweep) || (!now.Before(s.nextExpiry) && (force || len(s.processes) >= shardLimit || w.active.Load() >= detectorStateLimit)) {
		next := now.Add(w.width)
		for key, h := range s.processes {
			expiry := h.until
			if h.size > 0 {
				if last := h.at(h.size - 1).at.Add(w.width); last.After(expiry) {
					expiry = last
				}
			}
			if !now.Before(expiry) {
				delete(s.processes, key)
				w.active.Add(-1)
			} else if expiry.Before(next) {
				next = expiry
			}
		}
		// Batch staggered expirations. A full shard still reclaims on demand.
		s.nextExpiry = next
		s.nextSweep = next.Add(min(100*time.Millisecond, w.width/10))
	}
	if !now.Before(s.nextSummary) {
		for k, v := range s.summaries {
			if now.Sub(v.LastSeen) >= summaryTTL {
				if h := s.processes[k]; h != nil {
					*v = Summary{}
					continue
				}
				delete(s.summaries, k)
			}
		}
		s.nextSummary = now.Add(time.Minute)
	}
}

// Never acquire a second shard while holding the first. On global pressure
// one caller reclaims expired windows even from otherwise idle shards.
func (w *windows) reclaim(now time.Time) {
	w.reclaimMu.Lock()
	defer w.reclaimMu.Unlock()
	if now.Before(w.nextReclaim) {
		return
	}
	for i := range w.shards {
		s := &w.shards[i]
		s.Lock()
		w.sweep(s, now, true)
		s.Unlock()
	}
	w.nextReclaim = now.Add(min(w.width, 100*time.Millisecond))
}
func (w *windows) state(s *windowShard, k model.Subject, now time.Time) *history {
	w.sweep(s, now, false)
	if h := s.processes[k]; h != nil {
		return h
	}
	if w.active.Load() >= detectorStateLimit {
		s.Unlock()
		w.reclaim(now)
		s.Lock()
		if h := s.processes[k]; h != nil {
			return h
		}
	}
	if len(s.processes) >= shardLimit {
		return nil
	}
	if w.active.Add(1) > detectorStateLimit {
		w.active.Add(-1)
		return nil
	}
	h := &history{}
	s.processes[k] = h
	if now.Add(w.width).Before(s.nextExpiry) {
		s.nextExpiry = now.Add(w.width)
		s.nextSweep = now.Add(w.width)
	}
	v := s.summaries[k]
	if v == nil && len(s.summaries) < shardLimit {
		v = &Summary{}
		s.summaries[k] = v
	} else if v == nil {
		w.summaryRefused.Add(1)
	}
	if v != nil && now.Sub(v.LastSeen) >= summaryTTL {
		*v = Summary{}
	}
	h.summary = v
	return h
}
func (w *windows) Interrupt(e *model.AggregatedEvent, reason solution.EvidenceReason, at time.Time) {
	if !e.Subject().Valid() {
		return
	}
	s := w.shard(e.Subject())
	s.Lock()
	defer s.Unlock()
	// Remember a gap even if this subject was first seen while open.
	// Allocate no occurrences and never synthesize a zero-count event.
	if h := w.state(s, e.Subject(), at); h != nil {
		h.breakRun()
		h.missing = reason
		if until := at.Add(w.width); until.After(h.until) {
			h.until = until
		}
		if h.summary != nil {
			h.summary.Insufficient = increment(h.summary.Insufficient)
			h.summary.LastSeen = at
		}
	} else {
		w.refused.Add(1)
	}
}
