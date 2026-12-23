package pipeline

import (
	"math"
	"sync"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

type StreamStats struct {
	Active, Closed                                               int
	Received, Duplicates, OutOfOrder, GapRanges, Missing, Filled uint64
	TooOld, Late, ClosedTotal, Expired, Evicted                  uint64
}

type streamState struct {
	resume                        bool
	high, seen, holes, generation uint64
}

type streams struct {
	mu     sync.Mutex
	active index[string, streamState]
	closed index[string, struct{}]
	stats  StreamStats
	epoch  uint64
	max    int
}

func (s *streams) expire(now time.Time, n int) {
	s.stats.Expired += uint64(s.active.expire(now, n) + s.closed.expire(now, n))
}

func (p *Pipeline) Streams() StreamStats {
	s := &p.streams
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(p.life.now(), s.max)
	v := s.stats
	v.Active = len(s.active.entries)
	v.Closed = len(s.closed.entries)
	return v
}

// Exactly one ingress reads the pipe. A 64-sequence bitmap records seen
// values and recoverable holes relative to the high water mark. Never wait
// for a missing record. An out-of-order arrival starts a new evidence epoch.
func (p *Pipeline) observeStream(v *item) bool {
	m := v.event.V2
	s := &p.streams
	s.mu.Lock()
	defer s.mu.Unlock()
	now := p.life.now()
	s.expire(now, 16)
	st := &s.stats
	st.Received++
	id, n := m.StreamID, m.Sequence
	exit := m.Kind == model.ProcessExit
	if closed := s.closed.entries[id]; closed != nil {
		if now.Before(closed.expiry) {
			st.Late++
			if exit {
				p.life.duplicates.Add(1)
			}
			return false
		}
		s.closed.remove(id)
		st.Expired++
	}
	if a := s.active.entries[id]; a != nil && !now.Before(a.expiry) {
		s.active.remove(id)
		st.Expired++
	}
	fresh := s.active.entries[id] == nil
	// An exit for a never-observed stream needs no active slot. In
	// particular it cannot displace an unrelated live stream's bitmap.
	closeOnly := exit && m.Key == (model.ProcessKey{})
	if fresh && closeOnly {
		s.close(id, now.Add(p.life.ttl))
		return false
	}
	if fresh && len(s.active.entries) >= s.max {
		s.active.remove(s.active.oldest().key)
		st.Evicted++
	}
	x := s.active.put(id, now.Add(p.life.idle))
	switch {
	case fresh:
		x.high = n
		x.seen = 1
	case n > x.high:
		if x.resume {
			v.gap = solution.Unordered
			x.resume = false
		}
		delta := n - x.high
		x.seen = x.seen<<delta | 1
		x.holes <<= delta
		if delta > 1 {
			st.GapRanges++
			st.Missing += min(delta-1, math.MaxUint64-st.Missing)
			x.holes |= (uint64(1)<<delta - 1) &^ 1
			v.gap = solution.SequenceGap
		}
		x.high = n
	default:
		distance := x.high - n
		bit := uint64(1) << distance
		if distance >= 64 {
			st.TooOld++
			if !exit {
				// A very late input cannot be classified as unique. Its
				// arrival still invalidates adjacency on the next observation.
				s.epoch++
				x.generation = s.epoch
				return false
			}
			// An unremembered pidfd notification must still reach the tombstone.
		} else if x.seen&bit != 0 {
			st.Duplicates++
			if exit {
				p.life.duplicates.Add(1)
			}
			return false
		} else {
			x.seen |= bit
			if x.holes&bit != 0 {
				x.holes &^= bit
				st.Filled++
			}
		}
		st.OutOfOrder++
		x.resume = true
		v.gap = solution.Unordered
	}
	if fresh || v.gap != "" {
		s.epoch++
		x.generation = s.epoch
	}
	v.generation = x.generation
	if closeOnly {
		s.close(id, now.Add(p.life.ttl))
		return false
	}
	return true
}

func (s *streams) close(id string, until time.Time) {
	s.active.remove(id)
	if len(s.closed.entries) >= s.max {
		s.closed.remove(s.closed.oldest().key)
		s.stats.Evicted++
	}
	s.closed.put(id, until)
	s.stats.ClosedTotal++
}
