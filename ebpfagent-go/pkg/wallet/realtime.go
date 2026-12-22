package wallet

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math"
	"time"
)

type costBucket struct {
	tick int64
	cost int64
}
type costTrend struct {
	limit    int64
	action   string
	scope    string
	window   time.Duration
	buckets  [65]costBucket
	lastTick int64
}

type TrendStatus struct {
	Scope  string `json:"scope"`
	Window string `json:"window"`
	Cost   int64  `json:"cost_micros"`
	Rate   int64  `json:"micros_per_second"`
}

func (t *costTrend) add(at time.Time, delta int64) TrendStatus {
	width := (int64(t.window) + 63) / 64
	tick := max(at.UnixNano()/width, t.lastTick)
	t.lastTick = tick
	if delta > 0 {
		b := &t.buckets[tick%int64(len(t.buckets))]
		if b.tick != tick {
			*b = costBucket{tick: tick}
		}
		b.cost = saturatedAdd(b.cost, delta)
	}
	var total int64
	for _, b := range t.buckets {
		if b.tick >= tick-64 && b.tick <= tick {
			total = saturatedAdd(total, b.cost)
		}
	}
	ms := t.window.Milliseconds()
	rate := total/ms*1000 + (total%ms)*1000/ms
	return TrendStatus{Scope: t.scope, Window: t.window.String(), Cost: total, Rate: rate}
}
func saturatedAdd(a, b int64) int64 {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}

func (r *runningRequest) trendScope() string {
	if r.report.Limits.Action == "project" && r.report.Project != "" {
		return "project/" + r.report.Project
	}
	if r.report.Session != "" {
		return "session/" + r.report.Session
	}
	return "global"
}

func (m *runtimeManager) registerTrendLocked(session, project string, limits RuntimeLimits) {
	if !limits.Enabled || limits.BurnRate == 0 {
		return
	}
	scope, action := "global", limits.Action
	if session != "" {
		scope = "session/" + session
	}
	if action == "project" && project != "" {
		scope = "project/" + project
	}
	key := scope + "/" + limits.TrendWindow
	if t := m.trends[key]; t != nil {
		t.limit = min(t.limit, limits.BurnRate)
		return
	}
	m.trends[key] = &costTrend{scope: scope, window: limits.trendWindow, limit: limits.BurnRate, action: action}
}

func (r *runningRequest) accountProgress() error {
	m := r.manager
	m.mu.Lock()
	if r.report.Reason != "" {
		reason := r.report.Reason
		m.mu.Unlock()
		return &stopError{reason}
	}
	if r.done {
		m.mu.Unlock()
		return nil
	}
	limits := r.report.Limits
	reason, action := "", limits.Action
	delta := max(0, r.report.EstimatedCost-r.trendAccounted)
	r.trendAccounted = max(r.trendAccounted, r.report.EstimatedCost)
	// Every configured project window receives all project members' deltas,
	// even when individual sessions use different windows or thresholds.
	priority := 0
	for _, trend := range m.trends {
		if !matchesScope(r, trend.scope) {
			continue
		}
		status := trend.add(m.now(), delta)
		if trend.scope == r.trendScope() {
			r.report.WindowCost, r.report.BurnRate = status.Cost, status.Rate
		}
		if status.Rate >= trend.limit {
			rank := 1
			if trend.action == "project" {
				rank = 2
			}
			if trend.scope == "global" {
				rank = 3
			}
			if rank > priority {
				priority = rank
				reason = "runtime_burn_rate"
				action = trend.action
				r.report.WindowCost, r.report.BurnRate = status.Cost, status.Rate
			}
		}
	}
	var err error
	if reason == "" && limits.Enabled {
		err = r.refillLocked()
	}
	m.mu.Unlock()
	if err != nil {
		reason = "reservation_exhausted"
		if isLiabilityGate(err) {
			reason, action = err.Error(), "request"
		} else if !errors.Is(err, errBudget) && !errors.Is(err, errGatewayPaused) {
			m.storageFailed()
			return err
		}
	}
	if reason != "" {
		r.stop(reason, action)
		return &stopError{reason}
	}
	return nil
}

// Fixed byte blocks make detection independent of provider/network chunking.
// Only a partial block is retained as plaintext; the bounded history uses keyed
// fingerprints. Whitespace-only blocks do not count as repetition evidence.
type repeatMeter struct {
	key     [32]byte
	partial []byte
	ring    [][32]byte
	counts  map[[32]byte]int
	next    int
}

func (r *repeatMeter) feed(parts []string, limits RuntimeLimits) int {
	if limits.RepeatThreshold == 0 {
		return 0
	}
	if r.counts == nil {
		rand.Read(r.key[:])
		r.counts = make(map[[32]byte]int)
		r.ring = make([][32]byte, 0, limits.RepeatWindowBlocks)
	}
	peak := 0
	for _, part := range parts {
		for len(part) > 0 {
			n := min(len(part), limits.RepeatBlockBytes-len(r.partial))
			r.partial = append(r.partial, part[:n]...)
			part = part[n:]
			if len(r.partial) < limits.RepeatBlockBytes {
				continue
			}
			meaningful := false
			for _, b := range r.partial {
				if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
					meaningful = true
					break
				}
			}
			hash := hmac.New(sha256.New, r.key[:])
			hash.Write(r.partial)
			var fp [32]byte
			hash.Sum(fp[:0])
			clear(r.partial)
			r.partial = r.partial[:0]
			// Empty slots also evict history, so whitespace cannot pin old evidence.
			if !meaningful {
				fp = [32]byte{}
			}
			if len(r.ring) == limits.RepeatWindowBlocks {
				old := r.ring[r.next]
				if r.counts[old] <= 1 {
					delete(r.counts, old)
				} else {
					r.counts[old]--
				}
				r.ring[r.next] = fp
			} else {
				r.ring = append(r.ring, fp)
			}
			r.next = (r.next + 1) % limits.RepeatWindowBlocks
			if meaningful {
				r.counts[fp]++
				peak = max(peak, r.counts[fp])
			}
			if peak >= limits.RepeatThreshold {
				return peak
			}
		}
	}
	return peak
}
