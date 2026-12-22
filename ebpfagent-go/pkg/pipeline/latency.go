package pipeline

import (
	"math/bits"
	"sync/atomic"
	"time"
)

// Eight subdivisions per power of two. Quantiles report bucket upper bounds.
type latency struct {
	bins [64 * 8]atomic.Uint64
	sum  atomic.Uint64
}

func (h *latency) record(d time.Duration) {
	n := uint64(max(0, d))
	shift := max(0, bits.Len64(n)-4)
	h.bins[shift*8+int(n>>shift)].Add(1)
	h.sum.Add(n)
}

func (h *latency) summary() (avg, p95, p99 time.Duration) {
	var count uint64
	for i := range h.bins {
		count += h.bins[i].Load()
	}
	if count == 0 {
		return
	}
	avg = time.Duration(h.sum.Load() / count)
	var seen uint64
	for i := range h.bins {
		seen += h.bins[i].Load()
		bound := uint64(i + 1)
		if i >= 16 {
			bound = uint64(9+i%8) << (i/8 - 1)
		}
		upper := time.Duration(min(bound-1, 1<<63-1))
		if seen*100 >= 95*count && p95 == 0 {
			p95 = upper
		}
		if seen*100 >= 99*count {
			p99 = upper
			break
		}
	}
	return
}
