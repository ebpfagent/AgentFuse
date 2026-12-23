package pipeline

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

type waitProbe struct {
	cold, hot latency
	order     [1024]uint64
	overload  bool
}

func (*waitProbe) Init(context.Context) error { return nil }
func (w *waitProbe) DealEvent(ctx context.Context, e *model.AggregatedEvent) error {
	d := time.Since(solution.Arrival(ctx))
	if e.PID <= 2 {
		w.hot.record(d)
	} else {
		w.cold.record(d)
	}
	if w.order[e.PID] >= e.FirstTimeNs {
		panic("out of order")
	}
	w.order[e.PID] = e.FirstTimeNs
	if w.overload {
		for range 200 {
			_ = e.Subject().Hash()
		}
	}
	return nil
}
func median(h *latency) float64 {
	var n, seen uint64
	for i := range h.bins {
		n += h.bins[i].Load()
	}
	for i := range h.bins {
		seen += h.bins[i].Load()
		if seen*2 >= n {
			u := uint64(i + 1)
			if i >= 16 {
				u = uint64(9+i%8) << (i/8 - 1)
			}
			return float64(u-1) / 1000
		}
	}
	return 0
}

// Reuse one fixed PID sequence. The runtime's keyed subject hash varies by process.
func BenchmarkScheduling(b *testing.B) {
	for _, load := range []string{"uniform", "hot90", "hot99", "multi", "burst", "overload"} {
		b.Run(load, func(b *testing.B) {
			cfg := settings.DetectConfig{MaxSamePrompt: 5, MaxTotalLoops: 100, MaxAPICalls: 100, LogicWindow: "10s", ResourceWindow: "10s"}
			probe := &waitProbe{overload: load == "overload"}
			ds := []solution.Dealwith{probe, rl_handle.NewRepeatedOperation(&cfg), rl_handle.NewNetWorker(&cfg)}
			opts := Options{QueueSize: 32, Health: settings.HealthConfig{Enabled: true, Failures: 5, Cooldown: 10 * time.Second, Probes: 1, Timeout: 100 * time.Millisecond}}
			opts.DisableMonitoring = os.Getenv("SCHEDULE") == "nomonitor"
			if os.Getenv("SCHEDULE") != "shared" {
				opts.ReservedPercent = 25
				if os.Getenv("SCHEDULE") == "fair50" {
					opts.ReservedPercent = 50
				}
			}
			p := New(nil, discardedAlert{}, nil, ds, solution.SevLow, 4, false, opts)
			paths := [128]string{}
			for i := range paths {
				paths[i] = fmt.Sprintf("/work/%d", i)
			}
			active := runtime.NumGoroutine()
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				pid := 3 + (i/100+i%100)%256
				switch load {
				case "hot90", "overload":
					if i%100 < 90 {
						pid = 1
					}
				case "hot99":
					if i%100 < 99 {
						pid = 1
					}
				case "multi":
					if i%100 < 80 {
						pid = i%2 + 1
					}
				case "burst":
					if i%128 < 80 {
						pid = 1
					}
				}
				e := model.AggregatedEvent{Comm: "app", PID: uint32(pid), EventType: 2, Path: paths[i%128], Count: 1, FirstTimeNs: uint64(i + 1), LastTimeNs: uint64(i + 1)}
				if err := p.Submit(context.Background(), e); err != nil {
					b.Fatal(err)
				}
			}
			p.Close()
			b.StopTimer()
			s := p.Stats()
			if s.Unfinished+s.Failed != 0 || s.Processed != uint64(b.N) || s.Queue != 0 || s.Peak > 32 {
				b.Fatal(s)
			}
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "events/s")
			b.ReportMetric(float64(active), "goroutines")
			var blocked time.Duration
			for _, sh := range p.Schedule().Shards {
				blocked += sh.BlockedDuration
			}
			b.ReportMetric(float64(blocked)/1e6, "blocked-ms")
			b.ReportMetric(float64(s.Peak), "peak")
			b.ReportMetric(float64(s.Backpressure), "blocked")
			b.ReportMetric(median(&p.latency), "p50-us")
			b.ReportMetric(float64(s.P95)/1e3, "p95-us")
			b.ReportMetric(float64(s.P99)/1e3, "p99-us")
			for name, h := range map[string]*latency{"cold": &probe.cold, "hot": &probe.hot} {
				avg, p95, p99 := h.summary()
				b.ReportMetric(float64(avg)/1e3, name+"-avg-us")
				b.ReportMetric(float64(p95)/1e3, name+"-p95-us")
				b.ReportMetric(float64(p99)/1e3, name+"-p99-us")
			}
		})
	}
}
