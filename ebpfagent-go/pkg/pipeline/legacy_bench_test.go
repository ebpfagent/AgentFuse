package pipeline

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/repo/maprepo"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

var benchDigest uint64

func BenchmarkLegacyHash(b *testing.B) {
	k := model.Subject{Comm: "worker", PID: 77}
	for range b.N {
		benchDigest = k.Hash()
	}
}

func BenchmarkLegacyParse(b *testing.B) {
	const line = `{"pid":77,"comm":"worker","event_type":3,"count":1,"dst_ip":"192.0.2.1","dst_port":443,"first_time_ns":123456789,"last_time_ns":123456789}`
	raw := "[" + strings.Repeat(line+",", 999) + line + "]"
	b.ResetTimer()
	for i := 0; i < b.N; i += 1000 {
		s := raw
		if b.N-i < 1000 {
			s = "[" + strings.Repeat(line+",", b.N-i-1) + line + "]"
		}
		if err := ReadBatches(context.Background(), strings.NewReader(s), 4096, func(model.AggregatedEvent) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

func benchEngine() (*Pipeline, *maprepo.Maprepo) {
	m := maprepo.New()
	cfg := settings.DetectConfig{MaxAPICalls: 2000000, ResourceWindow: "10s"}
	p := New(m, discardedAlert{}, nil, []solution.Dealwith{rl_handle.NewNetWorker(&cfg), rl_handle.NewPrematureTermDetector(m, 30)}, solution.SevLow, 4, false, Options{QueueSize: 32, ReservedPercent: 25, Health: settings.HealthConfig{Timeout: 100000000}})
	return p, m
}

func benchFinish(b *testing.B, p *Pipeline, m *maprepo.Maprepo) {
	n := runtime.NumGoroutine()
	p.Close()
	b.StopTimer()
	defer m.Shutdown(context.Background())
	s := p.Stats()
	if s.Failed+s.Unfinished != 0 || s.Processed != uint64(b.N) {
		b.Fatal(s)
	}
	b.ReportMetric(float64(n), "goroutines")
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "events/s")
	b.ReportMetric(float64(s.P95)/1e3, "p95-us")
	b.ReportMetric(float64(s.P99)/1e3, "p99-us")
}

func BenchmarkLegacyEngine(b *testing.B) {
	p, m := benchEngine()
	b.ResetTimer()
	for i := range b.N {
		e := model.AggregatedEvent{PID: uint32(i%128 + 1), Comm: "worker", EventType: 3, Count: 1, DstIP: "192.0.2.1", DstPort: 443, FirstTimeNs: uint64(i + 1), LastTimeNs: uint64(i + 1)}
		if err := p.Submit(context.Background(), e); err != nil {
			b.Fatal(err)
		}
	}
	benchFinish(b, p, m)
}

func TestLegacyLiveMemory(t *testing.T) {
	p, m := benchEngine()
	defer m.Shutdown(context.Background())
	defer p.Close()
	mem := func() int64 {
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return int64(ms.HeapAlloc)
	}
	start := mem()
	for i := range 2048 {
		e := model.AggregatedEvent{PID: uint32(i + 1), Comm: "worker", EventType: 3, Count: 1, DstIP: "192.0.2.1", DstPort: 443, FirstTimeNs: uint64(i + 1), LastTimeNs: uint64(i + 1)}
		p.ProcessEvent(t.Context(), &e)
	}
	active := mem()
	t.Logf("instances=2048 baseline_bytes=%d active_delta=%d active_bytes_per_instance=%d goroutines=%d", start, active-start, (active-start)/2048, runtime.NumGoroutine())
	if p.Stats().Failed != 0 {
		t.Fatal(p.Stats())
	}
	runtime.KeepAlive(p)
}
