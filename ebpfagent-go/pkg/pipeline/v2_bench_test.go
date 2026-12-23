package pipeline

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

func BenchmarkV2Hash(b *testing.B) {
	k := model.ProcessKey{BootID: "boot-a", TGID: 77, ProcessStartBoottimeNs: 9007199254740993}
	for range b.N {
		benchDigest = k.Hash()
	}
}

func BenchmarkV2Parse(b *testing.B) {
	const line = `{"schema_version":2,"kind":"process_event","boot_id":"boot-a","tgid":77,"process_start_boottime_ns":9007199254740993,"tid":78,"event_monotonic_ns":123456789,"cgroup_id":0,"comm":"worker","stream_id":"stream-a","sequence":12345,"event_type":"connect","requested_bytes":0,"fd":4,"dst_port":443}` + "\n"
	raw := strings.Repeat(line, 1000)
	b.ResetTimer()
	for i := 0; i < b.N; i += 1000 {
		var r LineReader
		if err := r.Read(context.Background(), strings.NewReader(raw[:min(b.N-i, 1000)*len(line)]), 4096, func(model.AggregatedEvent) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkV2Engine(b *testing.B) {
	p, m := benchEngine()
	port := uint16(443)
	b.ResetTimer()
	for i := range b.N {
		e := process(9007199254740993, uint64(i+1), "connect")
		e.V2.Key.TGID = uint32(i%128 + 1)
		e.V2.TID = e.V2.Key.TGID
		e.V2.DstPort = &port
		e.DstPort = port
		e.Comm = "worker"
		if err := p.Submit(context.Background(), e); err != nil {
			b.Fatal(err)
		}
	}
	benchFinish(b, p, m)
	if p.Lifecycle().Active != min(128, b.N) {
		b.Fatal(p.Lifecycle())
	}
}

func BenchmarkV2Churn(b *testing.B) {
	p, m := benchEngine()
	ops := []string{"connect", model.ProcessExit, "write"}
	port := uint16(443)
	b.ResetTimer()
	for i := range b.N {
		e := process(uint64(i/3+1), uint64(i), ops[i%3])
		e.V2.DstPort = &port
		e.DstPort = port
		if err := p.Submit(context.Background(), e); err != nil {
			b.Fatal(err)
		}
	}
	benchFinish(b, p, m)
	if s := p.Lifecycle(); s.Late != uint64(b.N/3) || s.Tombstones > 4096 || s.CleanupFailures != 0 {
		b.Fatal(s)
	}
}

func BenchmarkV2Stream(b *testing.B) {
	p := New(nil, nil, nil, nil, 0, 1, false)
	defer p.Close()
	v := item{event: process(1, 1, "read")}
	b.ResetTimer()
	for i := range b.N {
		v.event.V2.Sequence = uint64(i)
		if !p.observeStream(&v) {
			b.Fatal(i)
		}
	}
}

func BenchmarkV2Tombstone(b *testing.B) {
	l := lifecycle{}
	l.init(Options{})
	k := model.ProcessKey{BootID: "boot", TGID: 7}
	now := time.Now()
	l.closed(k, true, now)
	b.ResetTimer()
	for range b.N {
		if !l.closed(k, false, now) {
			b.Fatal("no tombstone")
		}
	}
}

func BenchmarkV2Cleanup(b *testing.B) {
	// Time cleanup of a populated batch, excluding population and shutdown.
	p, m := benchEngine()
	defer m.Shutdown(context.Background())
	defer p.Close()
	ctx := context.Background()
	port := uint16(443)
	var events [128]model.AggregatedEvent
	b.ResetTimer()
	for i := 0; i < b.N; i += len(events) {
		b.StopTimer()
		n := min(b.N-i, len(events))
		for j := range n {
			e := process(uint64(i+j+1), uint64(i+j), "connect")
			e.DstPort = 443
			e.V2.DstPort = &port
			events[j] = e
			m.Isolation(ctx, e.Subject(), "", 0)
			for _, c := range p.checks {
				if err := c.dealer.DealEvent(ctx, &e); err != nil {
					b.Fatal(err)
				}
			}
		}
		b.StartTimer()
		for j := range n {
			if !p.cleanup(ctx, events[j].Subject()) {
				b.Fatal("cleanup")
			}
		}
	}
}

func TestV2LiveMemory(t *testing.T) {
	p, m := benchEngine()
	defer m.Shutdown(context.Background())
	mem := func() int64 {
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return int64(ms.HeapAlloc)
	}
	start := mem()
	for i := range 2048 {
		e := process(uint64(i), uint64(i), "connect")
		e.DstPort = 443
		e.V2.DstPort = &e.DstPort
		p.ProcessEvent(t.Context(), &e)
	}
	active := mem()
	for i := range 2048 {
		e := process(uint64(i), uint64(2048+i), model.ProcessExit)
		p.ProcessEvent(t.Context(), &e)
	}
	p.Close()
	after := mem()
	t.Logf("instances=2048 baseline_bytes=%d active_delta=%d active_bytes_per_instance=%d after_exit_delta=%d goroutines=%d lifecycle=%+v", start, active-start, (active-start)/2048, after-start, runtime.NumGoroutine(), p.Lifecycle())
	if p.Lifecycle().Active != 0 || p.Lifecycle().Tombstones != 2048 || p.Stats().Failed != 0 {
		t.Fatal(p.Stats())
	}
	runtime.KeepAlive(p)
}
