package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

type findings struct {
	discardedAlert
	results []solution.DetectionResult
}

func (o *findings) PrintResult(_ context.Context, _ *model.AggregatedEvent, r solution.DetectionResult) {
	o.results = append(o.results, r)
}

func TestV2Evidence(t *testing.T) {
	cfg := settings.DetectConfig{MaxTotalIO: 2, MaxAPICalls: 1, MaxSamePrompt: 1}
	for _, kind := range []string{"gap", "restart", "duplicate", "different_process_gap", "clean", "equal"} {
		o := new(findings)
		io := rl_handle.NewIOWaste(&cfg)
		p := New(nil, o, nil, []solution.Dealwith{io}, 0, 1, false)
		a := process(1, 1, "write")
		n := ^uint64(0)
		a.V2.RequestedBytes = &n
		p.ProcessEvent(t.Context(), &a)
		b := process(1, 2, "read")
		b.Comm = "new"
		b.V2.TID = 10
		switch kind {
		case "gap":
			b = process(1, 4, "read")
		case "restart":
			b.V2.StreamID = "restart"
			b.V2.Sequence = 0
		case "duplicate":
			p.ProcessEvent(t.Context(), &a)
		case "different_process_gap":
			x := process(2, 4, "clone")
			p.ProcessEvent(t.Context(), &x)
			b = process(1, 5, "write")
		case "equal":
			b.V2.EventMonotonicNs = a.V2.EventMonotonicNs
		}
		p.ProcessEvent(t.Context(), &b)
		if len(o.results) != 1 || o.results[0].Observed != 2 || o.results[0].RuleID != "io.requests" {
			t.Fatal(kind, o.results)
		}
		partial := kind == "gap" || kind == "restart" || kind == "different_process_gap"
		if o.results[0].Incomplete != partial {
			t.Fatal(kind, o.results)
		}
		e := process(1, 6, model.ProcessExit)
		p.ProcessEvent(t.Context(), &e)
		p.Close()
		if s, ok := io.Summary(a.Subject(), time.Now()); ok || (kind != "different_process_gap" && io.Stats().Active != 0) {
			t.Fatal(s, io.Stats())
		}
	}
}

func TestV2CyclesAndPort(t *testing.T) {
	cfg := settings.DetectConfig{MaxAPICalls: 1, CycleRepeats: 3}
	for _, mode := range []string{"complete", "hole", "reordered", "restart", "equalTime"} {
		o := new(findings)
		p := New(nil, o, nil, []solution.Dealwith{rl_handle.NewRepeatedOperation(&cfg)}, 0, 1, false)
		for i := range 6 {
			e := process(1, uint64(i+1), []string{"read", "write"}[i%2])
			if i >= 3 {
				switch mode {
				case "hole":
					e.V2.Sequence++
				case "restart":
					e.V2.StreamID = "other"
				case "reordered":
					if i == 3 {
						e.V2.Sequence = 5
					}
					if i == 4 {
						e.V2.Sequence = 4
					}
				case "equalTime":
					e.V2.EventMonotonicNs = new(uint64)
				}
			}
			p.ProcessEvent(t.Context(), &e)
		}
		p.Close()
		if (len(o.results) == 1) != (mode == "complete") || len(o.results) > 1 {
			t.Fatal(mode, o.results)
		}
	}
	o := new(findings)
	p := New(nil, o, nil, []solution.Dealwith{rl_handle.NewNetWorker(&cfg)}, 0, 1, false)
	for i, port := range []uint16{443, 80, 443} {
		e := process(1, uint64(i), "connect")
		e.DstPort = port
		e.V2.DstPort = &port
		p.ProcessEvent(t.Context(), &e)
	}
	p.Close()
	if len(o.results) != 1 || o.results[0].RuleID != "network.port_attempts" || o.results[0].Observed != 2 {
		t.Fatal(o.results)
	}
}
