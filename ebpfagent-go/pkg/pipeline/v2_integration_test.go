package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/alert"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/repo/maprepo"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func TestJSONLThroughAlerts(t *testing.T) {
	var input, output bytes.Buffer
	for i, a := range []struct {
		start int
		op    string
	}{{1, "write"}, {1, "read"}, {1, "write"}, {1, "thread_exit"}, {2, "read"}, {1, "process_exit"}, {1, "read"}, {1, "process_exit"}, {2, "write"}, {2, "fuse_triggered"}, {2, "read"}} {
		kind := model.ProcessEventKind
		if a.op == model.FuseTriggered || a.op == model.ProcessExit {
			kind = a.op
		}
		fmt.Fprintf(&input, `{"schema_version":2,"kind":"%s","tgid":7,"process_start_boottime_ns":%d,"stream_id":"secret-stream","boot_id":"secret-boot","tid":%d,"comm":"worker-%d","event_type":"%s","event_monotonic_ns":%d,"sequence":%d,"requested_bytes":9007199254740993,"fd":-1,"ssl_data":"secret-data"}`+"\n", kind, a.start, i+7, i, a.op, i, i)
	}
	out := alert.New(alert.Options{JSON: true, Writer: &output, QueueSize: 1})
	io := rl_handle.NewIOWaste(&settings.DetectConfig{MaxTotalIO: 2})
	p := New(nil, out, nil, []solution.Dealwith{io}, solution.SevLow, 4, false, Options{QueueSize: 8, ReservedPercent: 25})
	r := new(LineReader)
	if err := r.Read(t.Context(), &input, 4096, func(e model.AggregatedEvent) error { return p.Submit(t.Context(), e) }); err != nil {
		t.Fatal(err)
	}
	p.Close()
	out.Close()
	if strings.Contains(output.String(), "secret") || p.Lifecycle().Fuses != 1 || p.Lifecycle().Active != 1 || p.Lifecycle().Late != 1 || p.Lifecycle().DuplicateExits != 1 || io.Stats().Active != 1 || p.Health()[0].Calls != 6 {
		t.Fatal(output.String(), p.Lifecycle(), p.Health())
	}
	first := map[string]bool{}
	summary, audit := 0, 0
	for _, raw := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte{'\n'}) {
		var l struct {
			Subject, Status, Comm string
			Requested             uint64 `json:"requested_bytes"`
			Version               uint32 `json:"schema_version"`
			Start                 uint64 `json:"process_start_boottime_ns"`
			Rule                  string `json:"rule_id"`
			Sequence              uint64
			TGID, TID             uint32
		}
		if err := json.Unmarshal(raw, &l); err != nil || l.Requested != 9007199254740993 || l.Version != 2 || l.Start == 0 || l.TGID != 7 || l.TID < 7 || l.Comm == "" {
			t.Fatal(string(raw), err)
		}
		switch l.Status {
		case "first":
			first[l.Subject] = true
		case "summary":
			summary++
		case "audit":
			if l.Rule != "rust.fuse_triggered" {
				t.Fatal(l)
			}
			audit++
		}
	}
	if len(first) != 2 || summary != 2 || audit != 1 {
		t.Fatal(output.String())
	}
}

func TestCleanupRacesSilence(t *testing.T) {
	d := rl_handle.NewPrematureTermDetector(nil, 1)
	e := process(1, 1, "read")
	d.DealEvent(t.Context(), &e)
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		d.Check(time.Now().Add(time.Minute), func(model.Subject, solution.DetectionResult) { close(started); <-release })
	})
	<-started
	wg.Go(func() { d.OnProcessExit(t.Context(), e.Subject()); close(finished) })
	select {
	case <-finished:
		t.Fatal("exit overtook pending silence notification")
	case <-time.After(time.Millisecond):
	}
	close(release)
	wg.Wait()
	d.Check(time.Now().Add(time.Hour), func(model.Subject, solution.DetectionResult) { t.Fatal("stale silence") })
}

func TestChurnBounded(t *testing.T) {
	m := maprepo.New()
	defer m.Shutdown(context.Background())
	io := rl_handle.NewIOWaste(&settings.DetectConfig{MaxTotalIO: 20})
	p := New(m, nil, nil, []solution.Dealwith{io}, 0, 4, false, Options{MaxStreams: 64, MaxTombstones: 128, ReservedPercent: 25, QueueSize: 32})
	for i := range 10000 {
		for n, op := range []string{"write", "thread_exit", "process_exit", "read"} {
			e := process(uint64(i), uint64(n), op)
			e.V2.StreamID = fmt.Sprintf("s%d", i)
			if err := p.Submit(t.Context(), e); err != nil {
				t.Fatal(err)
			}
		}
	}
	p.Close()
	s := p.Lifecycle()
	if s.Active != 0 || s.Created != 10000 || s.Exited != 10000 || s.Late != 10000 || s.Tombstones != 128 || s.CleanupFailures != 0 || p.Streams().Active != 64 || io.Stats().Active != 0 || p.Stats().Failed != 0 {
		t.Fatal(s, p.Streams(), p.Stats())
	}
	t.Logf("life=%+v streams=%+v queue=%+v", s, p.Streams(), p.Stats())
}
