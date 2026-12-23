package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func TestDedupAndRecovery(t *testing.T) {
	var b bytes.Buffer
	p := New(Options{Writer: &b, JSON: true, QueueSize: 1, Cooldown: 10 * time.Second, Recovery: 30 * time.Second})
	start := time.Now()
	e := model.AggregatedEvent{PID: 1, Comm: "secret", Path: "secret", SSLData: "secret", DstIP: "secret"}
	for i, sec := range []int{0, 1, 2, 3, 13, 44, 45} {
		sev := solution.SevLow
		if i >= 2 {
			sev = solution.SevHigh
		}
		p.PrintResult(t.Context(), &e, solution.DetectionResult{RuleID: "test", Severity: sev, DetectedAt: start.Add(time.Duration(sec) * time.Second)})
	}
	p.Close()
	if strings.Contains(b.String(), "secret") {
		t.Fatal(b.String())
	}
	rows := strings.Split(strings.TrimSpace(b.String()), "\n")
	want := []string{"first", "upgrade", "summary", "quiet", "first", "summary"}
	if len(rows) != len(want) {
		t.Fatal(b.String())
	}
	for i, row := range rows {
		var v line
		if json.Unmarshal([]byte(row), &v) != nil || v.Status != want[i] || v.Repeats != []uint64{0, 1, 2, 0, 0, 1}[i] {
			t.Fatal(i, row)
		}
	}
}

func TestConcurrentLogs(t *testing.T) {
	for _, jsonMode := range []bool{true, false} {
		var b bytes.Buffer
		p := New(Options{Writer: &b, JSON: jsonMode, MaxStates: 8, QueueSize: 2})
		var wg sync.WaitGroup
		for i := range 100 {
			wg.Go(func() {
				p.Print(t.Context(), &model.AggregatedEvent{PID: uint32(i), Comm: "secret", SSLData: "secret"}, "secret\n", solution.SevLow, solution.AlertLogic)
			})
		}
		wg.Wait()
		p.Close()
		if strings.Count(b.String(), "\n") != 100 || strings.Contains(b.String(), "secret") || p.Stats().Evicted != 92 {
			t.Fatal(p.Stats(), b.String())
		}
		for _, row := range bytes.Split(bytes.TrimSpace(b.Bytes()), []byte("\n")) {
			if jsonMode && !json.Valid(row) {
				t.Fatal(string(row))
			}
		}
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestWriteFailure(t *testing.T) {
	p := New(Options{Writer: broken{}})
	p.Print(t.Context(), &model.AggregatedEvent{}, "", 0, 0)
	p.Close()
	if p.Stats().Failures != 1 {
		t.Fatal(p.Stats())
	}
}

func BenchmarkOutput(b *testing.B) {
	for _, name := range []string{"repeat", "distinct"} {
		b.Run(name, func(b *testing.B) {
			p := New(Options{Writer: io.Discard, JSON: true})
			e := model.AggregatedEvent{Comm: "app"}
			for i := range b.N {
				if name == "distinct" {
					e.PID = uint32(i)
				}
				p.PrintResult(context.Background(), &e, solution.DetectionResult{RuleID: "system.repeated", Message: "重复操作"})
			}
			p.Close()
			b.ReportMetric(float64(p.Stats().Suppressed), "aggregated")
		})
	}
}

func TestEvidenceStatusSeparation(t *testing.T) {
	var b bytes.Buffer
	p := New(Options{Writer: &b, JSON: true})
	e := model.AggregatedEvent{PID: 1, Comm: "private", Path: "private", SSLData: "private"}
	v := solution.DetectionResult{RuleID: "system.burst", Severity: solution.SevHigh, Observed: 99, Threshold: 90, Window: time.Second, Level: solution.EvidenceToken}
	p.PrintResult(t.Context(), &e, v)
	v.Degrade(solution.EvidencePartial, solution.BucketBoundary)
	v.Measurement = solution.Interval
	v.UpperBound = 101
	p.PrintResult(t.Context(), &e, v)
	v.Reasons[0] = solution.DetectorOpen
	v.Measurement = solution.LowerBound
	p.PrintResult(t.Context(), &e, v)
	p.Close()
	rows := bytes.Split(bytes.TrimSpace(b.Bytes()), []byte("\n"))
	if len(rows) != 3 || strings.Contains(b.String(), "private") {
		t.Fatal(b.String())
	}
	for i, row := range rows {
		var l line
		if json.Unmarshal(row, &l) != nil || l.Status != "first" || l.Level != solution.EvidenceSystem || l.Severity != "high" {
			t.Fatal(string(row))
		}
		if i == 1 && (l.Completeness != solution.EvidencePartial || l.UpperBound == nil || *l.UpperBound != 101 || l.Reasons[0] != solution.BucketBoundary) {
			t.Fatal(l)
		}
		if i == 2 && (l.UpperBound != nil || l.Reasons[0] != solution.DetectorOpen) {
			t.Fatal(l)
		}
	}
}
