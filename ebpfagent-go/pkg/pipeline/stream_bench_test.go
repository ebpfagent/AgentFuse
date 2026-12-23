package pipeline

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	s "github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/safety_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/repo/maprepo"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// Use -benchtime=Nx. One benchmark operation is one aggregate, including
// backpressure and drain. The same harness runs against the pre-change source.
func BenchmarkStream(b *testing.B) {
	for _, name := range []string{"single", "mixed128", "many", "hot", "alerts", "normal"} {
		for _, n := range benchWorkers {
			b.Run(fmt.Sprintf("%s/w%d", name, n), func(b *testing.B) {
				cfg := settings.DetectConfig{MaxAPICalls: 100, MaxSamePrompt: 5, MaxTotalLoops: 100, MaxIOCounts: 50, MaxTotalIO: 100, LogicWindow: "10s", ResourceWindow: "10s"}
				m := maprepo.New()
				defer m.Shutdown(context.Background())
				solvers := []solution.Solver{s.NewDealShell(nil), s.NewFileExecution(), s.NewPtraceDetect(nil), s.NewPreloadDetect(), s.NewPrivilegeEsc(), s.NewProcAccess(), s.NewProcInject(), s.NewSudoOver(nil), s.NewSensitiveFile(), s.NewWorkspaceViolation("/work", nil, nil), s.NewEmptyFileIO()}
				dealers := []solution.Dealwith{rl_handle.NewNetWorker(&cfg), rl_handle.NewWaste(&cfg), rl_handle.NewIOWaste(&cfg), rl_handle.NewPrematureTermDetector(m, 30)}
				p := New(m, discardedAlert{}, solvers, dealers, solution.SevLow, n, false)
				inputs := make([]model.AggregatedEvent, 16384)
				for i := range inputs {
					e := model.AggregatedEvent{Comm: "agent", PID: uint32(i%128 + 1), EventType: 2, Path: fmt.Sprintf("/work/%d", i), Count: 1}
					switch name {
					case "single":
						e.PID = 1
					case "many":
						e.PID = uint32(i + 1)
					case "hot":
						if i%10 != 0 {
							e.PID = 1
						}
					case "alerts":
						e.Path = "/etc/shadow"
					case "normal":
						e.EventType = 6
						e.Path = ""
					}
					inputs[i] = e
				}
				submit, finish := benchStream(p)
				runtime.GC()
				var start, end runtime.MemStats
				runtime.ReadMemStats(&start)
				b.ReportAllocs()
				active := runtime.NumGoroutine()
				b.ResetTimer()
				for i := range b.N {
					e := inputs[i%len(inputs)]
					e.FirstTimeNs = uint64(i + 1)
					e.LastTimeNs = e.FirstTimeNs
					submit(e)
				}
				avg, p95, p99 := finish()
				b.StopTimer()
				b.ReportMetric(float64(active), "goroutines")
				runtime.ReadMemStats(&end)
				runtime.KeepAlive(p)
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "events/s")
				b.ReportMetric(float64(avg)/float64(time.Microsecond), "avg-us")
				b.ReportMetric(float64(p95)/1e3, "p95-us")
				b.ReportMetric(float64(p99)/1e3, "p99-us")
				b.ReportMetric(float64(int64(end.HeapAlloc)-int64(start.HeapAlloc))/1048576, "heapDelta-MiB")
			})
		}
	}
}
