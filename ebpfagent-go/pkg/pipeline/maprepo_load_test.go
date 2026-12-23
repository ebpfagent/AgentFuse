package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/repo/maprepo"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

type timedDetector struct {
	solution.Dealwith
	calls, wall atomic.Int64
}

func (d *timedDetector) DealEvent(ctx context.Context, e *model.AggregatedEvent) error {
	begin := time.Now()
	err := d.Dealwith.DealEvent(ctx, e)
	d.wall.Add(time.Since(begin).Nanoseconds())
	d.calls.Add(1)
	return err
}

type discardedAlert struct{}

func (discardedAlert) Print(context.Context, *model.AggregatedEvent, string, solution.Severity, solution.AlertType) {
}

func TestMaprepoEventEntryBurst(t *testing.T) {
	for _, fixture := range []struct {
		name string
		pids int
	}{{"hot", 1}, {"many", 128}} {
		t.Run(fixture.name, func(t *testing.T) {
			ctx := t.Context()
			mapper := maprepo.New()
			defer mapper.Shutdown(ctx)
			detectors := []*timedDetector{
				{Dealwith: rl_handle.NewGoalAnchor(mapper, 3)},
				{Dealwith: rl_handle.NewInfoVerifier(mapper)},
			}
			p := New(mapper, discardedAlert{}, nil, []solution.Dealwith{detectors[0], detectors[1]}, solution.SevInfo, 8, true)
			defer p.Close()
			events := make([]model.AggregatedEvent, 4096)
			for i := range events {
				events[i] = model.AggregatedEvent{Comm: "maprepo-fixture", PID: uint32(i%fixture.pids + 1), Path: fmt.Sprintf("/fixture/%d", i%64)}
			}
			raw, err := json.Marshal(events)
			if err != nil {
				t.Fatal(err)
			}
			type entry struct {
				event   model.AggregatedEvent
				emitted time.Time
			}
			queue := make(chan entry, 128)
			parseDone := make(chan error, 1)
			begin := time.Now()
			go func() {
				defer close(queue)
				parseDone <- ReadBatches(ctx, bytes.NewReader(raw), 64<<10, func(event model.AggregatedEvent) error {
					queue <- entry{event: event, emitted: time.Now()}
					return nil
				})
			}()
			var queueWall, processWall, timeMaxQueue time.Duration
			count := 0
			for item := range queue {
				next := time.Now()
				wait := next.Sub(item.emitted)
				queueWall += wait
				timeMaxQueue = max(timeMaxQueue, wait)
				p.ProcessEvent(ctx, &item.event)
				processWall += time.Since(next)
				count++
			}
			if err := <-parseDone; err != nil {
				t.Fatal(err)
			}
			if count != len(events) || detectors[0].calls.Load() != int64(count) || detectors[1].calls.Load() != int64(count) {
				t.Fatal("fixture lost an event or detector call")
			}
			t.Logf("entry_evidence pids=%d events=%d total_wall_us=%d queue_wait_mean_us=%.3f queue_wait_max_us=%d event_processing_mean_us=%.3f goal_detector_mean_us=%.3f info_detector_mean_us=%.3f",
				fixture.pids, count, time.Since(begin).Microseconds(), float64(queueWall.Nanoseconds())/float64(count)/1e3, timeMaxQueue.Microseconds(),
				float64(processWall.Nanoseconds())/float64(count)/1e3, float64(detectors[0].wall.Load())/float64(count)/1e3,
				float64(detectors[1].wall.Load())/float64(count)/1e3)
		})
	}
}
