package pipeline

import (
	"context"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

var benchWorkers = []int{1, 4}

func benchStream(p *Pipeline) (func(model.AggregatedEvent), func() (time.Duration, time.Duration, time.Duration)) {
	return func(e model.AggregatedEvent) {
			if err := p.Submit(context.Background(), e); err != nil {
				panic(err)
			}
		}, func() (time.Duration, time.Duration, time.Duration) {
			p.Close()
			s := p.Stats()
			if s.Unfinished+s.Failed != 0 {
				panic(s)
			}
			return s.Average, s.P95, s.P99
		}
}
