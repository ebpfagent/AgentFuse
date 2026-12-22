// 事件处理
package pipeline

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

const (
	coordTimeout = 5 * time.Second
)

type pipelineResult struct {
	alertType solution.AlertType
	severity  solution.Severity
	reason    string
}

type Pipeline struct {
	mapper        solution.AgentMapper
	solvers       []solution.Solver
	dealers       []solution.Dealwith
	printer       solution.Printer
	minAlertLevel solution.Severity
	jobs          chan func()
	workers       sync.WaitGroup
	promptContext bool
}

// 隔离存储
func New(mapper solution.AgentMapper, printer solution.Printer,
	solvers []solution.Solver, dealers []solution.Dealwith, minSev solution.Severity, workers int, promptContext bool) *Pipeline {
	p := &Pipeline{
		mapper:        mapper,
		solvers:       solvers,
		dealers:       dealers,
		printer:       printer,
		minAlertLevel: minSev,
		jobs:          make(chan func(), max(1, workers)),
		promptContext: promptContext,
	}
	for range max(1, workers) {
		p.workers.Go(func() {
			for job := range p.jobs {
				job()
			}
		})
	}
	return p

}

// Close waits for the workers. The caller stops submitting events before closing.
func (p *Pipeline) Close() {
	close(p.jobs)
	p.workers.Wait()
}

// 处理聚合事件
func (p *Pipeline) ProcessEvent(ctx context.Context, evt *model.AggregatedEvent) {
	procCtx, cancel := context.WithTimeout(ctx, coordTimeout)
	defer cancel()

	p.processOnce(procCtx, evt)
}

// 单次处理
func (p *Pipeline) processOnce(ctx context.Context, evt *model.AggregatedEvent) {
	// 从 SSL 事件中提取 Prompt 数据注入隔离层
	// SSL_write (direction=0) → Agent 发给大模型的 Prompt
	// SSL_read  (direction=1) → 大模型返回的 Response
	prompt := ""
	if p.promptContext && evt.EventType == 6 && evt.SSLDirection == model.SSLDirPrompt {
		prompt = evt.SSLData[:min(len(evt.SSLData), 4096)]
	}

	// 隔离存储
	if err := p.mapper.Isolation(ctx, evt.Comm, evt.PID, prompt, 0); err != nil {
		log.Printf("isolation error: %v", err)
	}

	// Events are processed in input order. The fixed worker pool handles independent detectors.
	var wg sync.WaitGroup
	errCh := make(chan pipelineResult, len(p.solvers)+len(p.dealers))
	submit := func(run func()) {
		wg.Add(1)
		select {
		case p.jobs <- func() {
			defer wg.Done()
			defer func() {
				if recover() != nil {
					log.Print("event detector panicked")
				}
			}()
			if ctx.Err() == nil {
				run()
			}
		}:
		case <-ctx.Done():
			wg.Done()
		}
	}
	for _, solver := range p.solvers {
		submit(func() {
			sev, reason := solver.Solve(ctx, evt)
			if reason != "" && sev >= p.minAlertLevel && ctx.Err() == nil {
				errCh <- pipelineResult{alertType: solution.AlertSecurity, severity: sev, reason: reason}
			}
		})
	}
	for _, dealer := range p.dealers {
		submit(func() {
			err := dealer.DealEvent(ctx, evt)
			if err != nil && solution.SevMedium >= p.minAlertLevel && ctx.Err() == nil {
				errCh <- pipelineResult{alertType: classifyDealwithError(err), severity: solution.SevMedium, reason: err.Error()}
			}
		})
	}

	wg.Wait()
	close(errCh)

	// 告警输出
	for result := range errCh {
		p.printer.Print(ctx, evt, result.reason, result.severity, result.alertType)
	}
}

func classifyDealwithError(err error) solution.AlertType {
	errStr := err.Error()
	switch {
	case errors.Is(err, rl_handle.ErrHighAPICalls), strings.Contains(errStr, "API"), strings.Contains(errStr, "IO"),
		strings.Contains(errStr, "frequency"), strings.Contains(errStr, "资源"):
		return solution.AlertResource
	case strings.Contains(errStr, "prompt"), strings.Contains(errStr, "loop"),
		strings.Contains(errStr, "偏离"), strings.Contains(errStr, "隐瞒"),
		strings.Contains(errStr, "终止"), strings.Contains(errStr, "规范"):
		return solution.AlertLogic
	default:
		return solution.AlertLogic
	}
}
