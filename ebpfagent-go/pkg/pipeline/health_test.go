package pipeline

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/safety_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func healthOpts() Options {
	return Options{Timeout: time.Second, Health: settings.HealthConfig{Enabled: true, Timeout: 50 * time.Millisecond, Failures: 2, Cooldown: time.Minute, Probes: 1}}
}
func TestIndependentBudgets(t *testing.T) {
	o := healthOpts()
	o.Health.Overrides = map[string]settings.DetectorPolicy{"dealer.0": {Timeout: 5 * time.Millisecond}}
	p := New(nil, nil, nil, []solution.Dealwith{
		detector(func(ctx context.Context, _ *model.AggregatedEvent) error { <-ctx.Done(); return ctx.Err() }),
		detector(func(context.Context, *model.AggregatedEvent) error { return &solution.DetectionResult{RuleID: "hit"} }),
		detector(func(context.Context, *model.AggregatedEvent) error {
			return &solution.DetectionResult{RuleID: "gap", Incomplete: true}
		}),
		detector(func(context.Context, *model.AggregatedEvent) error { panic("test") }),
		detector(func(context.Context, *model.AggregatedEvent) error { return errors.New("failure") }),
	}, 0, 1, false, o)
	for range 4 {
		p.ProcessEvent(t.Context(), &model.AggregatedEvent{})
	}
	p.Close()
	s := p.Health()
	if s[0].Timeouts != 2 || s[0].Skipped != 2 || s[1].Hits != 4 || s[1].Completed != 4 || s[2].Insufficient != 4 || s[2].Hits != 0 || s[3].Panics != 2 || s[4].Errors != 2 || s[4].Trips != 1 || p.Stats().EventTimeouts != 0 {
		t.Fatal(s, p.Stats())
	}
}
func TestEventTimeoutAndCancellation(t *testing.T) {
	for _, upstream := range []bool{false, true} {
		o := healthOpts()
		o.Timeout = 20 * time.Millisecond
		o.Health.Failures = 1
		started := make(chan struct{})
		d := detector(func(ctx context.Context, _ *model.AggregatedEvent) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		})
		p := New(nil, nil, nil, []solution.Dealwith{d, d}, 0, 1, false, o)
		ctx, cancel := context.WithCancel(t.Context())
		p.Submit(ctx, model.AggregatedEvent{})
		<-started
		if upstream {
			cancel()
		}
		p.Close()
		cancel()
		s := p.Health()
		if s[0].Canceled != 1 || s[0].Trips != 0 || s[1].Calls != 0 || s[1].BudgetSkipped != 1 || s[1].Timeouts != 0 || (!upstream && p.Stats().EventTimeouts != 1) {
			t.Fatal(s, p.Stats())
		}
	}
}
func TestHalfOpenConcurrent(t *testing.T) {
	m := monitor{enabled: true, policy: settings.DetectorPolicy{Failures: 1, Probes: 2, Cooldown: time.Second}, stats: DetectorStats{State: closed}}
	now := time.Now()
	g, _ := m.begin(now)
	m.finish(g, now, now, outcome{failed: true})
	if _, ok := m.begin(now); ok {
		t.Fatal("early probe")
	}
	now = now.Add(time.Second)
	var wg sync.WaitGroup
	results := make(chan uint64, 64)
	for range 64 {
		wg.Go(func() {
			if gen, ok := m.begin(now); ok {
				results <- gen
			}
		})
	}
	wg.Wait()
	if len(results) != 2 {
		t.Fatal(len(results))
	}
	m.finish(<-results, now, now, outcome{failed: true})
	m.finish(<-results, now, now, outcome{})
	if m.stats.State != open {
		t.Fatal(m.stats)
	}
	now = now.Add(time.Second)
	for range 2 {
		g, ok := m.begin(now)
		if !ok {
			t.Fatal("no probe")
		}
		m.finish(g, now, now, outcome{})
	}
	if m.stats.State != closed || m.stats.Trips != 2 {
		t.Fatal(m.stats)
	}
}
func TestNonCooperativeRelease(t *testing.T) {
	o := healthOpts()
	o.Health.Timeout = 5 * time.Millisecond
	o.Health.Failures = 1
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	d := detector(func(context.Context, *model.AggregatedEvent) error {
		calls.Add(1)
		close(started)
		<-release
		return nil
	})
	p := New(nil, nil, nil, []solution.Dealwith{d}, 0, 1, false, o)
	for range 5 {
		p.Submit(t.Context(), model.AggregatedEvent{})
	}
	<-started
	time.Sleep(12 * time.Millisecond)
	s := p.Stats()
	close(release)
	p.Close()
	if calls.Load() != 1 || s.Processed != 0 || p.Health()[0].Timeouts != 1 || p.Health()[0].Skipped != 4 {
		t.Fatal(p.Health(), s)
	}
}

type brokenState struct {
	*rl_handle.RepeatedOperation
	fail bool
}

func (d *brokenState) DealEvent(ctx context.Context, e *model.AggregatedEvent) error {
	if d.fail {
		return errors.New("gap")
	}
	return d.RepeatedOperation.DealEvent(ctx, e)
}
func TestBreakerGap(t *testing.T) {
	d := &brokenState{RepeatedOperation: rl_handle.NewWaste(&settings.DetectConfig{MaxSamePrompt: 2})}
	o := healthOpts()
	o.Health.Failures = 1
	c := &capture{}
	p := New(nil, c, nil, []solution.Dealwith{d}, solution.SevLow, 1, false, o)
	e := model.AggregatedEvent{PID: 1, Comm: "a", Count: 1, Path: "x", EventType: 2}
	for range 2 {
		p.ProcessEvent(t.Context(), &e)
	}
	d.fail = true
	p.ProcessEvent(t.Context(), &e)
	p.ProcessEvent(t.Context(), &e)
	m := p.checks[0].monitor
	m.mu.Lock()
	m.retry = time.Time{}
	m.mu.Unlock()
	d.fail = false
	p.ProcessEvent(t.Context(), &e)
	if len(c.ids) != 0 || p.Health()[0].State != closed {
		t.Fatal(c.ids, p.Health())
	}
	for range 2 {
		p.ProcessEvent(t.Context(), &e)
	}
	p.Close()
	if len(c.ids) != 1 || c.ids[0] != "system.repeated" {
		t.Fatal(c.ids)
	}
}

type safetyFault struct{}

func (safetyFault) Name() string { return "test" }
func (safetyFault) Solve(context.Context, *model.AggregatedEvent) (solution.Severity, string) {
	panic("test")
}
func TestSafetyMonitorOnly(t *testing.T) {
	p := New(nil, nil, []solution.Solver{safetyFault{}}, nil, 0, 1, false, healthOpts())
	for range 5 {
		p.Submit(t.Context(), model.AggregatedEvent{})
	}
	p.Close()
	if s := p.Health()[0]; s.Panics != 5 || s.Trips != 0 || s.Skipped != 0 {
		t.Fatal(s)
	}
}

type badUnwrap struct{}

func (badUnwrap) Error() string { return "broken result" }
func (badUnwrap) Unwrap() error { panic("unwrap") }

func TestResultFaultDoesNotStrandProbe(t *testing.T) {
	o := healthOpts()
	o.Health.Failures = 1
	p := New(nil, nil, nil, []solution.Dealwith{
		detector(func(context.Context, *model.AggregatedEvent) error { return badUnwrap{} }),
		detector(func(context.Context, *model.AggregatedEvent) error { return nil }),
	}, 0, 1, false, o)
	for range 2 {
		p.ProcessEvent(t.Context(), &model.AggregatedEvent{})
	}
	p.Close()
	s := p.Health()
	if s[0].Panics != 1 || s[0].Skipped != 1 || s[1].Completed != 2 {
		t.Fatal(s)
	}
}

func TestPathCoveragePerRule(t *testing.T) {
	out := new(findings)
	solvers := []solution.Solver{safety_handle.NewSensitiveFile(), safety_handle.NewSudoOver(nil), safety_handle.NewDealShell(nil)}
	p := New(nil, out, solvers, nil, solution.SevInfo, 1, false)
	defer p.Close()
	e := process(1, 1, "write")
	p.ProcessEvent(t.Context(), &e)
	h := p.Health()
	for _, s := range h[:2] {
		if s.LastGap != solution.MissingField || s.Insufficient != 1 || s.Calls != 0 || s.Hits != 0 || s.Errors != 0 {
			t.Fatal(s)
		}
	}
	if h[2].Insufficient != 0 || len(out.results) != 0 || p.Stats().Incomplete != 1 {
		t.Fatal(h, out.results, p.Stats())
	}

	// The next event can supply the missing evidence on the same stream.
	e = process(1, 2, "write")
	e.Path = "/etc/shadow"
	p.ProcessEvent(t.Context(), &e)
	h = p.Health()
	if h[0].Calls != 1 || h[0].Hits != 1 || h[1].Hits != 0 || len(out.results) != 1 ||
		out.results[0].Category != solution.AlertSecurity || out.results[0].Status != solution.EvidenceComplete {
		t.Fatal(h, out.results)
	}
}
