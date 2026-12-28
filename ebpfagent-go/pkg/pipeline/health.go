package pipeline

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"sync"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

const (
	closed   = "closed"
	open     = "open"
	halfOpen = "half-open"
)

type DetectorStats struct {
	LastGap                                       solution.EvidenceReason
	ID, State                                     string
	Calls, Completed, Hits, Insufficient          uint64
	Errors, Timeouts, Panics, Canceled            uint64
	Skipped, BudgetSkipped, Trips, Slow           uint64
	TotalDuration, MaxDuration, Average, P95, P99 time.Duration
	ConsecutiveFailures                           int
	LastFailureTime, LastSuccessTime              time.Time
}
type monitor struct {
	mu                sync.Mutex
	stats             DetectorStats
	timing            latency
	policy            settings.DetectorPolicy
	enabled           bool
	retry             time.Time
	generation        uint64
	probes, successes int
}
type check struct {
	solver   solution.Solver
	pathRule solution.PathSolver
	dealer   solution.Dealwith
	monitor  *monitor
	id       string
	timeout  time.Duration
}

func (p *Pipeline) register(o Options, solvers []solution.Solver, dealers []solution.Dealwith) {
	add := func(c check) {
		policy, enabled := o.Health.Policy(c.id, c.solver != nil)
		c.timeout = policy.Timeout
		if !o.DisableMonitoring {
			c.monitor = &monitor{stats: DetectorStats{ID: c.id, State: closed}, policy: policy, enabled: enabled && policy.Failures > 0}
		}
		p.checks = append(p.checks, c)
	}
	for _, s := range solvers {
		rule, _ := s.(solution.PathSolver)
		add(check{solver: s, pathRule: rule, id: "security." + s.Name()})
	}
	for i, d := range dealers {
		id := fmt.Sprintf("dealer.%d", i)
		if n, ok := d.(interface{ DetectorID() string }); ok {
			id = n.DetectorID()
		}
		add(check{dealer: d, id: id})
	}
}
func (p *Pipeline) Health() []DetectorStats {
	out := make([]DetectorStats, 0, len(p.checks))
	for _, c := range p.checks {
		if m := c.monitor; m != nil {
			m.mu.Lock()
			s := m.stats
			m.mu.Unlock()
			s.Average, s.P95, s.P99 = m.timing.summary()
			out = append(out, s)
		}
	}
	return out
}
func (m *monitor) begin(now time.Time) (uint64, bool) {
	if m == nil {
		return 0, true
	}
	m.mu.Lock()
	transition := false
	if m.stats.State == open && !now.Before(m.retry) {
		m.stats.State = halfOpen
		m.generation++
		m.probes = 0
		m.successes = 0
		transition = true
	}
	ok := m.stats.State == closed || m.stats.State == halfOpen && m.probes < m.policy.Probes
	if !ok {
		m.stats.Skipped++
	} else {
		m.stats.Calls++
		if m.stats.State == halfOpen {
			m.probes++
		}
	}
	gen := m.generation
	m.mu.Unlock()
	if transition {
		log.Printf("检测器 %s open → half-open", m.stats.ID)
	}
	return gen, ok
}

type outcome struct {
	hit, insufficient, failed, panicked, timedOut, canceled bool
}

func (m *monitor) finish(gen uint64, start, end time.Time, res outcome) {
	if m == nil {
		return
	}
	d := end.Sub(start)
	m.timing.record(d)
	m.mu.Lock()
	s := &m.stats
	s.TotalDuration += d
	s.MaxDuration = max(s.MaxDuration, d)
	if m.policy.Timeout > 0 && d >= m.policy.Timeout/2 {
		s.Slow++
	}
	if res.hit {
		s.Hits++
	}
	if res.insufficient {
		s.Insufficient++
	}
	switch {
	case res.canceled:
		s.Canceled++
	case res.panicked:
		s.Panics++
	case res.timedOut:
		s.Timeouts++
	case res.failed:
		s.Errors++
	default:
		s.Completed++
	}
	old := s.State
	if !res.canceled {
		if res.failed {
			s.LastFailureTime = end
		} else {
			s.LastSuccessTime = end
		}
	}
	// An older in-flight call cannot close a newly opened circuit.
	if gen == m.generation {
		switch {
		case res.canceled:
			if s.State == halfOpen {
				m.probes--
			}
		case res.failed:
			s.ConsecutiveFailures++
			if m.enabled && (s.State == halfOpen || s.ConsecutiveFailures >= m.policy.Failures) {
				s.State = open
				s.Trips++
				m.retry = end.Add(m.policy.Cooldown)
				m.generation++
			}
		default:
			s.ConsecutiveFailures = 0
			if s.State == halfOpen {
				m.successes++
				if m.successes >= m.policy.Probes {
					s.State = closed
					m.generation++
				}
			}
		}
	}
	next := s.State
	m.mu.Unlock()
	if old != next {
		log.Printf("检测器 %s %s → %s", s.ID, old, next)
	}
}

// The detector is always invoked synchronously. No work survives a timeout
// return, even when a third-party implementation ignores cancellation.
func (c *check) call(ctx context.Context, e *model.AggregatedEvent) (err error, panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	if c.solver == nil {
		return c.dealer.DealEvent(ctx, e), false
	}
	sev, msg := c.solver.Solve(ctx, e)
	if msg == "" {
		return nil, false
	}
	r := &solution.DetectionResult{RuleID: c.id, Category: solution.AlertSecurity, Severity: sev, Message: msg, Observed: e.Count}
	if !e.Subject().Valid() || e.Count == 0 {
		r.Severity = solution.SevInfo
		r.Degrade(solution.EvidenceInsufficient, solution.MissingField)
		r.Message = "主体或操作次数缺失"
	}
	return r, false
}

type gapAware interface {
	Interrupt(*model.AggregatedEvent, solution.EvidenceReason, time.Time)
}

func (c *check) gap(v *item, reason solution.EvidenceReason) {
	if m := c.monitor; m != nil {
		m.mu.Lock()
		m.stats.LastGap = reason
		m.mu.Unlock()
	}
	if d, ok := c.dealer.(gapAware); ok {
		d.Interrupt(&v.event, reason, v.at)
	}
}
func gapReason(v *item) solution.EvidenceReason {
	if v.ctx.Err() != nil {
		return solution.UpstreamCanceled
	}
	return solution.BudgetExpired
}

func (p *Pipeline) detect(ctx *solution.EventContext, v *item, c *check) (ok bool) {
	var started bool
	var start time.Time
	var gen uint64
	// Guard extension result unwrapping and gap callbacks as well as the call.
	defer func() {
		if recover() != nil {
			p.faults.Add(1)
			if started {
				c.monitor.finish(gen, start, time.Now(), outcome{failed: true, panicked: true})
			}
			ok = false
		}
	}()
	if c.pathRule != nil {
		op := v.event.SyscallName()
		if !c.pathRule.MatchesSyscall(op) {
			return true
		}
		// A shell basename is meaningful for execve. Other targets require
		// an absolute path; a relative path needs dirfd/cwd resolution.
		path := v.event.Path
		if path == "" || (op != "execve" && !filepath.IsAbs(path)) {
			if m := c.monitor; m != nil {
				m.mu.Lock()
				m.stats.Insufficient++
				m.stats.LastGap = solution.MissingField
				m.mu.Unlock()
			}
			// Count this evidence gap once across all applicable rules. It
			// is neither a detector call nor an alert or a breaker failure.
			if !v.missingPath {
				v.missingPath = true
				p.incomplete.Add(1)
			}
			return true
		}
	}
	if ctx.Err() != nil {
		if m := c.monitor; m != nil {
			m.mu.Lock()
			m.stats.BudgetSkipped++
			m.mu.Unlock()
		}
		c.gap(v, gapReason(v))
		return false
	}
	start = time.Now()
	gen, allowed := c.monitor.begin(start)
	if !allowed {
		p.incomplete.Add(1)
		c.gap(v, solution.DetectorOpen)
		return true
	}
	started = true
	var callCtx context.Context = ctx
	var budget *callBudget
	if c.timeout > 0 {
		if end, ok := ctx.Deadline(); !ok || start.Add(c.timeout).Before(end) {
			budget = &callBudget{parent: ctx, deadline: start.Add(c.timeout)}
			callCtx = budget
		}
	}
	err, panicSeen := c.call(callCtx, &v.event)
	end := time.Now()
	timedOut := budget != nil && !end.Before(budget.deadline)
	if budget != nil {
		budget.stop()
	}
	var res outcome
	switch {
	case v.ctx.Err() != nil || (!timedOut && ctx.Err() != nil):
		res.canceled = true
		c.gap(v, gapReason(v))
	case panicSeen:
		res.panicked = true
		res.failed = true
		c.gap(v, solution.DetectorFailure)
	case timedOut:
		res.timedOut = true
		res.failed = true
		c.gap(v, solution.DetectorTimeout)
	case err != nil:
		remaining := 64
		p.results(ctx, &v.event, err, &res, &remaining)
		if res.failed {
			c.gap(v, solution.DetectorFailure)
		}
	}
	started = false
	c.monitor.finish(gen, start, end, res)
	if res.failed {
		p.faults.Add(1)
	}
	return !res.failed && !res.canceled
}
