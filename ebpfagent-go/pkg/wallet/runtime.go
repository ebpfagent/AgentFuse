package wallet

import (
	"context"
	"errors"
	"io"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

type stopError struct{ reason string }

func (e *stopError) Error() string { return e.reason }

var errScopePaused = errors.New("scope_paused")

// Lock ordering: manager.mu -> ledger transaction. No ledger callback acquires
// manager.mu. Cancellation and Body.Close always run after releasing manager.mu.
type runtimeManager struct {
	mu                 sync.Mutex
	ledger             *Ledger
	active             map[string]*runningRequest
	paused             map[string]RuntimePause
	failed             bool
	pending            map[string]bool
	pendingLiabilities int
	trends             map[string]*costTrend
	now                func() time.Time
	plugin             pluginBuffer
}

type runningRequest struct {
	taskStopReason                                    string
	manager                                           *runtimeManager
	ctx                                               context.Context
	cancel                                            context.CancelCauseFunc
	report                                            RuntimeReport // protected by manager.mu
	done                                              bool          // terminal observed; immune to subsequent policy cancellation
	dispatched                                        bool
	liabilityPending                                  bool
	body                                              io.ReadCloser
	lastRead                                          atomic.Int64
	watchStop                                         chan struct{}
	watchDone                                         chan struct{}
	probes                                            []RuntimePause
	incremental                                       bool
	reserved, reservedTokens, ceiling, output, margin int64
	price                                             Price
	trendAccounted                                    int64
}

func newRuntimeManager(l *Ledger) (*runtimeManager, error) {
	if err := l.cfg.Reservation.validate(); err != nil {
		return nil, err
	}
	if err := l.cfg.Recovery.validate(); err != nil {
		return nil, err
	}
	if err := l.cfg.Plugin.validate(); err != nil {
		return nil, err
	}
	pauses, err := l.RuntimePauses()
	if err != nil {
		return nil, err
	}
	m := &runtimeManager{ledger: l, active: make(map[string]*runningRequest), paused: make(map[string]RuntimePause), pending: make(map[string]bool), trends: make(map[string]*costTrend), now: l.now, plugin: newPluginBuffer(l.cfg.Plugin)}
	if len(l.cfg.Sessions) == 0 {
		limits, _ := runtimeLimits(l.cfg.Runtime, nil)
		m.registerTrendLocked("", "", limits)
	}
	for id, session := range l.cfg.Sessions {
		limits, _ := runtimeLimits(l.cfg.Runtime, session.Runtime)
		m.registerTrendLocked(id, session.Project, limits)
	}
	for _, p := range pauses {
		changed := false
		if p.ID == "" {
			p.ID = newID()
			p.Revision = 1
			changed = true
		}
		if p.State == "" {
			p.State = "paused"
			changed = true
		}
		if p.State == "half_open" {
			p.AwaitingEvidence = false
			p.State = "paused"
			p.Revision++
			p.At = m.now()
			p.Reason = "probe_interrupted_by_restart"
			p.ProbeAttempt = ""
			p.Expires = time.Time{}
			changed = true
		}
		if p.State != "paused" {
			return nil, errors.New("invalid persisted circuit state")
		}
		if changed {
			if err := l.pauseRuntime(p); err != nil {
				return nil, err
			}
		}
		m.paused[p.Scope] = p
	}
	return m, nil
}

func (m *runtimeManager) start(ctx context.Context, session string, req preparedRequest, limits RuntimeLimits, explicitProbe ...bool) (*runningRequest, error) {
	m.mu.Lock()
	if m.failed {
		m.mu.Unlock()
		return nil, errors.New("ledger_failure")
	}
	if m.pendingLiabilities != 0 && m.ledger.cfg.Reservation.controlsUnknown() {
		m.mu.Unlock()
		return nil, errUnknownPending
	}
	if err := m.expireLocked(); err != nil {
		m.mu.Unlock()
		m.storageFailed()
		return nil, err
	}
	project := m.ledger.cfg.Sessions[session].Project
	isProbe := len(explicitProbe) > 0 && explicitProbe[0]
	var probes []RuntimePause
	for _, key := range []string{"global", "project/" + project, "session/" + session} {
		if p, ok := m.paused[key]; ok {
			if p.State != "half_open" || m.pending[key] {
				m.mu.Unlock()
				return nil, errScopePaused
			}
			if (p.Automatic || req.restricted) && (len(probes) != 0 || !p.Automatic || !req.restricted || key != "session/"+session) {
				m.mu.Unlock()
				return nil, errProbeRequired
			}
			if p.Automatic {
				isProbe = true
			}
			if !isProbe || p.ProbeAttempt != "" {
				m.mu.Unlock()
				return nil, errProbeRequired
			}
			probes = append(probes, p)
		}
	}
	if (isProbe || req.restricted) && len(probes) == 0 {
		m.mu.Unlock()
		return nil, errProbeRequired
	}
	configuredEnabled := limits.Enabled
	if len(probes) > 0 {
		recovery := m.ledger.cfg.Recovery
		limits.Enabled = true
		limits.Cost = min(limits.Cost, recovery.ProbeCostMicros)
		limits.OutputTokens = min(limits.OutputTokens, recovery.ProbeOutputTokens)
		for _, p := range probes {
			limits.duration = min(limits.duration, p.Expires.Sub(m.now()))
		}
		limits.duration = min(limits.duration, recovery.timeout)
		limits.Duration = limits.duration.String()
		if limits.duration <= 0 || req.output > limits.OutputTokens || req.price.reserveCost(req.output) > limits.Cost {
			m.mu.Unlock()
			return nil, errProbeLimits
		}
	}
	outputReserve := req.output
	incremental := m.ledger.cfg.Reservation.Mode == "incremental" && req.stream && len(probes) == 0
	if incremental {
		outputReserve = min(outputReserve, m.ledger.cfg.Reservation.InitialTokens)
	}
	ceiling := req.price.reserveCost(req.output)
	base := req.price.reserveCost(outputReserve)
	margin := int64(0)
	if incremental {
		margin = min(ceiling-base, m.ledger.cfg.Reservation.CancellationMargin)
	}
	amount := base + margin
	id := newID()
	policy := attempt{Ceiling: ceiling, Margin: margin, RetainBound: incremental && m.ledger.cfg.Reservation.RetainBound}
	var taskStopReason string
	err := m.ledger.reservePolicy(id, req.model, req.price, amount, session, policy, func(tx *bolt.Tx, a *attempt) error {
		if err := claimProbes(tx, id, probes); err != nil {
			return err
		}
		var err error
		taskStopReason, err = m.ledger.captureTask(tx, a, id, req, req.restricted)
		return err
	})
	if err != nil {
		m.mu.Unlock()
		if !errors.Is(err, errRecoveryLimit) && !errors.Is(err, errTaskFinished) && !errors.Is(err, errBudget) && !errors.Is(err, errGatewayPaused) && !errors.Is(err, errCircuitConflict) && !isLiabilityGate(err) {
			m.storageFailed()
		}
		return nil, err
	}
	child, cancel := context.WithCancelCause(ctx)
	r := &runningRequest{manager: m, taskStopReason: taskStopReason, ctx: child, cancel: cancel, watchStop: make(chan struct{}), watchDone: make(chan struct{}), probes: probes,
		incremental: incremental, reserved: amount, reservedTokens: outputReserve, ceiling: ceiling, output: req.output, price: req.price, margin: margin,
		report: RuntimeReport{ID: id, Session: session, Project: project, Started: m.now().UTC(), Limits: limits, Reserved: amount, ReservationCeiling: ceiling, Probe: len(probes) > 0}}
	for _, p := range probes {
		p.ProbeAttempt = id
		p.Revision++
		m.paused[p.Scope] = p
	}
	r.lastRead.Store(time.Now().UnixNano())
	if configuredEnabled {
		m.registerTrendLocked(session, project, limits)
	}
	m.active[id] = r
	go r.watch()
	m.mu.Unlock()
	return r, nil
}

// The dispatch point is serialized with scope pauses. A pause after dispatch
// cancels the context even if the transport has not acquired a connection yet.
func (r *runningRequest) dispatch() error {
	m := r.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := r.ctx.Err(); err != nil {
		return context.Cause(r.ctx)
	}
	if r.report.Reason != "" {
		return &stopError{r.report.Reason}
	}
	r.dispatched = true
	return nil
}

func (r *runningRequest) attach(body io.ReadCloser) {
	m := r.manager
	m.mu.Lock()
	r.body = body
	cancelled := r.ctx.Err() != nil || r.report.Reason != ""
	m.mu.Unlock()
	if cancelled {
		body.Close()
	}
}

func matchesScope(r *runningRequest, scope string) bool {
	return scope == "global" || scope == "session/"+r.report.Session || scope == "project/"+r.report.Project
}

func (r *runningRequest) stop(reason, action string) {
	m := r.manager
	m.mu.Lock()
	if r.done || r.report.Reason != "" {
		m.mu.Unlock()
		return
	}
	scope := ""
	switch action {
	case "session":
		scope = "session/" + r.report.Session
		if r.report.Session == "" {
			scope = "global"
		}
	case "project":
		scope = "project/" + r.report.Project
		if r.report.Project == "" {
			scope = "global"
		}
	case "global":
		scope = "global"
	}
	if action != "global" {
		for _, p := range r.probes {
			if p.Scope == scope {
				scope = ""
				break
			}
		}
	}
	at := m.now().UTC()
	p := RuntimePause{ID: newID(), Revision: 1, State: "paused", Scope: scope, Attempt: r.report.ID, Reason: reason, At: at}
	p.Automatic = m.ledger.cfg.Recovery.Automatic && m.ledger.cfg.Sessions[r.report.Session].TaskID != "" && scope == "session/"+r.report.Session && (reason == "failed_tool_loop" || reason == "stalled_task" || reason == "corroborated_cycle")
	newPause := false
	if scope != "" {
		if _, ok := m.paused[scope]; !ok {
			m.paused[scope] = p
			m.pending[scope] = true
			newPause = true
		}
	}
	var victims []*runningRequest
	for _, active := range m.active {
		if active.done || active.report.Reason != "" || active != r && (scope == "" || !matchesScope(active, scope)) {
			continue
		}
		active.report.Reason, active.report.Cancelled = reason, at
		if active.dispatched {
			active.liabilityPending = true
			m.pendingLiabilities++
		}
		victims = append(victims, active)
	}
	m.mu.Unlock()
	// Cancel first, so fsync latency never extends generation after the decision.
	for _, v := range victims {
		v.cancel(&stopError{reason})
	}
	for _, v := range victims {
		m.mu.Lock()
		body := v.body
		m.mu.Unlock()
		if body != nil {
			body.Close()
		}
	}
	if newPause {
		if err := m.ledger.pauseRuntime(p); err != nil {
			m.storageFailed()
		} else {
			m.mu.Lock()
			delete(m.pending, scope)
			m.emitLocked(p, "paused")
			m.mu.Unlock()
		}
	}
}

// Storage failures close admission and abort active requests in memory. Existing
// durable reservations remain the crash-recovery safety net if the disk is broken.
func (m *runtimeManager) storageFailed() {
	m.mu.Lock()
	m.failed = true
	var cancels []context.CancelCauseFunc
	for _, r := range m.active {
		if r.done || r.report.Reason != "" {
			continue
		}
		r.report.Reason, r.report.Cancelled = "ledger_failure", time.Now().UTC()
		cancels = append(cancels, r.cancel)
	}
	m.mu.Unlock()
	for _, cancel := range cancels {
		cancel(&stopError{"ledger_failure"})
	}
	log.Print("wallet runtime storage failure; admission closed")
}

func (r *runningRequest) complete(amount int64, breach bool) error {
	m := r.manager
	m.mu.Lock()
	if r.report.Reason != "" {
		reason := r.report.Reason
		m.mu.Unlock()
		return &stopError{reason}
	}
	if r.done {
		m.mu.Unlock()
		return nil
	}
	err := m.ledger.settleWith(r.report.ID, amount, "provider_usage_priced", breach, func(tx *bolt.Tx) error {
		if err := m.ledger.recordTokens(tx, r.report, amount, r.price.OutputRate); err != nil {
			return err
		}
		if breach {
			return nil
		}
		if len(r.probes) == 1 && r.probes[0].Automatic {
			return m.probation(tx, r)
		}
		return closeProbes(tx, r.report.ID, r.probes)
	})
	if err == nil {
		r.done = true
		r.report.Settled = true
		if breach {
			r.report.Reason = "provider_usage_bound_violated"
		}
		if !breach {
			for _, p := range r.probes {
				if p.Automatic {
					m.paused[p.Scope] = r.probes[0]
					m.emitLocked(r.probes[0], "half_open")
					continue
				}
				delete(m.paused, p.Scope)
				p.State = "closed"
				m.emitLocked(p, "closed")
			}
		}
	}
	m.mu.Unlock()
	if err != nil {
		r.stop("ledger_failure", "global")
		return err
	}
	return nil
}

func (r *runningRequest) update(report RuntimeReport) {
	m := r.manager
	m.mu.Lock()
	// Preserve lifecycle fields owned by the manager.
	r.report.EstimatedTokens = report.EstimatedTokens
	r.report.EstimatedCost = report.EstimatedCost
	r.report.ReportedOutput = report.ReportedOutput
	r.report.ReportedInput = report.ReportedInput
	r.report.CachedInput = report.CachedInput
	r.report.TextBytes = report.TextBytes
	r.report.StreamBytes = report.StreamBytes
	r.report.RepeatCount = report.RepeatCount
	m.mu.Unlock()
}

func (r *runningRequest) watch() {
	defer close(r.watchDone)
	limits := r.report.Limits // immutable after construction
	if !limits.Enabled {
		<-r.watchStop
		return
	}
	duration := time.NewTimer(limits.duration)
	idle := time.NewTimer(limits.idle)
	defer duration.Stop()
	defer idle.Stop()
	for {
		select {
		case <-r.watchStop:
			return
		case <-r.ctx.Done():
			return
		case <-duration.C:
			r.stop("stream_duration_limit", limits.Action)
			return
		case <-idle.C:
			elapsed := time.Since(time.Unix(0, r.lastRead.Load()))
			if elapsed >= limits.idle {
				r.stop("stream_idle_timeout", "request")
				return
			}
			idle.Reset(limits.idle - elapsed)
		}
	}
}

// Called once from the handler's defer, including ReverseProxy's ErrAbortHandler.
func (r *runningRequest) finish() {
	close(r.watchStop)
	<-r.watchDone
	m := r.manager
	m.mu.Lock()
	report := r.report
	report.Finished = time.Now().UTC()
	if report.Reason == "" {
		switch {
		case r.done:
			report.Reason = "completed"
		case !r.dispatched:
			report.Reason = "not_forwarded"
		case r.ctx.Err() != nil:
			report.Reason = "client_cancelled"
		default:
			report.Reason = "usage_unavailable"
		}
	}
	var releaseErr error
	if !r.dispatched {
		releaseErr = m.ledger.releaseBeforeSend(report.ID)
	}
	var probeErr error
	if !r.done || !r.report.Settled || r.report.Reason != "" {
		probeErr = r.failProbesLocked(report.Reason)
	}
	err := m.ledger.saveRuntime(report)
	if r.liabilityPending {
		m.pendingLiabilities--
	}
	if err != nil || releaseErr != nil || probeErr != nil {
		m.failed = true
	}
	delete(m.active, report.ID)
	m.mu.Unlock()
	r.cancel(context.Canceled)
	if err != nil || releaseErr != nil || probeErr != nil {
		m.storageFailed()
	}
	if report.Reason != "completed" {
		log.Printf("wallet attempt=%s session=%s reason=%s estimated_output_tokens=%d estimated_cost_micros=%d usage_settled=%t", report.ID, report.Session, report.Reason, report.EstimatedTokens, report.EstimatedCost, report.Settled)
	}
}

type RuntimeStatus struct {
	Trends        []TrendStatus   `json:"trends"`
	Limits        RuntimeLimits   `json:"effective_limits"`
	Active        []RuntimeReport `json:"active"`
	Pauses        []RuntimePause  `json:"pauses"`
	StorageFailed bool            `json:"storage_failed"`
}

func (m *runtimeManager) status(session string) RuntimeStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.failed {
		if err := m.expireLocked(); err != nil {
			m.mu.Unlock()
			m.storageFailed()
			m.mu.Lock()
		}
	}
	limits, _ := runtimeLimits(m.ledger.cfg.Runtime, m.ledger.cfg.Sessions[session].Runtime)
	out := RuntimeStatus{Limits: limits, Active: make([]RuntimeReport, 0), Pauses: make([]RuntimePause, 0), StorageFailed: m.failed}
	project := m.ledger.cfg.Sessions[session].Project
	for _, trend := range m.trends {
		if session == "" || trend.scope == "global" || trend.scope == "session/"+session || trend.scope == "project/"+project {
			out.Trends = append(out.Trends, trend.add(m.now(), 0))
		}
	}
	for _, r := range m.active {
		if session == "" || session == r.report.Session {
			out.Active = append(out.Active, r.report)
		}
	}
	for key, p := range m.paused {
		if session == "" || key == "global" || key == "session/"+session || strings.HasPrefix(key, "project/") && key == "project/"+project {
			out.Pauses = append(out.Pauses, p)
		}
	}
	return out
}
