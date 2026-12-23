package wallet

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIncrementalReservationAtomicTopupsAndCrossDay(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 250
	cfg.DailyLimit = 250
	cfg.Projects = map[string]int64{"p": 250}
	cfg.Sessions = map[string]Session{"a": {Project: "p", Limit: 250}, "b": {Project: "p", Limit: 250}}
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, id := range []string{"a", "b"} {
		if err := l.reserve(id, "demo", cfg.Models["demo"], 100, id); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, id := range []string{"a", "b"} {
		wg.Go(func() { _, err := l.extendReservation(id, 140, 150); results <- err })
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else if !errors.Is(err, errBudget) {
			t.Fatal(err)
		}
	}
	s, _ := l.Status()
	if success != 1 || s.Unsettled != 250 || s.Spent != 0 {
		t.Fatalf("oversubscribed: %+v successes=%d", s, success)
	}
	// Absolute target replay must not charge twice, including after restart.
	var winner string
	for _, id := range []string{"a", "b"} {
		a, _ := l.Attempt(id)
		if a.Amount == 150 {
			winner = id
		}
	}
	if amount, err := l.extendReservation(winner, 140, 150); err != nil || amount != 150 {
		t.Fatalf("replay %d %v", amount, err)
	}
	l.Close()
	l, err = OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if amount, err := l.extendReservation(winner, 140, 150); err != nil || amount != 150 {
		t.Fatalf("restart replay %d %v", amount, err)
	}
	// A topup spanning a day boundary also checks the current day's liabilities.
	cfg2 := testConfig(t)
	cfg2.Limit = 1000
	cfg2.DailyLimit = 150
	other, err := OpenLedger(cfg2, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	at := time.Date(2026, 1, 1, 23, 59, 0, 0, time.UTC)
	other.now = func() time.Time { return at }
	other.reserve("old", "demo", cfg2.Models["demo"], 100, "")
	at = at.Add(2 * time.Minute)
	other.reserve("today", "demo", cfg2.Models["demo"], 50, "")
	other.settle("today", 50, false)
	if _, err := other.extendReservation("old", 101, 120); !errors.Is(err, errBudget) {
		t.Fatalf("missed current-day cap: %v", err)
	}
}

func newAdvancedManager(t *testing.T) (*runtimeManager, preparedRequest, RuntimeLimits) {
	t.Helper()
	cfg := testConfig(t)
	cfg.Limit = 1000000
	cfg.Recovery.Cooldown = "0s"
	cfg.Plugin.Enabled = true
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	m, err := newRuntimeManager(l)
	if err != nil {
		t.Fatal(err)
	}
	limits, _ := runtimeLimits(nil, nil)
	return m, preparedRequest{model: "demo", price: cfg.Models["demo"], output: 50, stream: true}, limits
}

func pauseAndReconcile(t *testing.T, m *runtimeManager, req preparedRequest, limits RuntimeLimits) RuntimePause {
	t.Helper()
	r, err := m.start(context.Background(), "", req, limits)
	if err != nil {
		t.Fatal(err)
	}
	r.dispatch()
	r.stop("runtime_output_limit", "session")
	r.finish()
	a, _ := m.ledger.Attempt(r.report.ID)
	if err := m.reconcile(Correction{ID: newID(), Attempt: a.ID, ExpectedRevision: a.Revision, Amount: 5, Reference: "test fixture invoice"}); err != nil {
		t.Fatal(err)
	}
	return m.status("").Pauses[0]
}

func resumeCommand(p RuntimePause) ResumeCommand {
	return ResumeCommand{Scope: p.Scope, PauseID: p.ID, Revision: p.Revision, Reference: "test fixture reviewed"}
}

func TestHalfOpenSinglePermitSuccessAndStaleCommands(t *testing.T) {
	m, req, limits := newAdvancedManager(t)
	p := pauseAndReconcile(t, m, req, limits)
	cmd := resumeCommand(p)
	if _, err := m.resume(cmd); err != nil {
		t.Fatal(err)
	}
	if _, err := m.resume(cmd); !errors.Is(err, errCircuitConflict) {
		t.Fatalf("stale resume accepted: %v", err)
	}
	if _, err := m.start(context.Background(), "", req, limits); !errors.Is(err, errProbeRequired) {
		t.Fatalf("ordinary retry became probe: %v", err)
	}
	var wg sync.WaitGroup
	results := make(chan *runningRequest, 16)
	for range 16 {
		wg.Go(func() {
			r, err := m.start(context.Background(), "", req, limits, true)
			if err != nil && !errors.Is(err, errProbeRequired) {
				t.Error(err)
			}
			results <- r
		})
	}
	wg.Wait()
	close(results)
	var probe *runningRequest
	admitted := 0
	for r := range results {
		if r != nil {
			probe = r
			admitted++
		}
	}
	if admitted != 1 {
		t.Fatalf("admitted %d probes", admitted)
	}
	probe.dispatch()
	if err := m.reconcile(Correction{Attempt: probe.report.ID}); err == nil {
		t.Fatal("reconciled active probe")
	}
	if err := probe.complete(7, false); err != nil {
		t.Fatal(err)
	}
	probe.finish()
	if len(m.status("").Pauses) != 0 {
		t.Fatal("successful probe did not close circuit")
	}
	r, err := m.start(context.Background(), "", req, limits)
	if err != nil {
		t.Fatal(err)
	}
	r.finish()
	s, _ := m.ledger.Status()
	if s.Spent != 12 || s.Unsettled != 0 {
		t.Fatalf("probe accounting %+v", s)
	}
	events := m.pluginEvents("", "", 0)
	if len(events.Events) != 3 || events.Events[0].State != "paused" || events.Events[1].State != "half_open" || events.Events[2].State != "closed" {
		t.Fatalf("events %+v", events)
	}
}

func TestHalfOpenFailureExpiryCooldownAndRestart(t *testing.T) {
	for _, failure := range []string{"cancel", "missing_usage", "deadline", "restart"} {
		t.Run(failure, func(t *testing.T) {
			m, req, limits := newAdvancedManager(t)
			p := pauseAndReconcile(t, m, req, limits)
			if _, err := m.resume(resumeCommand(p)); err != nil {
				t.Fatal(err)
			}
			if failure == "restart" {
				// Simulate process loss after a durable permit claim: stop local
				// goroutines but deliberately omit the handler's finish cleanup.
				probe, err := m.start(context.Background(), "", req, limits, true)
				if err != nil {
					t.Fatal(err)
				}
				probe.dispatch()
				probe.cancel(context.Canceled)
				close(probe.watchStop)
				<-probe.watchDone
				cfg := m.ledger.cfg
				m.ledger.Close()
				reopened, err := OpenLedger(cfg, "gateway")
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				restored, err := newRuntimeManager(reopened)
				if err != nil {
					t.Fatal(err)
				}
				p = restored.status("").Pauses[0]
				if p.State != "paused" || p.Reason != "probe_interrupted_by_restart" {
					t.Fatalf("restart left half-open: %+v", p)
				}
				status, _ := reopened.Status()
				if status.Unsettled != 150 {
					t.Fatalf("crashed probe liability lost: %+v", status)
				}
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if failure == "deadline" {
				limits.duration = 10 * time.Millisecond
				limits.Duration = "10ms"
			}
			probe, err := m.start(ctx, "", req, limits, true)
			if err != nil {
				t.Fatal(err)
			}
			probe.dispatch()
			switch failure {
			case "cancel":
				cancel()
			case "missing_usage":
				probe.endUnsettled()
			case "deadline":
				<-probe.ctx.Done()
			}
			probe.finish()
			p = m.status("").Pauses[0]
			if p.State != "paused" || p.ProbeAttempt != "" {
				t.Fatalf("failure did not re-pause: %+v", p)
			}
			if _, err := m.resume(resumeCommand(p)); err == nil {
				t.Fatal("resumed unresolved probe")
			}
		})
	}
	m, req, limits := newAdvancedManager(t)
	p := pauseAndReconcile(t, m, req, limits)
	m.ledger.cfg.Recovery.cooldown = time.Hour
	if _, err := m.resume(resumeCommand(p)); err == nil {
		t.Fatal("ignored cooldown")
	}
	m.ledger.cfg.Recovery.cooldown = 0
	if _, err := m.resume(resumeCommand(p)); err != nil {
		t.Fatal(err)
	}
	at := m.now()
	m.now = func() time.Time { return at.Add(time.Minute) }
	p = m.status("").Pauses[0]
	if p.State != "paused" || p.Reason != "probe_not_started" {
		t.Fatalf("expired permit remained open: %+v", p)
	}
}

func TestRealtimeBurnCountsOnlyCumulativeIncrements(t *testing.T) {
	m, req, limits := newAdvancedManager(t)
	limits.BurnRate = 20 // 200 micros in 10 seconds
	first, _ := m.start(context.Background(), "", req, limits)
	first.dispatch()
	second, _ := m.start(context.Background(), "", req, limits)
	second.dispatch()
	first.update(RuntimeReport{EstimatedCost: 100})
	for range 10 {
		if err := first.accountProgress(); err != nil {
			t.Fatal("cumulative observation charged twice")
		}
	}
	first.update(RuntimeReport{EstimatedCost: 90})
	if err := first.accountProgress(); err != nil {
		t.Fatal(err)
	}
	second.update(RuntimeReport{EstimatedCost: 100})
	if err := second.accountProgress(); err == nil {
		t.Fatal("parallel costs did not trip burn rate")
	}
	if first.ctx.Err() == nil || second.ctx.Err() == nil {
		t.Fatal("burn rate did not cancel scope")
	}
	first.finish()
	second.finish()
	trend := &costTrend{scope: "session/a", window: time.Second}
	now := time.Now()
	if got := trend.add(now, 100); got.Rate != 100 {
		t.Fatalf("rate %+v", got)
	}
	if got := trend.add(now.Add(2*time.Second), 0); got.Cost != 0 {
		t.Fatalf("expired cost retained %+v", got)
	}
}

func TestRepeatedOutputIgnoresChunkBoundariesAndWhitespace(t *testing.T) {
	limits, _ := runtimeLimits(&RuntimeOptions{RepeatBlockBytes: ptr(32), RepeatThreshold: ptr(3), RepeatWindowBlocks: ptr(8)}, nil)
	payload := strings.Repeat("abcdefgh", 12)
	for _, chunk := range []int{1, 7, 32, 96} {
		var meter repeatMeter
		peak := 0
		for i := 0; i < len(payload); i += chunk {
			peak = max(peak, meter.feed([]string{payload[i:min(len(payload), i+chunk)]}, limits))
		}
		if peak != 3 {
			t.Fatalf("chunk %d failed, peak %d", chunk, peak)
		}
		if len(meter.counts) > 8 || len(meter.partial) > 32 {
			t.Fatal("unbounded detector")
		}
	}
	var spaces repeatMeter
	if count := spaces.feed([]string{strings.Repeat(" ", 3200)}, limits); count != 0 {
		t.Fatal("whitespace falsely tripped")
	}
}

func TestPluginBoundedCursorAndIdentityIsolation(t *testing.T) {
	m, _, _ := newAdvancedManager(t)
	m.ledger.cfg.Sessions = map[string]Session{"a": {Project: "p"}, "b": {Project: "q"}}
	m.plugin.capacity = 8
	m.mu.Lock()
	for i := 0; i < 20; i++ {
		m.emitLocked(RuntimePause{ID: newID(), Scope: "session/a"}, "paused")
	}
	m.mu.Unlock()
	page := m.pluginEvents("a", "", 0)
	if !page.ResetRequired || len(page.Events) != 8 {
		t.Fatalf("ring not bounded: %+v", page)
	}
	if page := m.pluginEvents("b", "", 0); len(page.Events) != 0 {
		t.Fatal("cross-session event disclosure")
	}
	if page := m.pluginEvents("a", "previous-process", 20); !page.ResetRequired {
		t.Fatal("missing restart gap")
	}
}

func TestProjectTrendCombinesDifferentSessionWindows(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 100000
	cfg.Projects = map[string]int64{"shared": 100000}
	cfg.Sessions = map[string]Session{
		"one": {Project: "shared", Limit: 100000, Runtime: &RuntimeOptions{Action: ptr("project"), TrendWindow: ptr("10s"), BurnRate: ptr(int64(20))}},
		"two": {Project: "shared", Limit: 100000, Runtime: &RuntimeOptions{Action: ptr("project"), TrendWindow: ptr("20s"), BurnRate: ptr(int64(20))}},
	}
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m, err := newRuntimeManager(l)
	if err != nil {
		t.Fatal(err)
	}
	req := preparedRequest{model: "demo", price: cfg.Models["demo"], output: 50, stream: true}
	firstLimits, _ := runtimeLimits(nil, cfg.Sessions["one"].Runtime)
	secondLimits, _ := runtimeLimits(nil, cfg.Sessions["two"].Runtime)
	first, err := m.start(context.Background(), "one", req, firstLimits)
	if err != nil {
		t.Fatal(err)
	}
	first.dispatch()
	second, err := m.start(context.Background(), "two", req, secondLimits)
	if err != nil {
		t.Fatal(err)
	}
	second.dispatch()
	first.update(RuntimeReport{EstimatedCost: 100})
	if err := first.accountProgress(); err != nil {
		t.Fatal(err)
	}
	second.update(RuntimeReport{EstimatedCost: 100})
	if err := second.accountProgress(); err == nil {
		t.Fatal("project costs were partitioned by session windows")
	}
	if first.ctx.Err() == nil || second.ctx.Err() == nil {
		t.Fatal("project policy did not cancel both sessions")
	}
	first.finish()
	second.finish()
	if pauses := m.status("").Pauses; len(pauses) != 1 || pauses[0].Scope != "project/shared" {
		t.Fatalf("wrong pause %+v", pauses)
	}
}

func TestTopupSettlementAndPauseRace(t *testing.T) {
	for range 25 {
		m, req, limits := newAdvancedManager(t)
		m.ledger.cfg.Reservation = ReservationOptions{Mode: "incremental", InitialTokens: 4, StepTokens: 4}
		r, err := m.start(context.Background(), "", req, limits)
		if err != nil {
			t.Fatal(err)
		}
		r.dispatch()
		r.update(RuntimeReport{EstimatedTokens: 20, EstimatedCost: 120})
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() { <-start; r.accountProgress() })
		wg.Go(func() { <-start; r.complete(12, false) })
		wg.Go(func() { <-start; r.stop("race_fixture", "session") })
		close(start)
		wg.Wait()
		r.finish()
		s, err := m.ledger.Status()
		if err != nil {
			t.Fatal(err)
		}
		a, err := m.ledger.Attempt(r.report.ID)
		if err != nil {
			t.Fatal(err)
		}
		switch a.State {
		case "settled":
			if a.Amount != 12 || s.Spent != 12 || s.Unsettled != 0 {
				t.Fatalf("double settlement/topup %+v %+v", a, s)
			}
		case "reserved":
			if a.Amount < 120 || s.Spent != 0 || s.Unsettled != a.Amount {
				t.Fatalf("lost liability %+v %+v", a, s)
			}
		default:
			t.Fatalf("invalid final state %s", a.State)
		}
	}
}

func TestNestedHalfOpenPermitsCommitTogether(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 100000
	cfg.Recovery.Cooldown = "0s"
	cfg.Projects = map[string]int64{"p": 100000}
	cfg.Sessions = map[string]Session{"s": {Project: "p", Limit: 100000}}
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m, err := newRuntimeManager(l)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"project/p", "session/s"} {
		p := RuntimePause{ID: newID(), Revision: 1, State: "paused", Scope: scope, At: time.Now()}
		if err := l.pauseRuntime(p); err != nil {
			t.Fatal(err)
		}
		m.paused[scope] = p
		if _, err := m.resume(resumeCommand(p)); err != nil {
			t.Fatal(err)
		}
	}
	limits, _ := runtimeLimits(nil, nil)
	req := preparedRequest{model: "demo", price: cfg.Models["demo"], output: 50}
	probe, err := m.start(context.Background(), "s", req, limits, true)
	if err != nil {
		t.Fatal(err)
	}
	probe.dispatch()
	if len(probe.probes) != 2 {
		t.Fatal("did not claim both scopes")
	}
	if err := probe.complete(5, false); err != nil {
		t.Fatal(err)
	}
	probe.finish()
	pauses, err := l.RuntimePauses()
	if err != nil || len(pauses) != 0 {
		t.Fatalf("partial recovery %+v %v", pauses, err)
	}
}

func TestProbeDoesNotPermanentlyEnableDisabledTrend(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 1000
	cfg.Runtime = &RuntimeOptions{Enabled: ptr(false)}
	cfg.Recovery.Cooldown = "0s"
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m, err := newRuntimeManager(l)
	if err != nil {
		t.Fatal(err)
	}
	p := RuntimePause{ID: newID(), Revision: 1, State: "paused", Scope: "global", At: time.Now()}
	l.pauseRuntime(p)
	m.paused[p.Scope] = p
	if _, err := m.resume(resumeCommand(p)); err != nil {
		t.Fatal(err)
	}
	limits, _ := runtimeLimits(cfg.Runtime, nil)
	probe, err := m.start(context.Background(), "", preparedRequest{model: "demo", price: cfg.Models["demo"], output: 50}, limits, true)
	if err != nil {
		t.Fatal(err)
	}
	probe.dispatch()
	if !probe.report.Limits.Enabled {
		t.Fatal("probe was unprotected")
	}
	if err := probe.complete(5, false); err != nil {
		t.Fatal(err)
	}
	probe.finish()
	if len(m.trends) != 0 {
		t.Fatal("probe changed the permanent disabled policy")
	}
}
