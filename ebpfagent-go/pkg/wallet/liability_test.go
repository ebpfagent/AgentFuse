package wallet

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestLiabilityGateAllowsFundedInFlightAndVerifiedInvoice(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit, cfg.DailyLimit = 400, 400
	cfg.Reservation = ReservationOptions{Mode: "incremental", InitialTokens: 8, StepTokens: 8, CancellationMargin: 12, RetainBound: true, MaxUnknownAttempts: 1}
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m, err := newRuntimeManager(l)
	if err != nil {
		t.Fatal(err)
	}
	limits, _ := runtimeLimits(nil, nil)
	req := preparedRequest{model: "demo", price: cfg.Models["demo"], output: 50, stream: true}
	first, err := m.start(context.Background(), "", req, limits)
	if err != nil {
		t.Fatal(err)
	}
	req.stream = false
	funded, err := m.start(context.Background(), "", req, limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*runningRequest{first, funded} {
		if err := r.dispatch(); err != nil {
			t.Fatal(err)
		}
	}
	before, err := l.Status()
	if err != nil || before.Liability.InFlightMicros != 270 || before.Liability.InFlightCount != 2 || before.Liability.UnknownCount != 0 {
		t.Fatalf("unexpected initial reservations: %+v %+v %v", before, before.Liability, err)
	}
	first.update(RuntimeReport{EstimatedCost: 128, EstimatedTokens: 28})
	first.stop("fixture_interruption", "request")
	if _, err := m.start(context.Background(), "", req, limits); !errors.Is(err, errUnknownPending) {
		t.Fatalf("stop/write window admitted a request: %v", err)
	}
	first.finish()
	a, err := l.Attempt(first.report.ID)
	if err != nil || a.Amount != 150 || a.Margin != 12 || a.Liability != liabilityUnknown || a.Runtime.EstimatedCost != 128 {
		t.Fatalf("failed to retain affordable ceiling: %+v %v", a, err)
	}
	if _, err := m.start(context.Background(), "", req, limits); !errors.Is(err, errUnknownLimit) {
		t.Fatalf("equal count threshold must reject: %v", err)
	}
	funded.update(RuntimeReport{EstimatedCost: 150, EstimatedTokens: 50})
	if err := funded.accountProgress(); err != nil || funded.ctx.Err() != nil {
		t.Fatalf("funded work was interrupted: %v", err)
	}
	if err := funded.complete(150, false); err != nil {
		t.Fatal(err)
	}
	funded.finish()
	invoice := Correction{ID: "verified-over-limit", Attempt: a.ID, ExpectedRevision: a.Revision, Amount: 310, Reference: "synthetic invoice"}
	for range 2 {
		if err := m.reconcile(invoice); err != nil {
			t.Fatal(err)
		}
	}
	s, err := l.Status()
	if err != nil || s.Spent != 460 || s.Unsettled != 0 || s.OverLimit != 60 || s.Pause == nil ||
		s.Pause.Reason != "verified_invoice_exceeds_configured_bound" || s.Budgets[0].OverLimit != 60 {
		t.Fatalf("verified invoice was clipped or failed to latch pause: %+v %v", s, err)
	}
	if err := auditSoakLedger(l); err != nil {
		t.Fatal(err)
	}
	t.Logf("admission_held=120 margin=12 observed=128 retained=150 equality_gate=%s spent=460 over_limit=60 latched=%s", errUnknownLimit, s.Pause.Reason)
}

func TestLiabilityMarginCompetesAtomically(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 230
	cfg.Projects = map[string]int64{"p": 230}
	cfg.Sessions = map[string]Session{"a": {Project: "p", Limit: 230}, "b": {Project: "p", Limit: 230}}
	cfg.DailyLimit = 230
	cfg.Reservation = ReservationOptions{Mode: "incremental", InitialTokens: 8, StepTokens: 8, CancellationMargin: 12}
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
	limits, _ := runtimeLimits(nil, nil)
	run := make(chan *runningRequest, 2)
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	barrier := make(chan struct{})
	for _, id := range []string{"a", "b"} {
		wg.Go(func() {
			<-barrier
			r, err := m.start(context.Background(), id, req, limits)
			if err != nil {
				errs <- err
				return
			}
			run <- r
		})
	}
	close(barrier)
	wg.Wait()
	if len(run) != 1 || len(errs) != 1 || !errors.Is(<-errs, errBudget) {
		t.Fatalf("admitted=%d remaining_errors=%d", len(run), len(errs))
	}
	r := <-run
	r.finish() // proven undispatched
	s, err := l.Status()
	if err != nil || s.Unsettled != 0 || s.Liability.UnknownCount != 0 || s.Spent != 0 {
		t.Fatalf("undispatched release: %+v %v", s, err)
	}
}

func TestLegacyLiabilityMigrationAndExclusiveWriter(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 500
	cfg.Reservation.MaxUnknownMicros = 125
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.reserve("synthetic-old", "demo", cfg.Models["demo"], 125, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLedger(cfg, "gateway"); !errors.Is(err, bolt.ErrTimeout) || !strings.Contains(err.Error(), "locked by another instance") {
		t.Fatalf("second writer diagnostic: %v", err)
	}
	if err := l.db.Update(func(tx *bolt.Tx) error {
		meta := tx.Bucket(metadata)
		t, err := l.readTotals(tx)
		if err != nil {
			return err
		}
		a, err := readAttempt(tx.Bucket(attempts), "synthetic-old")
		if err != nil {
			return err
		}
		t.Liability = nil
		a.Liability = ""
		if err := putJSON(meta, totalsKey, t); err != nil {
			return err
		}
		if err := putJSON(tx.Bucket(attempts), []byte("synthetic-old"), a); err != nil {
			return err
		}
		return tx.DeleteBucket(liabilityPending)
	}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		l, err = OpenLedger(cfg, "gateway")
		if err != nil {
			t.Fatal(err)
		}
		a, err := l.Attempt("synthetic-old")
		s, statusErr := l.Status()
		if err != nil || statusErr != nil || a.Liability != liabilityUnknown || a.Amount != 125 || s.Liability.UnknownMicros != 125 || s.Liability.UncoveredCount != 1 || s.AdmissionReason != errUnknownLimit.Error() {
			t.Fatalf("migration failed: %+v %+v %v %v", a, s, err, statusErr)
		}
		if err = l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	l, err = OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	if err = l.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(liabilityPending) }); err != nil {
		t.Fatal(err)
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenLedger(cfg, "gateway"); err == nil || !strings.Contains(err.Error(), "index is missing") {
		t.Fatalf("invalid upgraded layout opened: %v", err)
	}
}

func TestGatewayLiabilityRemainsAcrossDayAndBudgetIncrease(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit, cfg.DailyLimit = 200, 200
	cfg.Reservation.BlockUncovered = true
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	m, err := newRuntimeManager(l)
	if err != nil {
		t.Fatal(err)
	}
	l.now = func() time.Time { return time.Date(2026, 11, 24, 23, 59, 0, 0, time.UTC) }
	cfg.Reservation.Mode = "incremental"
	l.cfg.Reservation.Mode = "incremental"
	l.cfg.Reservation.InitialTokens = 8
	req := preparedRequest{model: "demo", price: cfg.Models["demo"], output: 50, stream: true}
	limits, _ := runtimeLimits(nil, nil)
	run, err := m.start(context.Background(), "", req, limits)
	if err != nil {
		t.Fatal(err)
	}
	if err := run.dispatch(); err != nil {
		t.Fatal(err)
	}
	run.stop("fixture_interruption", "request")
	run.finish()
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Limit, cfg.DailyLimit = 900, 900
	l, err = OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.now = func() time.Time { return time.Date(2026, 11, 25, 0, 1, 0, 0, time.UTC) }
	s, err := l.Status()
	if err != nil || s.Liability.UnknownCount != 1 || s.Unsettled != 108 || s.AdmissionReason != errUnknownUncovered.Error() || s.Budgets[0].Unsettled != 108 {
		raw, _ := json.Marshal(s)
		t.Fatalf("cross-day risk: %s %v", raw, err)
	}
}

func TestPendingUnknownAllowsCoveredEventWithoutPrefetch(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 1000
	cfg.Reservation = ReservationOptions{Mode: "incremental", InitialTokens: 4, StepTokens: 4, MaxUnknownAttempts: 1}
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
	limits, _ := runtimeLimits(nil, nil)
	start := func() *runningRequest {
		t.Helper()
		r, err := m.start(t.Context(), "", req, limits)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.dispatch(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	first, peer := start(), start()
	first.stop("fixture", "request")
	peer.update(RuntimeReport{EstimatedTokens: 3, EstimatedCost: 103})
	if err := peer.accountProgress(); err != nil {
		t.Fatalf("covered event interrupted: %v", err)
	}
	if peer.reserved != 104 || peer.report.TopUps != 0 {
		t.Fatalf("pending liability permitted speculative refill: held=%d topups=%d", peer.reserved, peer.report.TopUps)
	}
	peer.update(RuntimeReport{EstimatedTokens: 5, EstimatedCost: 105})
	var stopped *stopError
	if err := peer.accountProgress(); !errors.As(err, &stopped) || stopped.reason != errUnknownPending.Error() {
		t.Fatalf("required refill did not stop during liability write: %v", err)
	}
	first.finish()
	peer.finish()
	s, err := l.Status()
	if err != nil || s.Liability.UnknownMicros != 209 || s.Liability.UnknownCount != 2 || s.Liability.InFlightCount != 0 {
		t.Fatalf("pending liabilities lost on finish: %+v %v", s, err)
	}
	t.Log("covered event allowed without prefetch; unfunded event rejected; both interrupted liabilities persisted")
}
