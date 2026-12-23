package wallet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBudgetCompetitionByScope(t *testing.T) {
	for _, scope := range []string{"global", "project", "session", "day"} {
		t.Run(scope, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.Limit, cfg.DailyLimit = 2_000, 2_000
			cfg.Projects = map[string]int64{"p": 2_000}
			cfg.Sessions = map[string]Session{"one": {Project: "p", Limit: 2_000}, "two": {Project: "p", Limit: 2_000}}
			second := "two"
			switch scope {
			case "global":
				cfg.Limit = 100
			case "project":
				cfg.Projects["p"] = 100
			case "session":
				cfg.Sessions["one"] = Session{Project: "p", Limit: 100}
				second = "one"
			case "day":
				cfg.DailyLimit = 100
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
			limits, _ := runtimeLimits(nil, nil)
			price := cfg.Models["demo"]
			price.InputBound = 50
			req := preparedRequest{model: "demo", price: price, output: 50, stream: true}
			var wg sync.WaitGroup
			gate := make(chan struct{})
			runs := make(chan *runningRequest, 2)
			errs := make(chan error, 2)
			for _, session := range []string{"one", second} {
				wg.Go(func() {
					<-gate
					r, err := m.start(context.Background(), session, req, limits)
					if err != nil {
						errs <- err
					} else {
						runs <- r
					}
				})
			}
			close(gate)
			wg.Wait()
			close(runs)
			if len(runs) != 1 || len(errs) != 1 {
				t.Fatalf("admitted=%d rejected=%d", len(runs), len(errs))
			}
			if err := <-errs; !errors.Is(err, errBudget) || scope != "global" && !strings.Contains(err.Error(), scope+"/") {
				t.Fatalf("wrong budget refusal for %s: %v", scope, err)
			}
			r := <-runs
			if err := r.dispatch(); err != nil {
				t.Fatal(err)
			}
			c := Correction{ID: "active-invoice", Attempt: r.report.ID, Amount: 5, Reference: "test invoice"}
			if err := m.reconcile(c); err == nil || err.Error() != "cannot_reconcile_active_attempt" {
				t.Fatalf("active reconciliation: %v", err)
			}
			// The request is fully funded even when its available scope is zero.
			r.update(RuntimeReport{EstimatedCost: 99, EstimatedTokens: 49})
			if err := r.accountProgress(); err != nil || r.ctx.Err() != nil {
				t.Fatalf("funded reservation was stopped: %v %v", err, r.ctx.Err())
			}
			if err := r.complete(5, false); err != nil {
				t.Fatal(err)
			}
			r.finish()
			s, err := l.Status()
			if err != nil || s.Spent != 5 || s.Unsettled != 0 {
				t.Fatalf("wrong settlement: %+v %v", s, err)
			}
		})
	}
}

func TestUsageStreamBoundariesAndFinalAccounting(t *testing.T) {
	const content = "data: {\"choices\":[\n" +
		"data: {\"delta\":{\"content\":\"tiny\"}}]}\n\n"
	const usage = `data: {"model":"demo","usage":{"prompt_tokens":3,"completion_tokens":4}}` + "\n\n"
	const decreased = `data: {"model":"demo","usage":{"prompt_tokens":3,"completion_tokens":3}}` + "\n\n"
	const malformed = `data: {"model":"demo","usage":{"prompt_tokens":3,"completion_tokens":"4"}}` + "\n\n"
	const done = "data: [DONE]\n\n"
	for _, tc := range []struct {
		name, tail, reason string
		amount             int64
		forwardsDone       bool
	}{
		{"final_only", usage + done, "completed", 7, true},
		{"repeated", usage + usage + done, "completed", 7, true},
		{"missing_with_provider_terminal", done, "usage_unavailable", 150, true},
		{"missing_with_truncated_body", "", "unexpected_stream_eof", 150, false},
		{"decreasing", usage + decreased + done, "malformed_stream", 150, false},
		{"invalid_format", malformed + done, "malformed_stream", 150, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				data := ": heartbeat\n\n" + content + tc.tail
				controller := http.NewResponseController(w)
				for len(data) > 0 {
					n := min(3, len(data))
					if _, err := io.WriteString(w, data[:n]); err != nil || controller.Flush() != nil {
						return
					}
					data = data[n:]
				}
			}))
			defer upstream.Close()
			cfg := testConfig(t)
			cfg.Upstream = upstream.URL + "/v1/chat/completions"
			srv, l, finished := testGatewayServer(t, cfg, false)
			r := advancedSend(srv.Client(), srv.URL, "", "local usage fixture", false, 50)
			await(t, finished)
			a, err := l.Attempt(r.id)
			if err != nil || a.Runtime == nil || a.Runtime.Reason != tc.reason || a.Amount != tc.amount ||
				a.Runtime.Settled != (tc.reason == "completed") {
				t.Fatalf("usage result status=%d read_error=%v attempt=%+v err=%v", r.status, r.err, a, err)
			}
			if r.status != 200 || !strings.Contains(r.body, "heartbeat") || !strings.Contains(r.body, "tiny") ||
				strings.Contains(r.body, "[DONE]") != tc.forwardsDone || (r.err == nil) != tc.forwardsDone ||
				strings.Contains(r.body, strings.TrimSpace(decreased)) || strings.Contains(r.body, strings.TrimSpace(malformed)) {
				t.Fatalf("incorrect forwarding: status=%d body=%q err=%v", r.status, r.body, r.err)
			}
		})
	}
}

func TestIncrementalBurstOverrunEvidence(t *testing.T) {
	for _, bufferedEvents := range []int{7, 10, 20} {
		t.Run(fmt.Sprintf("burst_%d", bufferedEvents), func(t *testing.T) {
			const limit int64 = 125
			const inputTokens int64 = 100
			const billedTokensPerEvent = 4
			const marker = "abcdefgh"
			observed := make(chan time.Time, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, strings.Repeat(`data: {"choices":[{"delta":{"content":"`+marker+`"}}]}`+"\n\n", bufferedEvents))
				http.NewResponseController(w).Flush()
				<-r.Context().Done()
				observed <- time.Now().UTC()
			}))
			defer upstream.Close()
			cfg := testConfig(t)
			cfg.Limit = limit
			cfg.Upstream = upstream.URL + "/v1/chat/completions"
			cfg.Reservation = ReservationOptions{Mode: "incremental", InitialTokens: 8, StepTokens: 8}
			server, l, finished := testGatewayServer(t, cfg, false)
			result := advancedSend(server.Client(), server.URL, "", "burst with independent invoice", false, 50)
			cancelledAt := await(t, observed)
			await(t, finished)
			a, err := l.Attempt(result.id)
			if err != nil || a.Runtime == nil || a.Runtime.Reason != "reservation_exhausted" ||
				a.Runtime.Cancelled.IsZero() || result.err == nil || strings.Contains(result.body, "[DONE]") {
				t.Fatalf("burst did not trigger incremental stop: %+v %+v %v", result, a, err)
			}
			forwardedEvents := strings.Count(result.body, marker)
			walletObservedEvents := a.Runtime.TextBytes / int64(len(marker))
			invoice := inputTokens + int64(bufferedEvents*billedTokensPerEvent)
			estimated := a.Runtime.EstimatedCost
			if int64(forwardedEvents+1) != walletObservedEvents || walletObservedEvents > int64(bufferedEvents) ||
				estimated <= limit || a.Amount != estimated || invoice < a.Amount {
				t.Fatalf("unexpected event/cost accounting: forwarded=%d metered=%d attempt=%+v invoice=%d", forwardedEvents, walletObservedEvents, a, invoice)
			}
			before, err := l.Status()
			if err != nil || before.Unsettled != a.Amount || before.Spent != 0 {
				t.Fatalf("lost unresolved liability: %+v %v", before, err)
			}
			c := Correction{ID: "burst-invoice", Attempt: a.ID, ExpectedRevision: a.Revision, Amount: invoice, Reference: "deterministic mock output token count"}
			if err := l.Reconcile(c); err != nil {
				t.Fatal(err)
			}
			after, err := l.Status()
			if err != nil || after.Spent != invoice || after.Unsettled != 0 || after.Available != 0 {
				t.Fatalf("lost upstream overrun: %+v %v", after, err)
			}
			evidence, err := json.Marshal(map[string]any{
				"upstream_generated_events": bufferedEvents, "gateway_metered_events": walletObservedEvents, "client_forwarded_events": forwardedEvents,
				"limit_micros": limit, "held_reservation_micros": a.Runtime.Reserved, "local_estimate_micros": estimated,
				"liability_micros": a.Amount, "mock_invoice_micros": invoice,
				"estimate_over_limit_micros": estimated - limit, "mock_over_limit_micros": invoice - limit,
				"mock_minus_estimate_micros": invoice - estimated, "cancel_observation_delay_us": cancelledAt.Sub(a.Runtime.Cancelled).Microseconds(),
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("burst_evidence=%s", evidence)
		})
	}
}
