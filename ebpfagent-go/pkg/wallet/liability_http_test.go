package wallet

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRiskPolicyBufferAndCancellationEvidence(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		limit                      int64
		batch                      int
		perEvent, cancellationTail time.Duration
	}{
		{"admission_refused", 115, 32, 0, 0},
		{"burst_32", 125, 32, 0, 0},
		{"burst_64", 160, 64, 0, 0},
		{"paced_64_tail", 125, 64, time.Millisecond, 5 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type invoice struct {
				Generated              int
				CancelledAt, StoppedAt time.Time
			}
			bills := make(chan invoice, 2)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				const event = `data: {"choices":[{"delta":{"content":"abcdefgh"}}]}` + "\n\n"
				bill := invoice{}
				flush := http.NewResponseController(w)
				if tc.perEvent == 0 {
					bill.Generated = tc.batch
					io.WriteString(w, strings.Repeat(event, tc.batch))
					flush.Flush()
				} else {
				send:
					for range tc.batch {
						select {
						case <-r.Context().Done():
							break send
						default:
						}
						bill.Generated++
						io.WriteString(w, event)
						if flush.Flush() != nil {
							break
						}
						time.Sleep(tc.perEvent)
					}
				}
				<-r.Context().Done()
				bill.CancelledAt = time.Now().UTC()
				if tc.cancellationTail > 0 {
					// Independent fixture charges five more already scheduled units
					// before the simulated supplier finishes after socket cancellation.
					time.Sleep(tc.cancellationTail)
					bill.Generated += 5
				}
				bill.StoppedAt = time.Now().UTC()
				bills <- bill
			}))
			defer upstream.Close()
			cfg := testConfig(t)
			cfg.Limit = tc.limit
			cfg.Runtime = &RuntimeOptions{Action: ptr("request")}
			cfg.Upstream = upstream.URL + "/v1/chat/completions"
			cfg.Reservation = ReservationOptions{Mode: "incremental", InitialTokens: 8, StepTokens: 8, CancellationMargin: 12, RetainBound: true, MaxUnknownAttempts: 1}
			expectedRisk := "unknown_liability_limit"
			if tc.name == "burst_64" {
				cfg.Reservation.MaxUnknownAttempts = 0
				cfg.Reservation.BlockUncovered = true
				expectedRisk = "unknown_liability_uncovered"
			}
			server, l, done := testGatewayServer(t, cfg, false)
			result := advancedSend(server.Client(), server.URL, "", "risk-burst", false, 50)
			await(t, done)
			if tc.limit < 120 {
				if result.status != 402 || result.id != "" || len(bills) != 0 {
					t.Fatalf("unexpected admission=%+v", result)
				}
				t.Logf("risk_burst_evidence={\"admission\":%d,\"limit_micros\":%d,\"requested_hold_micros\":120,\"margin_micros\":12,\"upstream_calls\":0}", result.status, tc.limit)
				return
			}
			bill := await(t, bills)
			a, err := l.Attempt(result.id)
			if err != nil || a.Runtime == nil || a.Liability != liabilityUnknown || a.Margin != 12 || result.err == nil || strings.Contains(result.body, "[DONE]") {
				t.Fatalf("fixture did not observe unknown: %+v %+v %v", result, a, err)
			}
			before := advancedSend(server.Client(), server.URL, "", "before-invoice", false, 50)
			await(t, done)
			if before.status != 503 || !strings.Contains(before.body, expectedRisk) {
				t.Fatalf("unknown gate=%+v", before)
			}
			amount := int64(100 + bill.Generated*4)
			c := Correction{ID: "fixture-risk-invoice", Attempt: a.ID, ExpectedRevision: a.Revision, Amount: amount, Reference: "independent event counter"}
			if err := l.Reconcile(c); err != nil {
				t.Fatal(err)
			}
			s, err := l.Status()
			if err != nil || s.Spent != amount || s.Unsettled != 0 || s.OverLimit != max(0, amount-tc.limit) {
				t.Fatalf("invoice failed: %+v %v", s, err)
			}
			after := advancedSend(server.Client(), server.URL, "", "after-invoice", false, 50)
			await(t, done)
			expected := 402
			if amount > a.Ceiling {
				expected = 503
			}
			if after.status != expected || after.id != "" {
				t.Fatalf("post-invoice retry=%+v want=%d", after, expected)
			}
			raw, err := json.Marshal(map[string]any{
				"limit_micros": tc.limit, "initial_held_micros": 120, "held_at_stop_micros": a.Runtime.Reserved, "margin_micros": a.Margin,
				"observed_micros": a.Runtime.EstimatedCost, "retained_micros": a.Amount, "mock_invoice_micros": amount,
				"settled_micros": s.Spent, "over_limit_micros": s.OverLimit, "uncovered_at_stop_micros": max(0, amount-a.Amount),
				"forwarded_events": strings.Count(result.body, "abcdefgh"), "generated_events": bill.Generated,
				"cancel_to_mock_us": bill.CancelledAt.Sub(a.Runtime.Cancelled).Microseconds(), "mock_tail_us": bill.StoppedAt.Sub(bill.CancelledAt).Microseconds(),
				"per_event_delay_us": tc.perEvent.Microseconds(), "before_invoice_status": before.status, "after_invoice_status": after.status,
				"runtime_reason": a.Runtime.Reason, "risk_reason": expectedRisk,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("risk_burst_evidence=%s", raw)
		})
	}
}

func TestContinuousUnknownLiabilityKeepsAllCharges(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 2000
	cfg.Reservation = ReservationOptions{Mode: "incremental", InitialTokens: 8, StepTokens: 8, MaxUnknownMicros: 216}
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
	for i := range 2 {
		r, err := m.start(t.Context(), "", req, limits)
		if err != nil {
			t.Fatal(err)
		}
		if err = r.dispatch(); err != nil {
			t.Fatal(err)
		}
		r.stop(fmt.Sprintf("interruption_%d", i), "request")
		r.finish()
	}
	s, err := l.Status()
	if err != nil || s.Liability.UnknownCount != 2 || s.Liability.UnknownMicros != 216 || s.AdmissionReason != errUnknownLimit.Error() {
		t.Fatalf("continuous liabilities=%+v %v", s, err)
	}
}
