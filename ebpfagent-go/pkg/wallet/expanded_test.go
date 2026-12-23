package wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestScopedBudgetsAndCrossDayReconciliation(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit, cfg.DailyLimit = 400, 160
	cfg.Timezone = "Asia/Shanghai"
	cfg.Projects = map[string]int64{"work": 130, "personal": 200}
	cfg.Sessions = map[string]Session{"one": {Project: "work", Limit: 80}, "two": {Project: "work", Limit: 90},
		"three": {Project: "personal", Limit: 200}}
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	before := time.Date(2026, 1, 1, 15, 59, 0, 0, time.UTC)
	l.now = func() time.Time { return before }
	reserve := func(id, session string, n int64, want string) {
		t.Helper()
		err := l.reserve(id, "demo", cfg.Models["demo"], n, session)
		if want == "" && err != nil || want != "" && (!errors.Is(err, errBudget) || !strings.Contains(err.Error(), want)) {
			t.Fatalf("reserve %s: %v, want %q", id, err, want)
		}
	}
	reserve("a", "one", 80, "")
	reserve("b", "one", 1, "session/one")
	reserve("c", "two", 51, "project/work")
	reserve("d", "three", 80, "")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l, err = OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.now = func() time.Time { return before.Add(2 * time.Minute) }
	reserve("e", "two", 1, "day/2026-01-02")
	c := Correction{ID: "invoice-a", Attempt: "a", Amount: 50, Reference: "fixture:invoice-a"}
	for range 2 {
		if err := l.Reconcile(c); err != nil {
			t.Fatal(err)
		}
	}
	stale := c
	stale.ID = "different-id"
	if err := l.Reconcile(stale); err == nil {
		t.Fatal("accepted stale revision")
	}
	reserve("f", "two", 60, "")
	l.now = func() time.Time { return before }
	s, err := l.Status()
	if err != nil || s.Spent != 50 || s.Unsettled != 140 || s.Budgets[0].Spent != 50 || s.Budgets[0].Available != 0 {
		t.Fatalf("status = %+v, err = %v", s, err)
	}
	list, err := l.Attempts("", 1)
	if err != nil || len(list) != 1 || list[0].ID != "a" || list[0].Revision != 1 || list[0].Evidence != "operator_reconciliation" {
		t.Fatalf("attempts = %+v, err = %v", list, err)
	}
}

func TestAtomicSharedProjectBudget(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 1000
	cfg.Projects = map[string]int64{"project": 10}
	cfg.Sessions = map[string]Session{"left": {Project: "project", Limit: 10}, "right": {Project: "project", Limit: 10}}
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, id := range []string{"left", "right"} {
		wg.Go(func() { results <- l.reserve(id, "demo", cfg.Models["demo"], 10, id) })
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
	if success != 1 {
		t.Fatalf("accepted %d requests", success)
	}
}

func TestObservedV2HealthAndReplayAfterCorrection(t *testing.T) {
	cfg := testConfig(t)
	l, err := OpenLedger(cfg, "observe")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	amount := int64(12)
	e := usageEvent{Version: 2, Type: "priced_usage", ID: "attempt-1", Scope: cfg.Scope, Currency: cfg.Currency,
		Source: "collector-1", Sequence: 1, OccurredAt: l.now(), Amount: &amount, Request: "request-1"}
	frames := []usageEvent{e, e, e, e}
	frames[1].ID, frames[1].Sequence = "attempt-3", 3
	frames[2].ID, frames[2].Sequence = "attempt-2", 2
	frames[3].ID, frames[3].Source = "attempt-4", "collector-2"
	var input bytes.Buffer
	for _, item := range frames {
		if err := json.NewEncoder(&input).Encode(item); err != nil {
			t.Fatal(err)
		}
	}
	if err := RunTelemetry(context.Background(), "observe", cfg, l, &input); err != nil {
		t.Fatal(err)
	}
	if err := l.Reconcile(Correction{ID: "fix", Attempt: e.ID, Amount: 10, Reference: "fixture"}); err != nil {
		t.Fatal(err)
	}
	if err := l.accept(e); err != nil {
		t.Fatal(err)
	}
	s, err := l.Status()
	if err != nil || s.Spent != 46 || len(s.Sources) != 2 || s.Sources[0].Gaps != 1 ||
		s.Sources[0].Reordered != 1 || s.Sources[1].Sequence != 1 {
		t.Fatalf("status = %+v, err = %v", s, err)
	}
}

func TestProviderGatewayUsesSessionAndTerminalUsage(t *testing.T) {
	testCases := []struct {
		name, path, body, response string
		expected                   int64
	}{
		{"responses", "/v1/responses",
			`{"model":"demo","stream":true,"input":[{"type":"function_call","name":"test_fn","call_id":"call","arguments":"{}"},{"type":"function_call_output","call_id":"call","output":"ok"}],"tools":[{"type":"function","name":"test_fn","parameters":{"type":"object"}}]}`,
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"demo\",\"usage\":{\"input_tokens\":10,\"output_tokens\":2,\"input_tokens_details\":{\"cached_tokens\":2}}}}\n\n", 11},
		{"messages", "/v1/messages",
			`{"model":"demo","stream":true,"max_tokens":8,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"tool-7","name":"test_fn","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool-7","content":"ok"}]}]}`,
			"data: {\"type\":\"message_start\",\"message\":{\"model\":\"demo\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1,\"cache_creation_input_tokens\":2,\"cache_read_input_tokens\":2}}}\n\n" +
				"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n\n" +
				"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}\n\n" +
				"data: {\"type\":\"message_stop\"}\n\n", 22},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.Limit = 500
			cfg.Projects = map[string]int64{"team": 350}
			cfg.Sessions = map[string]Session{"alpha": {Project: "team", Limit: 350, TokenEnv: "WALLET_TEST_ALPHA"}}
			const sessionToken = "local-only-test-session-token"
			t.Setenv("WALLET_TEST_ALPHA", sessionToken)
			p := cfg.Models["demo"]
			readRate, writeRate := int64(500000), int64(2000000)
			p.CachedRead, p.CacheWrite = &readRate, &writeRate
			cfg.Models["demo"] = p
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Header.Get("X-Wallet-Token") != "" {
					t.Error("session token reached upstream")
				}
				if tc.name == "messages" && r.Header.Get("X-Api-Key") != "mock-key" {
					t.Error("Anthropic key was not forwarded")
				}
				raw, err := io.ReadAll(r.Body)
				if err != nil || (!strings.Contains(string(raw), `"max_output_tokens":50`) && tc.name == "responses") {
					t.Errorf("upstream body = %q, err = %v", raw, err)
				}
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, tc.response)
			}))
			defer server.Close()
			cfg.Routes = map[string]string{tc.name: server.URL + tc.path}
			l, err := OpenLedger(cfg, "gateway")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			g, err := NewGateway(cfg, l)
			if err != nil {
				t.Fatal(err)
			}
			send := func(body, token string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Authorization", "Bearer mock-key")
				r.Header.Set("Anthropic-Version", "2023-06-01")
				r.Header.Set("X-Api-Key", "mock-key")
				r.Header.Set("X-Wallet-Session", "alpha")
				r.Header.Set("X-Wallet-Token", token)
				w := httptest.NewRecorder()
				g.ServeHTTP(w, r)
				return w
			}
			if w := send(tc.body, "wrong"); w.Code != 401 {
				t.Fatalf("wrong token: %d", w.Code)
			}
			if w := send(strings.Replace(tc.body, `"stream":true`, `"stream":true,"service_tier":"priority"`, 1), sessionToken); w.Code != 400 {
				t.Fatalf("unsupported billing option: %d", w.Code)
			}
			if w := send(tc.body, sessionToken); w.Code != 200 || !strings.Contains(w.Body.String(), "data:") {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body)
			}
			s, err := l.Status()
			if err != nil || calls.Load() != 1 || s.Spent != tc.expected || s.Unsettled != 0 {
				t.Fatalf("status = %+v, calls = %d, err = %v", s, calls.Load(), err)
			}
		})
	}
}

func TestControlV2PersistsPartialTripAndVerifiesExplicitResume(t *testing.T) {
	cfg := testConfig(t)
	cfg.Target, cfg.ControlVersion, cfg.Freeze = "managed-task", 2, true
	cfg.ControlSocket = filepath.Join(newSocketDir(t), "exec.sock")
	listener, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	plans := make(chan commandV2, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(time.Second))
			var cmd commandV2
			if json.NewDecoder(conn).Decode(&cmd) != nil {
				conn.Close()
				continue
			}
			out := replyV2{Version: 2, ID: cmd.ID, Target: cmd.Target}
			if cmd.Type == "capabilities" {
				out.Capabilities = []string{blockEgress, freezeTarget, thawTarget, allowEgress}
			} else {
				plans <- cmd
				for _, action := range cmd.Actions {
					state := "applied"
					if action == freezeTarget {
						state = "failed"
					}
					out.Actions = append(out.Actions, ActionResult{Action: action, State: state})
				}
			}
			json.NewEncoder(conn).Encode(out)
			conn.Close()
		}
	}()
	l, err := OpenLedger(cfg, "guard")
	if err != nil {
		t.Fatal(err)
	}
	amount := cfg.Limit
	if err := l.accept(usageEvent{Version: 1, Type: "priced_usage", Scope: cfg.Scope, Currency: cfg.Currency, ID: "run-a", Amount: &amount}); err != nil {
		t.Fatal(err)
	}
	s, err := l.Status()
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureGuard(context.Background(), cfg, l, s); err == nil {
		t.Fatal("accepted incomplete freeze")
	}
	s, err = l.Status()
	if err != nil || s.Control.State != "block_unconfirmed" || s.Control.Actions[0].State != "applied" || s.Control.Actions[1].State != "failed" {
		t.Fatalf("status = %+v, err = %v", s.Control, err)
	}
	if err := l.ResumeGuard(context.Background(), cfg); err == nil {
		t.Fatal("resumed exhausted ledger")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Limit *= 2
	l, err = OpenLedger(cfg, "resume")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.ResumeGuard(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	s, err = l.Status()
	if err != nil || s.Control.State != "resolved" {
		t.Fatalf("control = %+v, err = %v", s.Control, err)
	}
	incidents, err := l.Incidents()
	if err != nil || len(incidents) != 1 || incidents[0].State != "resolved" {
		t.Fatalf("incidents = %+v, err = %v", incidents, err)
	}
	if len(plans) != 2 {
		t.Fatalf("expected two plans; got %d", len(plans))
	}
	block, resume := <-plans, <-plans
	if strings.Join(block.Actions, ",") != blockEgress+","+freezeTarget ||
		strings.Join(resume.Actions, ",") != thawTarget+","+allowEgress {
		t.Fatalf("plans = %+v %+v", block, resume)
	}
}

func TestDetectionSeparatesSessionsAndUsesCompletedSamples(t *testing.T) {
	cfg := DetectionConfig{WindowSeconds: 10, BurnMicros: 25, RetryFailures: 2, RepeatRequests: 2, ContextGrowthPercent: 100, MaxRequests: 2}
	d := newDetector(cfg)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !d.canStart("a", now) || !d.canStart("a", now) || d.canStart("a", now) || !d.canStart("b", now) {
		t.Fatal("rate quota did not isolate sessions")
	}
	fp := d.fingerprint([]byte("request"))
	d.record("a", sample{at: now, fingerprint: fp, retryable: true})
	d.record("b", sample{at: now, fingerprint: fp, retryable: true})
	d.record("a", sample{at: now, fingerprint: fp, retryable: true})
	for i := range 4 {
		d.record("a", sample{at: now, fingerprint: d.fingerprint([]byte{byte(i)}), cost: 10, input: 10 + int64(i/3)*40})
	}
	findings := map[string]bool{}
	for _, f := range d.findings(now) {
		if f.Session != "a" {
			t.Fatalf("cross-session finding: %+v", f)
		}
		findings[f.Code] = true
	}
	for _, reason := range []string{"retry_storm", "repeated_request", "burn_rate", "context_growth"} {
		if !findings[reason] {
			t.Errorf("missing %s", reason)
		}
	}
	if len(d.findings(now.Add(10*time.Second))) != 0 || !d.canStart("a", now.Add(10*time.Second)) {
		t.Fatal("window did not expire")
	}
}

func TestGatewayPauseSurvivesRestartAfterBoundBreach(t *testing.T) {
	cfg := testConfig(t)
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	price := cfg.Models["demo"]
	if err := l.reserve("first", "demo", price, 50, ""); err != nil {
		t.Fatal(err)
	}
	if err := l.settle("first", 60, true); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l, err = OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s, err := l.Status()
	if err != nil || s.Pause == nil || s.State != "gateway_paused" || s.Spent != 60 || s.Unsettled != 0 {
		t.Fatalf("reopened status = %+v, err = %v", s, err)
	}
	if err := l.reserve("second", "demo", price, 10, ""); !errors.Is(err, errGatewayPaused) {
		t.Fatalf("reserve while paused: %v", err)
	}
	if err := l.ClearHalt("model upper bound replaced"); err != nil {
		t.Fatal(err)
	}
	if err := l.reserve("second", "demo", price, 10, ""); err != nil {
		t.Fatal(err)
	}
}
