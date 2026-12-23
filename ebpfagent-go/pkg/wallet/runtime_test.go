package wallet

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func ptr[T any](v T) *T { return &v }

func TestRuntimeDefaultsOverridesAndInvalidLimits(t *testing.T) {
	defaults, err := runtimeLimits(nil, nil)
	if err != nil || !defaults.Enabled || defaults.Cost != 100000 || defaults.OutputTokens != 8192 || defaults.duration != 180*time.Second {
		t.Fatalf("defaults: %+v %v", defaults, err)
	}
	var options RuntimeOptions
	if err := yaml.Unmarshal([]byte("enabled: false\nmax_output_tokens: 45\n"), &options); err != nil {
		t.Fatal(err)
	}
	got, err := runtimeLimits(&options, &RuntimeOptions{Cost: ptr(int64(80))})
	if err != nil || got.Enabled || got.Cost != 80 || got.OutputTokens != 45 {
		t.Fatalf("override: %+v %v", got, err)
	}
	for _, option := range []*RuntimeOptions{
		{Cost: ptr(int64(0))}, {Idle: ptr("0s")}, {Duration: ptr("bad")},
		{BytesPerToken: ptr(0.0)}, {Multiplier: ptr(0.9)}, {Action: ptr("silently_resume")},
	} {
		if _, err := runtimeLimits(option, nil); err == nil {
			t.Fatalf("accepted invalid option %+v", option)
		}
	}
}

func TestStreamMeterCountsDeltasAndCumulativeUsage(t *testing.T) {
	limits, _ := runtimeLimits(&RuntimeOptions{OutputTokens: ptr(int64(1000)), Cost: ptr(int64(10000))}, nil)
	price := Price{InputBound: 1000, InputRate: 1000000, OutputRate: 1000000, OutputBound: 1000}
	for _, tc := range []struct {
		kind   provider
		frames []string
		want   int64
	}{
		{chatAPI, []string{`{"choices":[{"delta":{"content":"abcdef","tool_calls":[{"function":{"arguments":"123456"}}]}}]}`}, 6},
		{responsesAPI, []string{`{"type":"response.output_text.delta","delta":"abcdef"}`, `{"type":"response.function_call_arguments.delta","delta":"123456"}`, `{"type":"response.output_text.done","text":"abcdef"}`}, 6},
		{messagesAPI, []string{`{"type":"content_block_delta","delta":{"type":"text_delta","text":"abcdef"}}`, `{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"123456"}}`}, 6},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			m := streamMeter{usage: streamUsage{protocol: tc.kind, model: "demo"}, price: price, limits: limits, requestOutput: 1000}
			for _, frame := range tc.frames {
				if reason, err := m.observe([]byte(frame)); reason != "" || err != nil {
					t.Fatalf("observe: %s %v", reason, err)
				}
			}
			if m.report.EstimatedTokens != tc.want {
				t.Fatalf("tokens=%d want %d", m.report.EstimatedTokens, tc.want)
			}
		})
	}
	m := streamMeter{usage: streamUsage{protocol: chatAPI, model: "demo"}, price: price, limits: limits, requestOutput: 1000}
	usage := `{"model":"demo","usage":{"prompt_tokens":10,"completion_tokens":100}}`
	for _, frame := range []string{usage, `{"choices":[{"delta":{"content":"abcdef"}}]}`, usage, `{"choices":[{"delta":{"content":"123456"}}]}`} {
		if reason, err := m.observe([]byte(frame)); reason != "" || err != nil {
			t.Fatalf("observe: %s %v", reason, err)
		}
	}
	if m.report.EstimatedTokens != 106 || m.report.EstimatedCost != 116 {
		t.Fatalf("duplicate cumulative usage counted incorrectly: %+v", m.report)
	}
	if reason, err := m.observe([]byte(strings.Replace(usage, ":100}", ":99}", 1))); reason != "malformed_stream" || err == nil {
		t.Fatal("accepted decreasing usage")
	}
}

func TestRuntimePauseAdmissionSettlementRaceAndResume(t *testing.T) {
	for range 20 {
		cfg := testConfig(t)
		cfg.Limit = 100000
		l, err := OpenLedger(cfg, "gateway")
		if err != nil {
			t.Fatal(err)
		}
		m, err := newRuntimeManager(l)
		if err != nil {
			t.Fatal(err)
		}
		limits, _ := runtimeLimits(nil, nil)
		req := preparedRequest{model: "demo", price: cfg.Models["demo"], output: 50}
		r, err := m.start(context.Background(), "", req, limits)
		if err != nil {
			t.Fatal(err)
		}
		r.dispatch()
		ready := make(chan struct{})
		var second *runningRequest
		var startErr, settleErr error
		var wg sync.WaitGroup
		wg.Go(func() { <-ready; r.stop("runtime_output_limit", "session") })
		wg.Go(func() { <-ready; second, startErr = m.start(context.Background(), "", req, limits) })
		wg.Go(func() { <-ready; settleErr = r.complete(12, false) })
		close(ready)
		wg.Wait()
		paused := len(m.status("").Pauses) > 0
		if paused && settleErr == nil {
			t.Fatal("cancelled attempt settled")
		}
		if !paused && settleErr != nil {
			t.Fatalf("settlement failed without pause: %v", settleErr)
		}
		if startErr != nil && !errors.Is(startErr, errScopePaused) {
			t.Fatal(startErr)
		}
		if paused && second != nil && second.ctx.Err() == nil {
			t.Fatal("admitted request escaped concurrent pause")
		}
		r.finish()
		if second != nil {
			second.finish()
		} // never dispatched: reservation released exactly once
		status, err := l.Status()
		if err != nil {
			t.Fatal(err)
		}
		if paused {
			if status.Spent != 0 || status.Unsettled != 150 {
				t.Fatalf("lost reservation %+v", status)
			}
			if err := l.ResumeRuntime("global", "operator-check"); err == nil {
				t.Fatal("resumed unsettled liability")
			}
			if err := l.Reconcile(Correction{ID: "fixture", Attempt: r.report.ID, Amount: 12, Reference: "fixture"}); err != nil {
				t.Fatal(err)
			}
			if err := l.ResumeRuntime("global", "checked billing"); err != nil {
				t.Fatal(err)
			}
		} else if status.Spent != 12 || status.Unsettled != 0 {
			t.Fatalf("double accounting %+v", status)
		}
		l.Close()
	}
}

func TestRuntimePauseSurvivesRestartAndRaisesLiability(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 1000
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	m, _ := newRuntimeManager(l)
	limits, _ := runtimeLimits(nil, nil)
	r, err := m.start(context.Background(), "", preparedRequest{model: "demo", price: cfg.Models["demo"], output: 50}, limits)
	if err != nil {
		t.Fatal(err)
	}
	r.dispatch()
	r.update(RuntimeReport{EstimatedCost: 200})
	r.stop("runtime_cost_limit", "session")
	r.finish()
	l.Close()
	l, err = OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m, err = newRuntimeManager(l)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.start(context.Background(), "", preparedRequest{}, limits); !errors.Is(err, errScopePaused) {
		t.Fatalf("restart admitted: %v", err)
	}
	status, err := l.Status()
	if err != nil || status.Unsettled != 200 {
		t.Fatalf("liability: %+v %v", status, err)
	}
	attempts, err := l.Attempts("", 10)
	if err != nil || len(attempts) != 1 || attempts[0].Runtime == nil || attempts[0].Runtime.Reason != "runtime_cost_limit" {
		t.Fatalf("missing runtime evidence: %+v %v", attempts, err)
	}
}

func TestRuntimeStorageFailureClosesAdmissionAndCancelsActive(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limit = 1000
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	m, _ := newRuntimeManager(l)
	limits, _ := runtimeLimits(nil, nil)
	request := preparedRequest{model: "demo", price: cfg.Models["demo"], output: 50}
	active, err := m.start(context.Background(), "", request, limits)
	if err != nil {
		t.Fatal(err)
	}
	active.dispatch()
	// A closed database is a deterministic storage-error injection; no real disk is damaged.
	l.Close()
	if _, err := m.start(context.Background(), "", request, limits); err == nil {
		t.Fatal("admitted with failed storage")
	}
	if !m.status("").StorageFailed || active.ctx.Err() == nil {
		t.Fatal("storage failure did not stop existing work")
	}
	active.finish()
	reopened, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	a, err := reopened.Attempt(active.report.ID)
	if err != nil || a.State != "reserved" || a.Amount != 150 {
		t.Fatalf("failed storage discarded or settled durable liability: %+v %v", a, err)
	}
	status, err := reopened.Status()
	if err != nil || status.Spent != 0 || status.Unsettled != 150 {
		t.Fatalf("unexpected reopened status: %+v %v", status, err)
	}
	c := Correction{ID: "storage-fixture-invoice", Attempt: active.report.ID, Amount: 5, ExpectedRevision: a.Revision, Reference: "mock invoice after storage recovery"}
	for range 2 {
		if err := reopened.Reconcile(c); err != nil {
			t.Fatal(err)
		}
	}
	status, err = reopened.Status()
	if err != nil || status.Spent != 5 || status.Unsettled != 0 {
		t.Fatalf("settlement replay changed totals: %+v %v", status, err)
	}
}
