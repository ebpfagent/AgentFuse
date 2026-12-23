package wallet

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testConfig(t *testing.T) Config {
	return Config{Scope: "test-project", Currency: "USD", Limit: 150, Warn: 75,
		Ledger: filepath.Join(t.TempDir(), "wallet.db"), Listen: "127.0.0.1:8765",
		MaxInFlight: 16, Models: map[string]Price{"demo": {InputRate: 1_000_000, OutputRate: 1_000_000, InputBound: 100, OutputBound: 50}}}
}

func TestConcurrentReservationAndRestart(t *testing.T) {
	cfg := testConfig(t)
	ledger, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			err := ledger.reserve(newID(), "demo", cfg.Models["demo"], cfg.Limit, "")
			if err == nil {
				admitted.Add(1)
			} else if !errors.Is(err, errBudget) {
				t.Errorf("reserve: %v", err)
			}
		})
	}
	wg.Wait()
	if got := admitted.Load(); got != 1 {
		t.Errorf("admitted %d attempts, want 1", got)
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	ledger, err = OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	s, err := ledger.Status()
	if err != nil || s.Unsettled != cfg.Limit || s.Available != 0 || s.State != "budget_exhausted" {
		t.Fatalf("reopened status = %+v, err = %v", s, err)
	}
	if err := ledger.reserve(newID(), "demo", cfg.Models["demo"], 1, ""); !errors.Is(err, errBudget) {
		t.Fatalf("reserve after restart = %v", err)
	}
}

func TestGatewaySettlesOnlyCompleteUsageAndBlocksBeforeForwarding(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		var mapped chatRequest
		if err := json.NewDecoder(r.Body).Decode(&mapped); err != nil {
			t.Errorf("decode upstream request: %v", err)
		}
		if mapped.MaxComplete == nil || *mapped.MaxComplete != 10 {
			t.Error("gateway did not forward the output bound")
		}
		if !mapped.Stream {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"model":"demo","usage":{"prompt_tokens":10,"completion_tokens":5}}`)
			return
		}
		if mapped.StreamOptions == nil || !mapped.StreamOptions.IncludeUsage {
			t.Error("gateway did not request terminal usage")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"model\":\"demo\",\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\n")
		if upstreamCalls.Load() == 2 {
			io.WriteString(w, "data: [DONE]\n\n")
		}
	}))
	defer upstream.Close()
	cfg := testConfig(t)
	cfg.Upstream = upstream.URL + "/v1/chat/completions"
	ledger, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	gateway, err := NewGateway(cfg, ledger)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gateway)
	defer srv.Close()
	post := func(body string, want int, snippet string, truncated ...bool) {
		t.Helper()
		r, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer local-test-key")
		resp, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		wantTruncated := len(truncated) > 0 && truncated[0]
		if (err != nil) != wantTruncated || resp.StatusCode != want || !strings.Contains(string(raw), snippet) {
			t.Fatalf("response = %d %q, err = %v; want %d with %q", resp.StatusCode, raw, err, want, snippet)
		}
	}
	const base = `{"model":"demo","messages":[{"role":"user","content":"hello"}],"max_completion_tokens":10`
	post(base+`}`, http.StatusOK, `"prompt_tokens":10`)
	post(base+`,"stream":true}`, http.StatusOK, `[DONE]`)
	post(base+`,"stream":true}`, http.StatusOK, `"prompt_tokens":3`, true)
	post(base+`}`, http.StatusPaymentRequired, `budget_exhausted`)
	post(strings.Replace(base+`}`, `"demo"`, `"unknown"`, 1), http.StatusBadRequest, `unpriced_model`)
	if got := upstreamCalls.Load(); got != 3 {
		t.Errorf("upstream got %d calls, want 3", got)
	}
	s, err := ledger.Status()
	if err != nil || s.Spent != 20 || s.Unsettled != 110 || s.Available != 20 {
		t.Fatalf("status = %+v, err = %v", s, err)
	}
}

func TestGuardReplaysStableCommandAndRequiresApplied(t *testing.T) {
	cfg := testConfig(t)
	cfg.Target = "registered-target"
	dir := newSocketDir(t)
	cfg.ControlSocket = filepath.Join(dir, "control.sock")
	ln, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	commands := make(chan controlCommand, 2)
	go func() {
		for _, state := range []string{"accepted", "applied"} {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(time.Second))
			var cmd controlCommand
			if err := json.NewDecoder(conn).Decode(&cmd); err == nil {
				commands <- cmd
				json.NewEncoder(conn).Encode(controlAck{1, cmd.ID, cmd.Target, state})
			}
			conn.Close()
		}
	}()
	const frame = `{"schema_version":1,"type":"priced_usage","attempt_id":"attempt-01","scope":"test-project","currency":"USD","amount_micros":150}` + "\n"
	for _, wantError := range []bool{true, false} {
		ledger, err := OpenLedger(cfg, "guard")
		if err != nil {
			t.Fatal(err)
		}
		err = RunTelemetry(context.Background(), "guard", cfg, ledger, strings.NewReader(frame+frame))
		status, statusErr := ledger.Status()
		ledger.Close()
		if (err != nil) != wantError || statusErr != nil || status.Spent != 150 {
			t.Fatalf("run with wantError=%v: %v, status = %+v (%v)", wantError, err, status, statusErr)
		}
	}
	if len(commands) != 2 {
		t.Fatalf("received %d commands, want 2", len(commands))
	}
	first, second := <-commands, <-commands
	if first != second || first.Target != cfg.Target || first.Action != "ensure_egress_blocked" || !validID(first.ID) {
		t.Fatalf("commands = %+v and %+v", first, second)
	}
}

func newSocketDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("requires Unix peer UID verification")
	}
	// Keep sockaddr_un paths short even under a long macOS TMPDIR.
	dir, err := os.MkdirTemp("/tmp", "wallet-control-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
