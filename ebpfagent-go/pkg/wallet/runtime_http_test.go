package wallet

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type httpResult struct {
	body          string
	status, proto int
	err           error
}

func streamRequest(client *http.Client, endpoint, session, prompt string) httpResult {
	return streamRequestWithReady(client, endpoint, session, prompt, nil)
}

func streamRequestWithReady(client *http.Client, endpoint, session, prompt string, ready chan<- int) httpResult {
	body := fmt.Sprintf(`{"model":"demo","stream":true,"messages":[{"role":"user","content":%q}]}`, prompt)
	r, _ := http.NewRequest(http.MethodPost, endpoint+"/v1/chat/completions", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer fake-local-provider-key")
	if session != "" {
		r.Header.Set("X-Wallet-Session", session)
		r.Header.Set("X-Wallet-Token", "test-only-local-session-token-"+session)
	}
	response, err := client.Do(r)
	if err != nil {
		return httpResult{err: err}
	}
	defer response.Body.Close()
	if ready != nil {
		ready <- response.ProtoMajor
	}
	raw, err := io.ReadAll(response.Body)
	return httpResult{body: string(raw), status: response.StatusCode, proto: response.ProtoMajor, err: err}
}

func await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for test peer")
		var zero T
		return zero
	}
}

func testGatewayServer(t *testing.T, cfg Config, h2 bool) (*httptest.Server, *Ledger, <-chan struct{}) {
	t.Helper()
	l, err := OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	handler, err := NewGateway(cfg, l)
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{}, 64)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { finished <- struct{}{} }()
		handler.ServeHTTP(w, r)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	if h2 {
		server.EnableHTTP2 = true
		server.StartTLS()
	} else {
		server.Start()
	}
	server.Client().Timeout = 5 * time.Second
	t.Cleanup(server.Close)
	return server, l, finished
}

func TestRuntimeHTTPInterruptsBeforeFinalUsage(t *testing.T) {
	for _, reason := range []string{"runtime_output_limit", "runtime_cost_limit"} {
		t.Run(reason, func(t *testing.T) {
			cancelled := make(chan struct{}, 1)
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n")
				http.NewResponseController(w).Flush()
				// No usage is sent; this tool argument delta alone crosses the runtime limit.
				fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":%q}}]}}]}\n\n", strings.Repeat("x", 40))
				http.NewResponseController(w).Flush()
				<-r.Context().Done()
				cancelled <- struct{}{}
			}))
			defer upstream.Close()
			cfg := testConfig(t)
			cfg.Upstream = upstream.URL + "/v1/chat/completions"
			cfg.Runtime = &RuntimeOptions{OutputTokens: ptr(int64(10))}
			if reason == "runtime_cost_limit" {
				cfg.Runtime = &RuntimeOptions{Cost: ptr(int64(110))}
			}
			server, l, finished := testGatewayServer(t, cfg, false)
			result := streamRequest(server.Client(), server.URL, "", "generate")
			await(t, cancelled)
			await(t, finished)
			if result.err == nil || strings.Contains(result.body, "xxxx") || strings.Contains(result.body, "[DONE]") {
				t.Fatalf("not interrupted: %+v", result)
			}
			list, err := l.Attempts("", 10)
			if err != nil || len(list) != 1 || list[0].Runtime == nil || list[0].Runtime.Reason != reason || list[0].State != "reserved" {
				t.Fatalf("attempts %+v, err %v", list, err)
			}
			status, _ := l.Status()
			if status.Unsettled != 150 || status.Spent != 0 {
				t.Fatalf("reservation lost: %+v", status)
			}
			retry := streamRequest(server.Client(), server.URL, "", "retry")
			await(t, finished)
			if retry.status != 503 || !strings.Contains(retry.body, "runtime_scope_paused") || calls.Load() != 1 {
				t.Fatalf("retry escaped pause: %+v calls %d", retry, calls.Load())
			}
		})
	}
}

func TestRuntimeHTTPWatchdogsAndMalformedStreams(t *testing.T) {
	cases := []struct {
		reason, payload string
		options         *RuntimeOptions
	}{
		{"stream_idle_timeout", "", &RuntimeOptions{Idle: ptr("40ms")}},
		{"stream_duration_limit", "", &RuntimeOptions{Idle: ptr("5s"), Duration: ptr("40ms")}},
		{"stream_size_limit", ":" + strings.Repeat("x", 200) + "\n\n", &RuntimeOptions{StreamBytes: ptr(int64(100))}},
		{"sse_event_size_limit", "data: " + strings.Repeat("x", 300) + "\n\n", &RuntimeOptions{EventBytes: ptr(128)}},
		{"sse_event_size_limit", strings.Repeat("data: 12345678901234567890\n", 6) + "\n", &RuntimeOptions{EventBytes: ptr(128)}},
		{"malformed_stream", "data: {broken}\n\n", nil},
	}
	for _, tc := range cases {
		t.Run(tc.reason, func(t *testing.T) {
			cancelled := make(chan struct{}, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, ": ready\n\n")
				http.NewResponseController(w).Flush()
				io.WriteString(w, tc.payload)
				http.NewResponseController(w).Flush()
				<-r.Context().Done()
				cancelled <- struct{}{}
			}))
			defer upstream.Close()
			cfg := testConfig(t)
			cfg.Upstream = upstream.URL + "/v1/chat/completions"
			cfg.Runtime = tc.options
			server, l, finished := testGatewayServer(t, cfg, false)
			result := streamRequest(server.Client(), server.URL, "", "generate")
			await(t, cancelled)
			await(t, finished)
			if result.err == nil {
				t.Fatalf("stream ended as success: %+v", result)
			}
			list, _ := l.Attempts("", 10)
			if len(list) != 1 || list[0].Runtime == nil || list[0].Runtime.Reason != tc.reason || list[0].Runtime.StreamBytes == 0 {
				t.Fatalf("missing reason/bytes %+v", list)
			}
		})
	}
}

func TestRuntimeHTTPScopeCancellationDoesNotCloseOtherHTTP2Streams(t *testing.T) {
	for _, action := range []string{"session", "project"} {
		t.Run(action, func(t *testing.T) {
			type startedStream struct{ name, connection string }
			ready := make(chan startedStream, 3)
			clientReady := make(chan int, 3)
			cancelled := make(chan string, 3)
			trigger, finishOther := make(chan struct{}), make(chan struct{})
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				name := "other"
				if strings.Contains(string(raw), "trigger") {
					name = "trigger"
				} else if strings.Contains(string(raw), "sibling") {
					name = "sibling"
				}
				if r.ProtoMajor != 2 {
					t.Error("upstream did not use HTTP/2")
				}
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, ": started\n\n")
				http.NewResponseController(w).Flush()
				ready <- startedStream{name, r.RemoteAddr}
				if name == "trigger" {
					select {
					case <-trigger:
					case <-r.Context().Done():
						return
					}
					fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", strings.Repeat("x", 40))
					http.NewResponseController(w).Flush()
				}
				select {
				case <-r.Context().Done():
					cancelled <- name
				case <-finishOther:
					io.WriteString(w, "data: {\"model\":\"demo\",\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n")
				}
			}))
			upstream.EnableHTTP2 = true
			upstream.StartTLS()
			defer upstream.Close()
			previous := http.DefaultTransport
			http.DefaultTransport = upstream.Client().Transport.(*http.Transport).Clone()
			defer func() { http.DefaultTransport = previous }()
			cfg := testConfig(t)
			cfg.Limit = 10000
			cfg.Upstream = upstream.URL + "/v1/chat/completions"
			cfg.Runtime = &RuntimeOptions{OutputTokens: ptr(int64(10)), Action: ptr(action)}
			cfg.Projects = map[string]int64{"one": 5000, "two": 5000}
			cfg.Sessions = map[string]Session{}
			for _, id := range []string{"alpha", "sibling", "beta"} {
				project := "one"
				if id == "beta" {
					project = "two"
				}
				env := "WALLET_TEST_" + id
				t.Setenv(env, "test-only-local-session-token-"+id)
				cfg.Sessions[id] = Session{Project: project, Limit: 5000, TokenEnv: env}
			}
			server, l, finished := testGatewayServer(t, cfg, true)
			results := make(map[string]chan httpResult)
			var upstreamConnection string
			for _, name := range []string{"trigger", "sibling", "other"} {
				session := "alpha"
				if name == "other" {
					session = "beta"
				} else if name == "sibling" && action == "project" {
					session = "sibling"
				}
				ch := make(chan httpResult, 1)
				results[name] = ch
				go func() { ch <- streamRequestWithReady(server.Client(), server.URL, session, name, clientReady) }()
				got := await(t, ready)
				if got.name != name || await(t, clientReady) != 2 {
					t.Fatalf("unexpected ready stream %s", got.name)
				}
				if upstreamConnection == "" {
					upstreamConnection = got.connection
				} else if got.connection != upstreamConnection {
					t.Fatal("upstream streams used different HTTP/2 connections")
				}
			}
			close(trigger)
			victims := map[string]bool{await(t, cancelled): true, await(t, cancelled): true}
			if !victims["trigger"] || !victims["sibling"] {
				t.Fatalf("wrong cancellation scope: %v", victims)
			}
			for _, name := range []string{"trigger", "sibling"} {
				result := await(t, results[name])
				if result.err == nil || result.proto != 2 {
					t.Fatalf("HTTP2 stream not aborted: %+v", result)
				}
				await(t, finished)
			}
			select {
			case result := <-results["other"]:
				t.Fatalf("unrelated stream closed: %+v", result)
			default:
			}
			close(finishOther)
			result := await(t, results["other"])
			await(t, finished)
			if result.err != nil || !strings.Contains(result.body, "[DONE]") {
				t.Fatalf("unrelated request failed: %+v", result)
			}
			status, _ := l.Status()
			if status.Spent != 5 || status.Unsettled != 300 {
				t.Fatalf("cross-scope accounting: %+v", status)
			}
			// The authenticated status endpoint must not expose another session's active request.
			request, _ := http.NewRequest(http.MethodGet, server.URL+"/wallet/status", nil)
			request.Header.Set("X-Wallet-Session", "beta")
			request.Header.Set("X-Wallet-Token", "test-only-local-session-token-beta")
			response, err := server.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			var snapshot struct{ Runtime RuntimeStatus }
			err = json.NewDecoder(response.Body).Decode(&snapshot)
			response.Body.Close()
			await(t, finished)
			if err != nil || len(snapshot.Runtime.Pauses) != 0 {
				t.Fatalf("cross-session runtime status: %+v %v", snapshot, err)
			}
		})
	}
}

func TestRuntimeHTTPClientDisconnectKeepsReservation(t *testing.T) {
	ready, cancelled := make(chan struct{}, 1), make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, ": hello\n\n")
		http.NewResponseController(w).Flush()
		ready <- struct{}{}
		<-r.Context().Done()
		cancelled <- struct{}{}
	}))
	defer upstream.Close()
	cfg := testConfig(t)
	cfg.Upstream = upstream.URL + "/v1/chat/completions"
	server, l, finished := testGatewayServer(t, cfg, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := `{"model":"demo","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	r, _ := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/chat/completions", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer fake-key")
	response, err := server.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	await(t, ready)
	cancel()
	response.Body.Close()
	await(t, cancelled)
	await(t, finished)
	status, _ := l.Status()
	pauses, _ := l.RuntimePauses()
	if status.Unsettled != 150 || status.Spent != 0 || len(pauses) != 0 {
		t.Fatalf("disconnect incorrectly released or paused: %+v %+v", status, pauses)
	}
}

func TestRuntimeHTTPHeaderWaitCancelled(t *testing.T) {
	cancelled := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
		cancelled <- struct{}{}
	}))
	defer upstream.Close()
	cfg := testConfig(t)
	cfg.Upstream = upstream.URL + "/v1/chat/completions"
	cfg.Runtime = &RuntimeOptions{Idle: ptr("40ms")}
	server, l, finished := testGatewayServer(t, cfg, false)
	result := streamRequest(server.Client(), server.URL, "", "waiting")
	await(t, cancelled)
	await(t, finished)
	if result.status != 502 || !strings.Contains(result.body, "stream_idle_timeout") {
		t.Fatalf("header wait not cancelled: %+v", result)
	}
	list, _ := l.Attempts("", 10)
	if len(list) != 1 || list[0].Runtime == nil || list[0].Runtime.Reason != "stream_idle_timeout" {
		t.Fatalf("wrong report: %+v", list)
	}
}

func TestRuntimeHTTPDisabledAndMultilineEvent(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: message\ndata: {\"choices\":\ndata: [{\"delta\":{\"content\":\"abcdef\"}}]}\n\n")
		io.WriteString(w, "data: {\"model\":\"demo\",\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n")
	}))
	defer upstream.Close()
	cfg := testConfig(t)
	cfg.Upstream = upstream.URL + "/v1/chat/completions"
	cfg.Runtime = &RuntimeOptions{Enabled: ptr(false), Cost: ptr(int64(1)), OutputTokens: ptr(int64(1)), StreamBytes: ptr(int64(1))}
	server, l, finished := testGatewayServer(t, cfg, false)
	result := streamRequest(server.Client(), server.URL, "", "hello")
	await(t, finished)
	status, _ := l.Status()
	if result.err != nil || !strings.Contains(result.body, "[DONE]") || status.Spent != 5 || status.Unsettled != 0 {
		t.Fatalf("disabled/multiline %+v %+v", result, status)
	}
}
