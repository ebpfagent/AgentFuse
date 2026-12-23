package wallet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testAdminToken = "test-only-management-token-distinct-0001"

func managedCall(client *http.Client, base, path, token string, payload any) (int, []byte, error) {
	method := http.MethodGet
	var raw []byte
	if payload != nil {
		method = http.MethodPost
		raw, _ = json.Marshal(payload)
	}
	request, _ := http.NewRequest(method, base+path, bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Wallet-Admin-Token", token)
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return response.StatusCode, body, err
}

type advancedResult struct {
	httpResult
	id string
}

func advancedSend(client *http.Client, base, session, prompt string, probe bool, output int64) advancedResult {
	body := fmt.Sprintf(`{"model":"demo","stream":true,"max_completion_tokens":%d,"messages":[{"role":"user","content":%q}]}`, output, prompt)
	request, _ := http.NewRequest(http.MethodPost, base+"/v1/chat/completions", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer fake-provider-key")
	if probe {
		request.Header.Set("X-Wallet-Probe", "true")
	}
	if session != "" {
		request.Header.Set("X-Wallet-Session", session)
		request.Header.Set("X-Wallet-Token", "test-only-local-session-token-"+session)
	}
	response, err := client.Do(request)
	if err != nil {
		return advancedResult{httpResult: httpResult{err: err}}
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	return advancedResult{httpResult: httpResult{body: string(raw), status: response.StatusCode, proto: response.ProtoMajor, err: err}, id: response.Header.Get("X-Wallet-Attempt")}
}

func TestIncrementalHTTPRefillFailureCutsStreamAndRetainsLiability(t *testing.T) {
	cancelled := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		for range 10 {
			io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"abcdefgh\"}}]}\n\n")
			http.NewResponseController(w).Flush()
		}
		<-r.Context().Done()
		cancelled <- struct{}{}
	}))
	defer upstream.Close()
	cfg := testConfig(t)
	cfg.Limit = 125
	cfg.Upstream = upstream.URL + "/v1/chat/completions"
	cfg.Reservation = ReservationOptions{Mode: "incremental", InitialTokens: 8, StepTokens: 8}
	server, l, finished := testGatewayServer(t, cfg, false)
	result := advancedSend(server.Client(), server.URL, "", "refill", false, 50)
	await(t, cancelled)
	await(t, finished)
	a, err := l.Attempt(result.id)
	if result.err == nil || err != nil || a.Runtime == nil || a.Runtime.TopUps < 1 || a.Runtime.Reason != "reservation_exhausted" {
		t.Fatalf("refill result %+v attempt %+v %v", result, a, err)
	}
	s, _ := l.Status()
	if s.Spent != 0 || s.Unsettled < 128 || s.Available != 0 {
		t.Fatalf("observed overrun was lost: %+v", s)
	}
}

func TestOnlineReconciliationHalfOpenAndPluginHTTP(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		if strings.Contains(string(raw), "loop") {
			fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", strings.Repeat("abcdefgh", 12))
			http.NewResponseController(w).Flush()
			<-r.Context().Done()
			return
		}
		io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: {\"model\":\"demo\",\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n")
	}))
	defer upstream.Close()
	cfg := testConfig(t)
	cfg.Limit = 1000
	cfg.Upstream = upstream.URL + "/v1/chat/completions"
	cfg.Recovery = RecoveryConfig{AdminTokenEnv: "WALLET_TEST_ADMIN", Cooldown: "0s", ProbeOutputTokens: 8}
	cfg.Runtime = &RuntimeOptions{RepeatThreshold: ptr(3), RepeatBlockBytes: ptr(32)}
	cfg.Plugin.Enabled = true
	t.Setenv("WALLET_TEST_ADMIN", testAdminToken)
	server, l, finished := testGatewayServer(t, cfg, false)
	result := advancedSend(server.Client(), server.URL, "", "loop", false, 50)
	await(t, finished)
	a, err := l.Attempt(result.id)
	if err != nil || a.Runtime == nil || a.Runtime.Reason != "repeated_output" {
		t.Fatalf("repeat did not trip: %+v %v", a, err)
	}
	call := func(path, token string, payload any, want int) []byte {
		t.Helper()
		code, body, err := managedCall(server.Client(), server.URL, path, token, payload)
		await(t, finished)
		if err != nil || code != want {
			t.Fatalf("%s: %d %s %v", path, code, body, err)
		}
		return body
	}
	call("/wallet/runtime", "invalid", nil, 401)
	var state struct{ Runtime RuntimeStatus }
	if err := json.Unmarshal(call("/wallet/runtime", testAdminToken, nil, 200), &state); err != nil {
		t.Fatal(err)
	}
	p := state.Runtime.Pauses[0]
	call("/wallet/runtime/resume", testAdminToken, resumeCommand(p), 409) // unresolved liability
	call("/wallet/reconcile", testAdminToken, Correction{ID: "fixture-invoice", Attempt: a.ID, ExpectedRevision: a.Revision, Amount: 7, Reference: "local mock billing"}, 200)
	call("/wallet/runtime/resume", testAdminToken, resumeCommand(p), 200)
	call("/wallet/runtime/resume", testAdminToken, resumeCommand(p), 409)
	result = advancedSend(server.Client(), server.URL, "", "retry", false, 8)
	await(t, finished)
	if result.status != 503 {
		t.Fatalf("normal retry entered half-open: %+v", result)
	}
	result = advancedSend(server.Client(), server.URL, "", "probe", true, 8)
	await(t, finished)
	if result.err != nil || !strings.Contains(result.body, "[DONE]") {
		t.Fatalf("probe failed: %+v", result)
	}
	result = advancedSend(server.Client(), server.URL, "", "normal", false, 50)
	await(t, finished)
	if result.err != nil || result.status != 200 {
		t.Fatalf("did not restore normal admission: %+v", result)
	}
	response, err := server.Client().Get(server.URL + "/wallet/plugin/events")
	if err != nil {
		t.Fatal(err)
	}
	var page PluginPage
	err = json.NewDecoder(response.Body).Decode(&page)
	response.Body.Close()
	await(t, finished)
	if err != nil || len(page.Events) != 3 || page.Events[2].State != "closed" {
		t.Fatalf("plugin events %+v %v", page, err)
	}
}
