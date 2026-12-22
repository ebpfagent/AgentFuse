package wallet

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/http/httputil"
	"os"
	"slices"
	"strings"
	"time"
)

const maxBody = 1 << 20
const statusBudget = http.StatusPaymentRequired

type gateway struct {
	ledger    *Ledger
	transport http.RoundTripper
	runtime   *runtimeManager
	config    Config
	slots     chan struct{}
	detector  *detector
	tokens    map[string][32]byte
	admin     [32]byte
}

func NewGateway(cfg Config, ledger *Ledger) (http.Handler, error) {
	if err := cfg.validate("gateway"); err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.ResponseHeaderTimeout = time.Minute
	manager, err := newRuntimeManager(ledger)
	if err != nil {
		return nil, err
	}
	g := gateway{
		ledger: ledger, slots: make(chan struct{}, cfg.MaxInFlight),
		detector: newDetector(cfg.Detection), tokens: make(map[string][32]byte),
		transport: transport, runtime: manager, config: cfg,
	}
	unique := make(map[[32]byte]bool)
	for id, session := range cfg.Sessions {
		token := os.Getenv(session.TokenEnv)
		if len(token) < 24 {
			return nil, errors.New("session token environment value needs at least 24 characters")
		}
		digest := sha256.Sum256([]byte(token))
		if unique[digest] {
			return nil, errors.New("session tokens must be distinct")
		}
		unique[digest] = true
		g.tokens[id] = digest
	}
	if cfg.Recovery.AdminTokenEnv != "" {
		token := os.Getenv(cfg.Recovery.AdminTokenEnv)
		if len(token) < 24 {
			return nil, errors.New("management token needs at least 24 characters")
		}
		g.admin = sha256.Sum256([]byte(token))
		if unique[g.admin] {
			return nil, errors.New("management and session tokens must be distinct")
		}
	}
	if err := ledger.prepareTasks(&g.detector.key); err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	g.managementRoutes(mux)
	var enabled []string
	for _, route := range []struct {
		name provider
		path string
	}{
		{chatAPI, "/v1/chat/completions"}, {responsesAPI, "/v1/responses"}, {messagesAPI, "/v1/messages"},
	} {
		if endpoint := cfg.endpoint(string(route.name)); endpoint != "" {
			enabled = append(enabled, string(route.name))
			mux.HandleFunc("POST "+route.path, func(w http.ResponseWriter, r *http.Request) {
				g.forward(w, r, route.name, endpoint, cfg.Models)
			})
		}
	}
	mux.HandleFunc("GET /wallet/status", func(w http.ResponseWriter, r *http.Request) {
		g.status(w, r, enabled)
	})
	return mux, nil
}

func (g *gateway) identify(r *http.Request) (string, bool) {
	id := r.Header.Get("X-Wallet-Session")
	if len(g.tokens) == 0 {
		return "", id == ""
	}
	expected, ok := g.tokens[id]
	provided := sha256.Sum256([]byte(r.Header.Get("X-Wallet-Token")))
	return id, ok && subtle.ConstantTimeCompare(expected[:], provided[:]) == 1
}

func (g *gateway) status(w http.ResponseWriter, r *http.Request, enabled []string) {
	session, ok := g.identify(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "wallet_session_required")
		return
	}
	s, err := g.ledger.Status()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "ledger_unavailable")
		return
	}
	findings := g.detector.findings(time.Now())
	if session != "" {
		project := g.ledger.cfg.Sessions[session].Project
		s.Budgets = slices.DeleteFunc(s.Budgets, func(b BudgetStatus) bool {
			return !isDay(b.Key) && b.Key != "project/"+project && b.Key != "session/"+session
		})
		findings = slices.DeleteFunc(findings, func(f Finding) bool { return f.Session != session })
	}
	task, err := g.ledger.taskStatus(session)
	if err != nil {
		writeError(w, 503, "checkpoint_unavailable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		Status
		Protocols []string      `json:"protocols"`
		Admission string        `json:"admission_coverage"`
		Findings  []Finding     `json:"findings"`
		Runtime   RuntimeStatus `json:"runtime"`
		Task      *TaskStatus   `json:"task,omitempty"`
	}{s, enabled, "requests_through_this_gateway", findings, g.runtime.status(session), task})
}

func (g *gateway) forward(w http.ResponseWriter, r *http.Request, protocol provider, endpoint string, prices map[string]Price) {
	if protocol == messagesAPI && g.config.ClaudeCodeText {
		r = r.Clone(r.Context())
		// This profile forwards no beta features; body validation below remains strict.
		r.Header.Del("Anthropic-Beta")
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Header.Get("Origin") != "" || media != "application/json" || r.Header.Get("Content-Encoding") != "" {
		writeError(w, http.StatusBadRequest, "application_json_required")
		return
	}
	if protocol.copyAuth(r.Header, nil) != nil {
		writeError(w, http.StatusUnauthorized, "provider_credentials_required")
		return
	}
	session, ok := g.identify(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "wallet_session_required")
		return
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		writeError(w, http.StatusTooManyRequests, "concurrency_limit")
		return
	}
	// Canonicalize nested request data so provider-specific JSON parsers see the same keys.
	raw, err := canonicalRequest(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	isProbe := r.Header.Get("X-Wallet-Probe") == "true"
	if protocol == messagesAPI && g.config.ClaudeCodeText {
		raw, err = normalizeClaudeCodeText(raw)
		if err != nil {
			writeError(w, 400, "unsupported_claude_code_text_request")
			return
		}
	}
	if r.Header.Get("X-Wallet-Probe") != "" && !isProbe {
		writeError(w, 400, "invalid_probe_header")
		return
	}
	auto := protocol == responsesAPI && g.config.Recovery.Automatic && g.runtime.autoReady(session)
	if isProbe || auto {
		prices = maps.Clone(prices)
		for model, price := range prices {
			price.OutputBound = min(price.OutputBound, g.config.Recovery.ProbeOutputTokens)
			prices[model] = price
		}
	}
	request, reason := protocol.prepareProfile(bytes.NewReader(raw), prices, g.config.CodexResponses)
	if reason != "" {
		writeError(w, http.StatusBadRequest, reason)
		return
	}
	if g.config.Detection.ToolLoopRepeats > 0 || g.config.Sessions[session].TaskID != "" {
		request.steps = g.detector.toolSteps(request.responsesInput)
	}
	if auto {
		var obj map[string]json.RawMessage
		if json.Unmarshal(request.body, &obj) != nil {
			writeError(w, 400, "invalid_recovery_request")
			return
		}
		delete(obj, "tools")
		delete(obj, "parallel_tool_calls")
		obj["tool_choice"] = json.RawMessage(`"none"`)
		request.body, err = json.Marshal(obj)
		if err != nil {
			writeError(w, 400, "invalid_recovery_request")
			return
		}
		request.restricted = true
	}
	if !g.detector.canStart(session, time.Now()) {
		writeError(w, http.StatusTooManyRequests, "request_rate_limit")
		return
	}
	upstream, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, bytes.NewReader(request.body))
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "invalid_upstream")
		return
	}
	upstream.GetBody = nil
	upstream.Header.Set("Content-Type", "application/json")
	if err := protocol.copyAuth(r.Header, upstream.Header); err != nil {
		writeError(w, http.StatusUnauthorized, "provider_credentials_required")
		return
	}

	limits, _ := runtimeLimits(g.config.Runtime, g.config.Sessions[session].Runtime)
	run, err := g.runtime.start(r.Context(), session, request, limits, isProbe)
	if err != nil {
		switch {
		case isLiabilityGate(err):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		case errors.Is(err, errBudget):
			writeError(w, statusBudget, "budget_exhausted")
		case errors.Is(err, errRecoveryLimit), errors.Is(err, errTaskFinished):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, errProbeRequired):
			writeError(w, http.StatusServiceUnavailable, "half_open_probe_required_or_busy")
		case errors.Is(err, errProbeLimits):
			writeError(w, http.StatusBadRequest, "probe_request_exceeds_limits")
		case errors.Is(err, errScopePaused):
			writeError(w, http.StatusServiceUnavailable, "runtime_scope_paused")
		case errors.Is(err, errGatewayPaused):
			writeError(w, http.StatusServiceUnavailable, "provider_usage_bound_violated")
		default:
			writeError(w, http.StatusServiceUnavailable, "ledger_unavailable")
		}
		return
	}
	outcome := sample{fingerprint: g.detector.fingerprint(append([]byte(protocol+"\x00"), request.body...))}
	defer func() {
		run.finish()
		outcome.at = time.Now()
		g.detector.record(session, outcome)
	}()
	w.Header().Set("X-Wallet-Attempt", run.report.ID)
	if !auto && (g.detector.checkLoop(session, request.steps, time.Now()) || run.taskStopReason != "") {
		reason := "failed_tool_loop"
		if run.taskStopReason != "" {
			reason = run.taskStopReason
		}
		run.stop(reason, "session")
		writeError(w, http.StatusConflict, reason)
		return
	}
	// One request-scoped proxy keeps cancellation and response hooks isolated.
	proxy := httputil.ReverseProxy{
		Transport:     g.transport,
		FlushInterval: -1,
		Rewrite: func(p *httputil.ProxyRequest) {
			// Use only the configured URL, canonical body and allowed credentials.
			// Do not forward client cookies, session secrets or retry/idempotency headers.
			p.Out.URL = upstream.URL
			p.Out.Host = upstream.URL.Host
			p.Out.Header = upstream.Header.Clone()
			p.Out.Header["User-Agent"] = []string{""}
			p.Out.Body = upstream.Body
			p.Out.ContentLength = upstream.ContentLength
			p.Out.TransferEncoding = nil
			p.Out.Trailer = nil
			p.Out.GetBody = nil
			p.Out.Close = false
		},
		ModifyResponse: func(response *http.Response) error {
			return modifyWalletResponse(response, run, protocol, request, &outcome)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			status, reason := http.StatusBadGateway, "upstream_error"
			var rejection *upstreamRejection
			if errors.As(err, &rejection) {
				status, reason = rejection.status, rejection.reason
			}
			var stopped *stopError
			if errors.As(err, &stopped) {
				reason = stopped.reason
			}
			outcome.retryable = r.Context().Err() == nil && (status == 429 || status >= 500)
			run.stop(reason, "request")
			writeError(w, status, reason)
		},
	}
	if err := run.dispatch(); err != nil {
		writeError(w, http.StatusServiceUnavailable, "runtime_request_cancelled")
		return
	}
	// Copy errors after headers deliberately reach net/http's ErrAbortHandler:
	// a truncated stream must never look like a successful terminal response.
	proxy.ServeHTTP(w, r.WithContext(run.ctx))
}

func canonicalRequest(reader io.Reader) ([]byte, error) {
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	var v map[string]any
	if err := decoder.Decode(&v); err != nil {
		return nil, err
	}
	if v == nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return nil, errors.New("expected one JSON object")
	}
	return json.Marshal(v)
}

func cutBearer(raw string) (string, bool) {
	token, ok := strings.CutPrefix(raw, "Bearer ")
	return strings.TrimSpace(token), ok
}

func writeError(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]map[string]string{"error": {"code": reason, "message": reason}})
}
