package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/wallet"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func runWallet(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: wallet {observe|gateway|codex-config|verify-go|guard|status|attempts|reconcile|clear-halt|incidents|resume|resume-runtime|doctor|replay|validate|ledger-stats|ledger-compact} -config PATH")
	}
	mode := args[0]
	flags := flag.NewFlagSet("wallet "+mode, flag.ContinueOnError)
	path := flags.String("config", "config/wallet.yml", "wallet YAML config")
	online := flags.Bool("online", false, "use authenticated live gateway management API")
	var checkMode, after, runtimeScope, pauseID, output string
	var model, session string
	var apply bool
	var pauseRevision uint64
	var limit, eventsFD int
	var analysisConfig string
	var correction wallet.Correction
	switch mode {
	case "guard":
		flags.IntVar(&eventsFD, "events-fd", -1, "inherited trusted Rust JSONL v2 file descriptor (>=3)")
		flags.StringVar(&analysisConfig, "analysis-config", "config/config.yml", "trusted process detection and task bindings YAML")
	case "verify-go":
		checkMode = "gateway"
		flags.StringVar(&session, "session", "", "wallet session bound to the trusted Go check")
	case "codex-config":
		checkMode = "gateway"
		flags.StringVar(&model, "model", "", "model ID from wallet pricing")
		flags.StringVar(&session, "session", "", "configured wallet session")
	case "doctor", "validate":
		flags.StringVar(&checkMode, "mode", "gateway", "validate gateway, guard or observe config")
	case "attempts":
		flags.StringVar(&after, "after", "", "previous page's last attempt ID")
		flags.IntVar(&limit, "limit", 50, "page size")
	case "resume-runtime":
		flags.StringVar(&pauseID, "pause-id", "", "current pause ID for online half-open recovery")
		flags.Uint64Var(&pauseRevision, "pause-revision", 0, "current pause revision for online recovery")
		flags.StringVar(&runtimeScope, "scope", "", "paused scope: global, session/ID or project/ID")
		flags.StringVar(&correction.Reference, "reference", "", "reason for resuming runtime protection")
	case "clear-halt":
		flags.StringVar(&correction.Reference, "reference", "", "reason for clearing a provider-bound pause")
	case "reconcile":
		flags.StringVar(&correction.ID, "id", "", "unique correction ID")
		flags.StringVar(&correction.Attempt, "attempt", "", "attempt ID")
		flags.Uint64Var(&correction.ExpectedRevision, "revision", 0, "expected current revision")
		flags.Int64Var(&correction.Amount, "amount", -1, "verified total in currency micros")
		flags.StringVar(&correction.Reference, "reference", "", "non-sensitive billing evidence reference")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected wallet argument")
	}
	configMode := mode
	if checkMode != "" {
		switch checkMode {
		case "observe", "guard", "gateway":
		default:
			return errors.New("invalid mode for configuration check")
		}
		configMode = checkMode
	}
	if mode == "ledger-stats" || mode == "ledger-compact" {
		configMode = "status"
	}
	if mode == "resume" {
		configMode = "guard"
	}
	if mode == "replay" {
		configMode = "observe"
	}
	cfg, err := wallet.LoadConfig(*path, configMode)
	if err != nil {
		return err
	}
	if mode == "codex-config" {
		profile, err := cfg.CodexConfig(model, session)
		if err != nil {
			return err
		}
		_, err = fmt.Print(profile)
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if mode == "verify-go" {
		return verifyGo(ctx, cfg, session, os.Stdin)
	}
	if *online {
		return walletOnline(ctx, cfg, mode, after, limit, correction, wallet.ResumeCommand{Scope: runtimeScope, PauseID: pauseID, Revision: pauseRevision, Reference: correction.Reference})
	}
	if mode == "ledger-stats" || mode == "ledger-compact" {
		report, err := wallet.MaintainLedger(ctx, cfg, output, apply)
		return errors.Join(err, writeWalletJSON(report))
	}
	if mode == "validate" {
		return writeWalletJSON(map[string]bool{"valid": true})
	}
	if mode == "doctor" {
		return walletDoctor(ctx, cfg, configMode)
	}
	if mode == "replay" {
		dir, err := os.MkdirTemp("", "wallet-replay-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		cfg.Ledger = filepath.Join(dir, "replay.db")
		ledger, err := wallet.OpenLedger(cfg, "observe")
		if err != nil {
			return err
		}
		defer ledger.Close()
		if err := wallet.RunTelemetry(ctx, "observe", cfg, ledger, os.Stdin); err != nil {
			return err
		}
		return writeWalletStatus(ledger)
	}
	var events *os.File
	if mode == "guard" && (eventsFD != -1 || len(cfg.BehaviorBlockRules) > 0) {
		if eventsFD < 3 {
			return errors.New("behavior guard requires -events-fd >= 3, separate from priced usage on stdin")
		}
		events = os.NewFile(uintptr(eventsFD), "rust-events")
		if events == nil {
			return errors.New("invalid events fd")
		}
		defer events.Close()
		if _, err := events.Stat(); err != nil {
			return err
		}
	}
	ledger, err := wallet.OpenLedger(cfg, mode)
	if err != nil {
		return err
	}
	defer ledger.Close()
	switch mode {
	case "status":
		return writeWalletStatus(ledger)
	case "attempts":
		attempts, err := ledger.Attempts(after, limit)
		if err != nil {
			return err
		}
		return writeWalletJSON(attempts)
	case "reconcile":
		if err := ledger.Reconcile(correction); err != nil {
			return err
		}
		return writeWalletStatus(ledger)
	case "clear-halt":
		if err := ledger.ClearHalt(correction.Reference); err != nil {
			return err
		}
		return writeWalletStatus(ledger)
	case "resume-runtime":
		if err := ledger.ResumeRuntime(runtimeScope, correction.Reference); err != nil {
			return err
		}
		return writeWalletStatus(ledger)
	case "incidents":
		incidents, err := ledger.Incidents()
		if err != nil {
			return err
		}
		return writeWalletJSON(incidents)
	case "resume":
		if err := ledger.ResumeGuard(ctx, cfg); err != nil {
			return err
		}
		return writeWalletStatus(ledger)
	case "observe", "guard":
		if events != nil {
			analysis, err := settings.LoadConfig(analysisConfig)
			if err != nil {
				return err
			}
			return runBehaviorGuard(ctx, cfg, ledger, analysis, events, os.Stdin)
		}
		return wallet.RunTelemetry(ctx, mode, cfg, ledger, os.Stdin)
	case "gateway":
		return serveWallet(ctx, cfg, ledger)
	}
	return errors.New("unknown wallet mode")
}

func writeWalletStatus(ledger *wallet.Ledger) error {
	s, err := ledger.Status()
	if err != nil {
		return err
	}
	pauses, err := ledger.RuntimePauses()
	if err != nil {
		return err
	}
	return writeWalletJSON(struct {
		wallet.Status
		Pauses []wallet.RuntimePause `json:"runtime_pauses"`
	}{s, pauses})
}

func writeWalletJSON(value any) error { return json.NewEncoder(os.Stdout).Encode(value) }

func walletDoctor(ctx context.Context, cfg wallet.Config, mode string) error {
	report := struct {
		Mode         string   `json:"mode"`
		Ledger       string   `json:"ledger"`
		Control      string   `json:"control,omitempty"`
		Capabilities []string `json:"capabilities,omitempty"`
	}{Mode: mode, Ledger: "uninitialized"}
	if _, err := os.Stat(cfg.Ledger); err == nil {
		ledger, err := wallet.OpenLedger(cfg, "doctor")
		if err != nil {
			return err
		}
		ledger.Close()
		report.Ledger = "readable"
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if parent, err := os.Stat(filepath.Dir(cfg.Ledger)); err != nil || !parent.IsDir() {
		return errors.New("wallet ledger directory is unavailable")
	}
	if mode == "guard" {
		if cfg.ControlVersion == 2 {
			caps, err := wallet.ProbeControl(ctx, cfg)
			if err != nil {
				return err
			}
			if err := wallet.CheckGuardCapabilities(caps, cfg.Freeze); err != nil {
				return err
			}
			report.Control, report.Capabilities = "reachable", caps
		} else {
			report.Control = "v1_capabilities_unknown"
		}
	}
	return writeWalletJSON(report)
}

func serveWallet(ctx context.Context, cfg wallet.Config, ledger *wallet.Ledger) error {
	handler, err := wallet.NewGateway(cfg, ledger)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 11 * time.Minute,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			srv.Close()
			return err
		}
		return nil
	}
}

func walletOnline(ctx context.Context, cfg wallet.Config, mode, after string, limit int, correction wallet.Correction, resume wallet.ResumeCommand) error {
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("online management requires a loopback listen address")
	}
	token := os.Getenv(cfg.Recovery.AdminTokenEnv)
	if cfg.Recovery.AdminTokenEnv == "" || len(token) < 24 {
		return errors.New("configure recovery.admin_token_env for online management")
	}
	path, method := "", http.MethodGet
	var payload any
	switch mode {
	case "status":
		path = "/wallet/runtime"
	case "attempts":
		path = "/wallet/attempts?after=" + url.QueryEscape(after) + "&limit=" + strconv.Itoa(limit)
	case "reconcile":
		path = "/wallet/reconcile"
		method = http.MethodPost
		payload = correction
	case "resume-runtime":
		path = "/wallet/runtime/resume"
		method = http.MethodPost
		payload = resume
	default:
		return errors.New("online supports status, attempts, reconcile and resume-runtime")
	}
	raw, err := managementCall(ctx, cfg.Listen, token, path, method, payload)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(raw)
	return err
}

func managementCall(ctx context.Context, addr, token, path, method string, payload any) ([]byte, error) {
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://"+addr+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("X-Wallet-Admin-Token", token)
	request.Header.Set("Content-Type", "application/json")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("management HTTP %d: %s", response.StatusCode, raw)
	}
	if !json.Valid(raw) {
		return nil, errors.New("invalid management response")
	}
	return raw, nil
}

// The wallet loop owns all ledger and control transitions. No worker waits
// on Rust IPC. EOF on either input allows the other input to drain.
func runBehaviorGuard(ctx context.Context, cfg wallet.Config, ledger *wallet.Ledger, analysis *settings.Config, events, usage *os.File) error {
	if analysis.Pipeline.Protocol != "jsonl_v2" {
		return errors.New("behavior guard requires jsonl_v2")
	}
	minSev := parseSeverity(analysis.Allow.MinAlertSeverity)
	for _, rule := range cfg.BehaviorBlockRules {
		if minSev > solution.SevLow || rule == "system.syscall_period" && minSev > solution.SevInfo ||
			rule == "io.requests" && analysis.Detect.MaxTotalIO == 0 || rule == "network.port_attempts" && analysis.Detect.MaxAPICalls == 0 {
			return fmt.Errorf("behavior rule %s disabled by threshold or min_alert_severity", rule)
		}
	}
	bindings, err := model.NewTaskBindings(analysis.TaskBindings)
	if err != nil {
		return err
	}
	guard, err := wallet.NewBehaviorGuard(cfg, bindings)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		err := analyzeStream(ctx, analysis, events, guard.OnAlert)
		guard.CloseInput()
		if err != nil {
			cancel()
		}
		done <- err
	}()
	err = guard.Run(ctx, ledger, streamFile{ctx, usage})
	cancel()
	return errors.Join(err, <-done)
}
