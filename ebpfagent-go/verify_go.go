package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/wallet"
)

// Read one fresh go test -json stream from a trusted runner. Never start
// workspace code under the administrator's credentials or retain the log.
func goEvidence(input io.Reader, s wallet.Session, after time.Time) (string, error) {
	var started time.Time
	var individual, overall string
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	invalid := errors.New("need one fresh, complete, uncached run of the configured package and test")
	for scanner.Scan() {
		var event struct {
			Action, Package, Test, Output string
			Time                          time.Time
		}
		if json.Unmarshal(scanner.Bytes(), &event) != nil || event.Package != s.CheckPackage || overall != "" {
			return "", invalid
		}
		if event.Test == "" && strings.Contains(event.Output, "(cached)") {
			return "", invalid
		}
		if event.Test == s.CheckID {
			switch event.Action {
			case "run":
				if !started.IsZero() || !event.Time.After(after) || event.Time.After(time.Now()) {
					return "", invalid
				}
				started = event.Time
			case "pass", "fail":
				if started.IsZero() || individual != "" || event.Time.Before(started) {
					return "", invalid
				}
				individual = event.Action
			}
		}
		if event.Test == "" && (event.Action == "pass" || event.Action == "fail") {
			overall = event.Action
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	if individual == "" || overall != individual {
		return "", invalid
	}
	if individual == "fail" {
		return "check_failed", nil
	}
	return "check_passed", nil
}

func verifyGo(ctx context.Context, cfg wallet.Config, session string, input io.Reader) error {
	s := cfg.Sessions[session]
	token := os.Getenv(cfg.Recovery.AdminTokenEnv)
	if s.TaskID == "" || s.CheckID == "" || s.CheckPackage == "" || len(token) < 24 {
		return errors.New("verify-go requires a task, check_id, check_package and management credentials")
	}
	raw, err := managementCall(ctx, cfg.Listen, token, "/wallet/progress/"+session, http.MethodGet, nil)
	if err != nil {
		return err
	}
	var view struct {
		Task    wallet.TaskStatus
		Runtime wallet.RuntimeStatus
	}
	if json.Unmarshal(raw, &view) != nil || view.Task.Task != s.TaskID || view.Task.Session != session {
		return errors.New("unexpected task binding")
	}
	e := wallet.ProgressEvidence{TaskID: s.TaskID, Instance: view.Task.Instance, Session: session, Sequence: view.Task.Sequence + 1, CheckID: s.CheckID, Package: s.CheckPackage, Observed: view.Task.Updated}
	after := view.Task.Updated
	for _, p := range view.Runtime.Pauses {
		if p.Scope == "session/"+session {
			e.PauseID, e.Revision = p.ID, p.Revision
			if p.At.After(after) {
				after = p.At
			}
		}
	}
	e.Kind, err = goEvidence(input, s, after)
	if err != nil {
		return err
	}
	if _, err = managementCall(ctx, cfg.Listen, token, "/wallet/progress", http.MethodPost, e); err != nil {
		return err
	}
	if e.Kind == "check_failed" {
		return errors.New("recorded failed check")
	}
	return writeWalletJSON(map[string]any{"recorded": true, "sequence": e.Sequence})
}
