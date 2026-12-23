package wallet

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The strict wire test is also compiled against the frozen baseline.
func TestControlWireCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name       string
		extra, old bool
	}{
		{"legacy_v1", false, true},
		{"v2_negotiates_legacy_shape", false, false},
		{"unnegotiated_extension_rejected", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.Target = "stable-fixture-binding"
			cfg.ControlSocket = filepath.Join(newSocketDir(t), "control.sock")
			listener, err := net.Listen("unix", cfg.ControlSocket)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			peer := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					peer <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				raw, err := bufio.NewReader(conn).ReadBytes('\n')
				if err != nil {
					peer <- err
					return
				}
				out := json.NewEncoder(conn)
				if tc.old {
					var cmd controlCommand
					if err := decodeFrame(raw, &cmd); err != nil {
						peer <- err
						return
					}
					peer <- out.Encode(controlAck{Version: 1, ID: cmd.ID, Target: cmd.Target, State: "applied"})
					return
				}
				var cmd commandV2
				if err := decodeFrame(raw, &cmd); err != nil {
					peer <- err
					return
				}
				if tc.extra {
					peer <- out.Encode(map[string]any{"schema_version": 2, "command_id": cmd.ID, "target": cmd.Target,
						"capabilities": []string{blockEgress}, "executor_instance": "fixture-v3-extra"})
					return
				}
				peer <- out.Encode(replyV2{Version: 2, ID: cmd.ID, Target: cmd.Target, Capabilities: []string{blockEgress}})
			}()
			if tc.old {
				err = applyBlock(t.Context(), cfg, controlCommand{Version: 1, ID: "stable-command", Target: cfg.Target, Action: blockEgress})
			} else {
				cfg.ControlVersion = 2
				_, err = ProbeControl(t.Context(), cfg)
			}
			if tc.extra {
				if err == nil || !strings.Contains(err.Error(), "unknown field") {
					t.Fatalf("unnegotiated reply was accepted: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if err := await(t, peer); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestControlRestartAndLostACKPreservesUnconfirmed(t *testing.T) {
	cfg := testConfig(t)
	cfg.Target, cfg.ControlVersion, cfg.Freeze = "stable-target", 2, true
	cfg.ControlSocket = filepath.Join(newSocketDir(t), "control.sock")
	listener, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	firstID := ""
	executions, attempts := 0, 0
	var mode string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(2 * time.Second))
			var cmd commandV2
			err = json.NewDecoder(c).Decode(&cmd)
			if err == nil {
				ack := replyV2{Version: 2, ID: cmd.ID, Target: cmd.Target}
				mu.Lock()
				switch {
				case cmd.Type == "capabilities":
					ack.Capabilities = []string{blockEgress, freezeTarget, thawTarget, allowEgress}
				case strings.HasPrefix(cmd.Actions[0], "ensure_target_thawed"):
					// Simulated new executor cannot verify this wallet owns
					// the freeze. It leaves both legacy actions ineffective.
					ack.Actions = []ActionResult{{thawTarget, "failed"}, {allowEgress, "unknown"}}
				default:
					attempts++
					if firstID == "" {
						firstID = cmd.ID
						executions++
					}
					if cmd.ID != firstID {
						executions++
					}
					if mode == "drop" {
						mu.Unlock()
						c.Close()
						continue
					}
					if mode == "timeout" {
						mu.Unlock()
						var ignored [1]byte
						c.Read(ignored[:])
						c.Close()
						continue
					}
					if mode == "reordered" {
						ack.Actions = []ActionResult{{freezeTarget, "applied"}, {blockEgress, "applied"}}
					} else {
						ack.Actions = []ActionResult{{blockEgress, "applied"}, {freezeTarget, "applied"}}
					}
				}
				mu.Unlock()
				json.NewEncoder(c).Encode(ack)
			}
			c.Close()
		}
	}()
	defer func() { listener.Close(); <-done }()
	current, err := OpenLedger(cfg, "guard")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { current.Close() }()
	used := cfg.Limit
	if err := current.accept(usageEvent{Version: 1, Type: "priced_usage", Scope: cfg.Scope, Currency: cfg.Currency, ID: "fixture", Amount: &used}); err != nil {
		t.Fatal(err)
	}
	trip := func(label string, allow bool) {
		t.Helper()
		mu.Lock()
		mode = label
		mu.Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		if label == "timeout" {
			cancel()
			ctx, cancel = context.WithTimeout(t.Context(), 150*time.Millisecond)
		}
		defer cancel()
		before, err := current.Status()
		if err != nil {
			t.Fatal(err)
		}
		err = ensureGuard(ctx, cfg, current, before)
		if (err == nil) != allow {
			t.Fatalf("label=%s err=%v", label, err)
		}
		if label == "timeout" && !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "timeout") {
			t.Fatalf("timeout not diagnosable: %v", err)
		}
		s, err := current.Status()
		if err != nil {
			t.Fatal(err)
		}
		if allow {
			if s.Control.State != "block_verified" {
				t.Fatalf("verified result missing: %+v", s.Control)
			}
		} else if s.Control.State != "block_unconfirmed" || len(s.Control.Actions) != 2 || s.Control.Actions[0].State != "unknown" {
			t.Fatalf("unconfirmed result missing: %+v", s.Control)
		}
	}
	trip("drop", false)
	trip("timeout", false)
	trip("reordered", false)
	if err := current.Close(); err != nil {
		t.Fatal(err)
	}
	current, err = OpenLedger(cfg, "guard")
	if err != nil {
		t.Fatal(err)
	}
	trip("replay_after_go_restart", true)
	mu.Lock()
	n, retries := executions, attempts
	mu.Unlock()
	if n != 1 || retries != 4 {
		t.Fatalf("effects=%d attempts=%d", n, retries)
	}
	cfg.Limit *= 2
	if err := current.Close(); err != nil {
		t.Fatal(err)
	}
	current, err = OpenLedger(cfg, "resume")
	if err != nil {
		t.Fatal(err)
	}
	if err := current.ResumeGuard(t.Context(), cfg); err == nil {
		t.Fatal("foreign/new executor pause was released")
	}
	status, err := current.Status()
	if err != nil || status.Control.State != "recovering" || status.Control.Actions[0].State != "failed" {
		t.Fatalf("unknown ownership report: %+v %v", status, err)
	}
}
