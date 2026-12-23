package wallet

import (
	"encoding/json"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Each probe gets its own capability set. Only ensure commands are recorded.
func guardExecutor(t *testing.T, cfg *Config, capabilities [][]string, dropFirst bool) <-chan commandV2 {
	t.Helper()
	cfg.ControlSocket = filepath.Join(newSocketDir(t), "guard.sock")
	ln, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		t.Fatal(err)
	}
	commands := make(chan commandV2, len(capabilities)+1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			var cmd commandV2
			if err := json.NewDecoder(conn).Decode(&cmd); err != nil {
				conn.Close()
				t.Error(err)
				return
			}
			ack := replyV2{Version: 2, ID: cmd.ID, Target: cmd.Target}
			switch cmd.Type {
			case "capabilities":
				if len(capabilities) == 0 {
					conn.Close()
					t.Error("unexpected probe")
					return
				}
				ack.Capabilities = capabilities[0]
				capabilities = capabilities[1:]
			case "ensure":
				commands <- cmd
				if dropFirst {
					conn.Close()
					dropFirst = false
					continue
				}
				for _, a := range cmd.Actions {
					ack.Actions = append(ack.Actions, ActionResult{a, "applied"})
				}
			default:
				t.Errorf("unexpected command %q", cmd.Type)
			}
			if err := json.NewEncoder(conn).Encode(ack); err != nil {
				t.Error(err)
			}
			conn.Close()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done })
	return commands
}

func TestGuardRecoveryCapabilities(t *testing.T) {
	network := []string{blockEgress, allowEgress}
	full := []string{blockEgress, allowEgress, freezeTarget, thawTarget}
	for _, tc := range []struct {
		name string
		caps [][]string
		drop bool
		want [][]string
	}{
		{"no_freeze", [][]string{network, network}, false, [][]string{{blockEgress}, {allowEgress}}},
		{"no_thaw", [][]string{{blockEgress, allowEgress, freezeTarget}, network}, false, [][]string{{blockEgress}, {allowEgress}}},
		{"no_allow", [][]string{{blockEgress, freezeTarget, thawTarget}}, false, nil},
		{"recovery_retry", [][]string{network, {blockEgress}, network}, false, [][]string{{blockEgress}, {allowEgress}}},
		{"unknown_then_downgrade", [][]string{full, network, network, full}, true, [][]string{{blockEgress, freezeTarget}, {blockEgress}, {thawTarget, allowEgress}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.Target, cfg.Freeze, cfg.ControlVersion = "guard-fixture", true, 2
			cmds := guardExecutor(t, &cfg, tc.caps, tc.drop)
			l, err := OpenLedger(cfg, "guard")
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if l != nil {
					l.Close()
				}
			}()
			amount := cfg.Limit
			if err := l.accept(usageEvent{Version: 1, Type: "priced_usage", Scope: cfg.Scope, Currency: cfg.Currency, ID: "trip", Amount: &amount}); err != nil {
				t.Fatal(err)
			}
			trip := func() {
				s, err := l.Status()
				if err != nil {
					t.Fatal(err)
				}
				if err := ensureGuard(t.Context(), cfg, l, s); err == nil {
					t.Fatal("incomplete protection verified")
				}
			}
			trip()
			if tc.drop {
				trip()
			}
			s, err := l.Status()
			if err != nil || s.Control.State != "block_unconfirmed" || s.Control.ThawRequired == nil || *s.Control.ThawRequired != tc.drop {
				t.Fatal(s.Control, err)
			}
			if tc.name == "no_allow" {
				if len(cmds) != 0 || !strings.Contains(s.Control.Error, allowEgress) {
					t.Fatal(s.Control, len(cmds))
				}
				return
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			cfg.Limit *= 2
			l, err = OpenLedger(cfg, "resume")
			if err != nil {
				t.Fatal(err)
			}
			if tc.drop || tc.name == "recovery_retry" {
				if err := l.ResumeGuard(t.Context(), cfg); err == nil {
					t.Fatal("missing recovery capability ignored")
				}
				s, err = l.Status()
				if err != nil || s.Control.State != "recovering" {
					t.Fatal(s.Control, err)
				}
			}
			if err := l.ResumeGuard(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			s, err = l.Status()
			if err != nil || s.Control.State != "resolved" {
				t.Fatal(s.Control, err)
			}
			if len(cmds) != len(tc.want) {
				t.Fatalf("got %d commands, want %d", len(cmds), len(tc.want))
			}
			for _, want := range tc.want {
				got := <-cmds
				if !slices.Equal(got.Actions, want) || !strings.HasSuffix(got.ID, planSuffix(want)) {
					t.Fatal(got, want)
				}
			}
		})
	}
}

func TestGuardLegacyThawRequirement(t *testing.T) {
	for _, state := range []string{"unsupported", "applied", "failed", "accepted", "unknown", ""} {
		c := ControlStatus{Freeze: true, State: "block_unconfirmed", Actions: []ActionResult{{blockEgress, "applied"}}}
		if state != "" {
			c.Actions = append(c.Actions, ActionResult{freezeTarget, state})
		}
		c.restoreThawRequirement()
		if *c.ThawRequired != (state != "unsupported") {
			t.Fatal(state, c)
		}
	}
	c := ControlStatus{Freeze: true, State: "recovering", Actions: []ActionResult{{thawTarget, "unsupported"}}}
	c.restoreThawRequirement()
	if !*c.ThawRequired {
		t.Fatal("missing thaw support is not evidence that freeze was skipped")
	}
}
