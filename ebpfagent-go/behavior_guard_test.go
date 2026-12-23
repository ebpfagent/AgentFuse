package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/wallet"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
)

func TestBehaviorGuardInputs(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "guard-inputs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "test.yml")
	load := func(data string) {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	load(`pipeline: {protocol: jsonl_v2, log_format: json}
detect: {max_total_io: 2}
task_bindings:
  - task_id: test-task
    boot_id: test-boot
    cgroup_id: 123
    valid_from_monotonic_ns: 40
    expires_at: "` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"
    target: demo
`)
	analysis, err := settings.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	load(fmt.Sprintf(`scope: test
currency: USD
limit_micros: 100000
target: demo
control_socket: %s/test.sock
control_version: 2
behavior_block_rules: [io.requests]
ledger: %s/guard.db
`, dir, dir))
	cfg, err := wallet.LoadConfig(path, "guard")
	if err != nil {
		t.Fatal(err)
	}
	l, err := wallet.OpenLedger(cfg, "guard")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	pipe := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}
	events, writer := pipe()
	usage, in := pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	result := make(chan error, 1)
	run := func() { result <- runBehaviorGuard(ctx, cfg, l, analysis, events, usage) }
	go run()
	// Leave both inputs idle and verify cancellation releases the pipeline.
	cancel()
	select {
	case <-result:
	case <-time.After(2 * time.Second):
		t.Fatal("stuck on idle pipes")
	}
	ctx, cancel = context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: cfg.ControlSocket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintln(in, `{"schema_version":1,"type":"priced_usage","attempt_id":"one","amount_micros":3,"currency":"USD","scope":"test"}`)
	in.Close()
	go run()
	for i := 1; i <= 4; i++ {
		fmt.Fprintf(writer, `{"schema_version":2,"kind":"process_event","boot_id":"test-boot","task_id":"test-task","cgroup_id":123,"tgid":21,"process_start_boottime_ns":10,"tid":%d,"event_monotonic_ns":%d,"sequence":%d,"stream_id":"source","event_type":"write"}`+"\n", i, 40+i, i)
	}
	writer.Close()
	for _, kind := range []string{"capabilities", "ensure"} {
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(time.Second))
		var cmd struct {
			Type    string
			ID      string `json:"command_id"`
			Target  string
			Actions []string
		}
		if err := json.NewDecoder(conn).Decode(&cmd); err != nil {
			t.Fatal(err)
		}
		if cmd.Type != kind || cmd.Target != "demo" {
			t.Fatal(cmd)
		}
		reply := map[string]any{"schema_version": 2, "target": cmd.Target, "command_id": cmd.ID}
		if kind == "capabilities" {
			reply["capabilities"] = []string{"ensure_egress_blocked", "ensure_egress_allowed"}
		} else {
			if len(cmd.Actions) != 1 || cmd.Actions[0] != "ensure_egress_blocked" {
				t.Fatal(cmd)
			}
			reply["actions"] = []map[string]string{{"action": cmd.Actions[0], "state": "applied"}}
		}
		if err := json.NewEncoder(conn).Encode(reply); err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	s, err := l.Status()
	if err != nil || s.Spent != 3 || s.Control == nil || s.Control.State != "block_verified" || s.Control.Trigger != "behavior/io.requests" {
		t.Fatal(s, err)
	}
}
