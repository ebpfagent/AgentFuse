package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func TestIdleStreamCancellation(t *testing.T) {
	cfg, err := settings.LoadConfig("config/config.yml")
	if err != nil {
		t.Fatal(err)
	}
	before := runtime.NumGoroutine()
	for range 3 {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- runStream(ctx, cfg, r) }()
		time.Sleep(5 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("idle input blocked exit")
		}
		w.Close()
		r.Close()
	}
	if n := runtime.NumGoroutine(); n > before+1 {
		t.Fatalf("goroutines before %d after %d", before, n)
	}
}

func TestBlockedOutputCancellation(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		out := streamFile{ctx, w}
		buf := make([]byte, 4096)
		for {
			if _, err := out.Write(buf); err != nil {
				result <- err
				return
			}
		}
	}()
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stdout blocked exit")
	}
}

// Use the production registry and both stream decoders. Calling Solve directly
// would miss a regression where an entire protocol bypasses security rules.
func streamRules(t *testing.T, protocol, raw string) []string {
	t.Helper()
	cfg, err := settings.LoadConfig("config/config.yml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Pipeline.Protocol = protocol
	cfg.Pipeline.Workers = 1
	cfg.Detect.MaxTotalIO = 2
	cfg.Detect.MaxAPICalls = 1
	f, err := os.CreateTemp(t.TempDir(), "events")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var rules []string
	err = analyzeStream(t.Context(), cfg, f, func(_ *model.AggregatedEvent, r solution.DetectionResult) {
		rules = append(rules, r.RuleID)
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(rules)
	return slices.Compact(rules)
}

func securityEvent(seq int, op, fields string) string {
	return fmt.Sprintf(`{"schema_version":2,"kind":"process_event","stream_id":"s","sequence":%d,"boot_id":"boot","tgid":42,"tid":43,"comm":"worker","process_start_boottime_ns":10,"event_monotonic_ns":%d,"event_type":%q%s}`+"\n", seq, seq+100, op, fields)
}

func TestSecurityStreamParity(t *testing.T) {
	var legacy []model.AggregatedEvent
	var v2 strings.Builder
	for i, tc := range []struct {
		op   uint32
		path string
	}{
		{1, "/bin/sh"}, {4, "/etc/ld.so.preload"}, {4, "/proc/sys/kernel/core_pattern"},
		{2, "/proc/55/mem"}, {2, "/etc/sudoers"}, {2, "/etc/shadow"}, {4, "/etc/demo"},
	} {
		e := model.AggregatedEvent{PID: 42, Comm: "worker", EventType: tc.op, Count: 1, Path: tc.path}
		legacy = append(legacy, e)
		v2.WriteString(securityEvent(i+1, e.SyscallName()+"_enter", fmt.Sprintf(`,"path":%q`, tc.path)))
	}
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"security.DealShell", "security.PreloadDetect", "security.PrivilegeEsc", "security.ProcAccess", "security.SensitiveFile", "security.SudoOver", "security.WorkspaceViolation"}
	for protocol, raw := range map[string]string{"legacy": string(data), "jsonl_v2": v2.String()} {
		if got := streamRules(t, protocol, raw); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", protocol, got, want)
		}
	}
}

func TestV2MissingPathKeepsDealers(t *testing.T) {
	raw := securityEvent(1, "write_enter", `,"fd":1`) + securityEvent(2, "write", `,"path":"/etc/shadow","path_truncated":true`) +
		securityEvent(3, "connect_enter", `,"dst_port":443`) + securityEvent(4, "connect", `,"dst_port":443`)
	if got := streamRules(t, "jsonl_v2", raw); !slices.Equal(got, []string{"io.requests", "network.port_attempts"}) {
		t.Fatal(got)
	}
}

func TestV2SecurityIdentityAndPath(t *testing.T) {
	raw := securityEvent(1, "openat", `,"path":"/proc/42/mem"`) + securityEvent(2, "read", `,"path":"/proc/43/mem"`) +
		securityEvent(3, "unlinkat", `,"path":"../etc/shadow"`) + securityEvent(4, "execve", `,"path":null`)
	if got := streamRules(t, "jsonl_v2", raw); len(got) != 0 {
		t.Fatal(got)
	}
	// Legacy comm allowlists must not authenticate a v2 thread.
	raw = strings.ReplaceAll(securityEvent(1, "execve", `,"path":"/bin/bash"`), "worker", "nginx") +
		securityEvent(2, "write_enter", `,"path":"/etc/shadow"`)
	if got := streamRules(t, "jsonl_v2", raw); !slices.Equal(got, []string{"security.DealShell", "security.SensitiveFile"}) {
		t.Fatal(got)
	}
	for _, fields := range []string{`,"path":"/etc/shadow","path":"/safe"`, `,"path_truncated":true,"path_truncated":false`, `,"path":123`, `,"event_type":"openat"`} {
		if _, err := model.DecodeV2([]byte(securityEvent(1, "write", fields))); !errors.Is(err, model.ErrFields) {
			t.Errorf("%s: %v", fields, err)
		}
	}
	for _, fields := range []string{`,"path":"/etc/shadow\u0000x"`, `,"path":"/etc/shadow","path_truncated":null`, `,"path":"/` + strings.Repeat("x", 4096) + `"`} {
		e, err := model.DecodeV2([]byte(securityEvent(1, "write", fields)))
		if err != nil || e.Path != "" || e.SyscallName() != "write" {
			t.Fatal("invalid path should not discard IO evidence", err)
		}
	}
}
