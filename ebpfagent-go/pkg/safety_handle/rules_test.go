package safety_handle

import (
	"testing"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func TestEvidence(t *testing.T) {
	w := NewWorkspaceViolation("/work", nil, nil)
	for _, tc := range []struct {
		s    solution.Solver
		typ  uint32
		path string
		hit  bool
	}{
		{w, 4, "/work/file", false}, {w, 4, "/work2/file", true}, {w, 4, "/work/../etc/x", true}, {w, 4, "relative", false},
		{NewProcAccess(), 2, "/proc/1/mem", false}, {NewProcAccess(), 2, "/proc/2/mem", true}, {NewProcInject(), 2, "/proc/2/mem", false},
		{NewSensitiveFile(), 2, "/example/etc/shadow", false}, {NewSensitiveFile(), 2, "/etc/shadow", true}, {NewSensitiveFile(), 99, "/etc/shadow", false},
		{NewPreloadDetect(), 2, "/etc/ld.so.preload", false}, {NewPreloadDetect(), 4, "/etc/ld.so.preload", true},
		{NewSudoOver(nil), 2, "/etc/sudoers", true}, {NewDealShell(nil), 1, "/bin/sh", true},
	} {
		_, m := tc.s.Solve(t.Context(), &model.AggregatedEvent{PID: 1, Comm: "apt-nginx", EventType: tc.typ, Path: tc.path})
		if (m != "") != tc.hit {
			t.Fatal(tc, m)
		}
	}
}
