// 直接读取其他进程内存
package safety_handle

import (
	"context"
	"strconv"
	"strings"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

type ProcAccess struct{}

func NewProcAccess() *ProcAccess { return &ProcAccess{} }

func (p *ProcAccess) Name() string { return "ProcAccess" }

func otherMemory(e *model.AggregatedEvent) bool {
	if e.V2 != nil || e.PID == 0 || !strings.HasPrefix(e.Path, "/proc/") || !strings.HasSuffix(e.Path, "/mem") {
		return false
	}
	pid, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(e.Path, "/proc/"), "/mem"), 10, 32)
	return err == nil && pid != 0 && uint32(pid) != e.PID
}

func (p *ProcAccess) Solve(_ context.Context, e *model.AggregatedEvent) (solution.Severity, string) {
	if otherMemory(e) {
		switch e.SyscallName() {
		case "read":
			return solution.SevHigh, "尝试读取其他进程内存"
		case "openat":
			return solution.SevLow, "尝试打开其他进程内存文件"
		}
	}
	return solution.SevInfo, ""
}
