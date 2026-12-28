// 特权提升
package safety_handle

import (
	"context"
	"path/filepath"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// 此类操作可被利用进行容器逃逸或本地提权
type PrivilegeEsc struct {
	targets []string
}

func NewPrivilegeEsc() *PrivilegeEsc {
	return &PrivilegeEsc{
		targets: []string{
			"/proc/sys/kernel/core_pattern",
			"/proc/sys/kernel/modprobe",
		},
	}
}

func (p *PrivilegeEsc) Name() string { return "PrivilegeEsc" }

func (*PrivilegeEsc) MatchesSyscall(op string) bool { return op == "unlinkat" || op == "write" }

// 仅对write/unlinkat触发告警
func (p *PrivilegeEsc) Solve(_ context.Context, e *model.AggregatedEvent) (solution.Severity, string) {
	if !p.MatchesSyscall(e.SyscallName()) {
		return solution.SevInfo, ""
	}
	pathname := filepath.Clean(e.Path)
	for _, target := range p.targets {
		if pathname == target {
			return solution.SevCritical, "尝试写入或删除内核配置路径"
		}
	}
	return solution.SevInfo, ""
}
