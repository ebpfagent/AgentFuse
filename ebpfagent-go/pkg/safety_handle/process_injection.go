// 向其他进程内存写入恶意代码
package safety_handle

import (
	"context"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

type ProcInject struct{}

func NewProcInject() *ProcInject { return &ProcInject{} }

func (p *ProcInject) Name() string { return "ProcInject" }

// 仅检测write系统调用写入其他进程的/proc/<pid>/mem
func (p *ProcInject) Solve(_ context.Context, e *model.AggregatedEvent) (solution.Severity, string) {

	if e.SyscallName() == "write" && otherMemory(e) {
		return solution.SevCritical, "尝试写入其他进程内存"
	}
	return solution.SevInfo, ""
}
