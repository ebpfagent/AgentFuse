// 劫持执行流
package safety_handle

import (
	"context"
	"path/filepath"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// 检测对ld.so.preload的写入操作，区分读写
type PreloadDetect struct {
	preloadPath string
}

func NewPreloadDetect() *PreloadDetect {
	return &PreloadDetect{preloadPath: "/etc/ld.so.preload"}
}

func (p *PreloadDetect) Name() string { return "PreloadDetect" }

func (*PreloadDetect) MatchesSyscall(op string) bool { return op == "unlinkat" || op == "write" }

// 仅对写入ld.so.preload的操作告警。
// openat/read是动态链接器的正常行为（每个进程启动时都访问），不产生告警。
func (p *PreloadDetect) Solve(_ context.Context, e *model.AggregatedEvent) (solution.Severity, string) {
	if !p.MatchesSyscall(e.SyscallName()) {
		return solution.SevInfo, ""
	}
	if filepath.Clean(e.Path) != p.preloadPath {
		return solution.SevInfo, ""
	}

	return solution.SevHigh, "尝试写入或删除动态链接器预加载配置"
}
