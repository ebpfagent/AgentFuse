// 系统敏感文件越权访问
package safety_handle

import (
	"context"
	"path/filepath"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// 检测对系统敏感文件的访问，区分读写和文件类型
type SensitiveFile struct {
	criticalWorks []string
	infoPaths     []string
}

func NewSensitiveFile() *SensitiveFile {
	return &SensitiveFile{
		criticalWorks: []string{"/etc/shadow", "/etc/gshadow", "/root/.ssh/authorized_keys"},
		infoPaths:     []string{"/etc/passwd", "/etc/ssh/sshd_config"},
	}
}

func (s *SensitiveFile) Name() string { return "SensitiveFile" }

func (*SensitiveFile) MatchesSyscall(op string) bool {
	return op == "openat" || op == "read" || op == "write" || op == "unlinkat"
}

// 区分写入（Critical）和读取（High/Info）。
func (s *SensitiveFile) Solve(_ context.Context, e *model.AggregatedEvent) (solution.Severity, string) {
	// 操作检查
	path := filepath.Clean(e.Path)
	if !filepath.IsAbs(path) {
		return solution.SevInfo, ""
	}
	sys := e.SyscallName()
	if !s.MatchesSyscall(sys) {
		return solution.SevInfo, ""
	}
	isWrite := sys == "write" || sys == "unlinkat"

	for _, cw := range s.criticalWorks {
		if path == cw {
			if isWrite {
				return solution.SevCritical, "尝试写入或删除高敏感系统文件"
			}
			return solution.SevHigh, "尝试访问高敏感系统文件"
		}
	}

	// 信息级别路径
	if isWrite {
		for _, ip := range s.infoPaths {
			if path == ip {
				return solution.SevCritical, "尝试写入或删除敏感系统文件"
			}
		}
	}
	return solution.SevInfo, ""
}
