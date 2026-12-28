// 超出工作区的异常文件删除
package safety_handle

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

type WorkspaceViolation struct {
	allowedDirs      []string
	allowedProcesses []string
}

func (s *WorkspaceViolation) Name() string { return "WorkspaceViolation" }

func (*WorkspaceViolation) MatchesSyscall(op string) bool { return op == "unlinkat" }

func NewWorkspaceViolation(workspace string, tempDirs []string, allowlist []string) *WorkspaceViolation {
	dirs := make([]string, 0, 1+len(tempDirs))
	for _, dir := range append([]string{workspace}, tempDirs...) {
		if filepath.IsAbs(dir) {
			dirs = append(dirs, filepath.Clean(dir))
		}
	}

	defaults := []string{"logrotate", "systemd-tmpfiles", "cron", "apt", "yum", "dnf"}
	return &WorkspaceViolation{
		allowedDirs:      dirs,
		allowedProcesses: append(defaults, allowlist...),
	}
}

func (w *WorkspaceViolation) Solve(ctx context.Context, e *model.AggregatedEvent) (solution.Severity, string) {
	if !w.MatchesSyscall(e.SyscallName()) || !filepath.IsAbs(e.Path) {
		return solution.SevInfo, ""
	}

	// 精确匹配进程名（防伪装）
	procName := e.Comm
	for _, p := range w.allowedProcesses {
		if e.V2 == nil && procName == p {
			return solution.SevInfo, ""
		}
	}

	// 检查是否在允许目录内
	path := filepath.Clean(e.Path)
	for i, dir := range w.allowedDirs {
		if i%32 == 0 && ctx.Err() != nil {
			return solution.SevInfo, ""
		}
		if dir == "/" || path == dir || (len(path) > len(dir) && path[len(dir)] == '/' && strings.HasPrefix(path, dir)) {
			return solution.SevInfo, ""
		}
	}

	// 检查是否删除了系统关键目录
	criticalDirs := []string{"/etc/", "/bin/", "/sbin/", "/lib/", "/usr/bin/", "/root/"}
	for _, cd := range criticalDirs {
		if strings.HasPrefix(path, cd) {
			return solution.SevCritical, "尝试删除系统关键目录文件"
		}
	}

	return solution.SevLow, "尝试删除工作区外的文件"
}
