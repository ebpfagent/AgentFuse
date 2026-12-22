// Legacy adapter for the original solver registry.
package safety_handle

import (
	"context"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// Deprecated: use system.missing for path coverage.
type EmptyFileIO struct{}

func NewEmptyFileIO() *EmptyFileIO { return &EmptyFileIO{} }

func (e *EmptyFileIO) Name() string { return "EmptyFileIO" }

// Missing paths are reported by system.missing, not a security finding.
func (e *EmptyFileIO) Solve(context.Context, *model.AggregatedEvent) (solution.Severity, string) {
	return solution.SevInfo, ""
}
