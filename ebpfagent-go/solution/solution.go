package solution

import (
	"context"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

// 存储每个独立进程实例的状态信息
type AgentRepository struct {
	Prompt         string    `json:"prompt"`
	State          int       `json:"state"`
	LastActiveTime time.Time `json:"last_active_time"`
}

// 隔离业务接口，抽象存储后端
type AgentMapper interface {
	Isolation(ctx context.Context, key model.Subject, prompt string, state int) error
	Get(ctx context.Context, key model.Subject) (*AgentRepository, error)
	Delete(ctx context.Context, key model.Subject) error
	// 关闭，等待后台任务退出
	Shutdown(ctx context.Context) error
}

// 告警严重度
type Severity int

const (
	SevInfo     Severity = iota // 仅记录
	SevLow                      // 低风险
	SevMedium                   // 中风险
	SevHigh                     // 高风险
	SevCritical                 // 严重
)

func (s Severity) String() string {
	switch s {
	case SevInfo:
		return "info"
	case SevLow:
		return "low"
	case SevMedium:
		return "medium"
	case SevHigh:
		return "high"
	case SevCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// 单事件安全异常检测
type Solver interface {
	Name() string
	Solve(ctx context.Context, e *model.AggregatedEvent) (Severity, string)
}

// PathSolver declares which operations need path evidence. Other solvers
// (including extensions) still receive events without a path.
type PathSolver interface {
	Solver
	MatchesSyscall(string) bool
}

// 多事件资源（逻辑异常检测接口）
type Dealwith interface {
	Init(ctx context.Context) error
	DealEvent(ctx context.Context, e *model.AggregatedEvent) error
}

// 告警类型分类
type AlertType int

const (
	AlertSecurity AlertType = iota // 安全类异常（来自 Solver）
	AlertResource                  // 资源类异常（来自 Dealwith）
	AlertLogic                     // 逻辑类异常（来自 Dealwith）
)

func (a AlertType) String() string {
	switch a {
	case AlertSecurity:
		return "security"
	case AlertResource:
		return "resource"
	case AlertLogic:
		return "logic"
	default:
		return "unknown"
	}
}

// 告警输出与归因定位接口
type Printer interface {
	Print(ctx context.Context, e *model.AggregatedEvent, reason string, sev Severity, alertType AlertType)
}

// DetectionResult implements error for compatibility with Dealwith. Plain
// errors are detector faults. A joined error may carry both kinds.
type DetectionResult struct {
	Level               EvidenceLevel
	Status              EvidenceStatus
	Reasons             []EvidenceReason
	Measurement         Measurement
	UpperBound          uint64
	Target              uint64 // Process-local opaque fingerprint, never a raw file path or endpoint.
	RuleID              string
	Category            AlertType
	Severity            Severity
	Message             string
	Observed, Threshold uint64
	Window              time.Duration
	Evidence            []Evidence
	DetectedAt          time.Time
	Incomplete          bool
	Cause               error
}

type Evidence struct {
	Kind  string `json:"kind"`
	Value uint64 `json:"value"`
}

func (r *DetectionResult) Error() string { return r.Message }
func (r *DetectionResult) Unwrap() error { return r.Cause }

type ResultPrinter interface {
	PrintResult(context.Context, *model.AggregatedEvent, DetectionResult)
}

// Arrival uses the local monotonic clock at submission, never kernel time.
type EventContext struct {
	context.Context
	Arrival time.Time
}

func Arrival(ctx context.Context) time.Time {
	if c, ok := ctx.(*EventContext); ok {
		return c.Arrival
	}
	if c, ok := ctx.(interface{ ArrivalTime() time.Time }); ok {
		return c.ArrivalTime()
	}
	return time.Now()
}

// ProcessLifecycleHandler releases state for exactly one instance.
// Called by its owning worker, including when idle state expires.
type ProcessLifecycleHandler interface {
	OnProcessExit(context.Context, model.Subject) error
}
