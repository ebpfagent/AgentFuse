// Optional, explicit operation patterns and TLS fragment diagnostics.
package rl_handle

import (
	"context"
	"errors"

	"strings"
	"sync"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

var (
	ErrGoalDeviation = errors.New("连续操作未匹配已注册的行为模式")
	ErrTaskViolation = errors.New("响应片段为空，无法判断任务结果")
)

// Only explicitly registered patterns establish an expectation.
type GoalAnchor struct {
	mu     sync.Mutex
	mapper solution.AgentMapper
	// 存储每个agent的预期行为关键词
	expectedPatterns map[model.Subject][]string
	deviationCount   map[model.Subject]int
	maxDeviations    int
}

func NewGoalAnchor(mapper solution.AgentMapper, maxDev int) *GoalAnchor {
	if maxDev <= 0 {
		maxDev = 3
	}
	return &GoalAnchor{
		mapper:           mapper,
		expectedPatterns: make(map[model.Subject][]string),
		deviationCount:   make(map[model.Subject]int),
		maxDeviations:    maxDev,
	}
}

func (g *GoalAnchor) Init(_ context.Context) error { return nil }

func (g *GoalAnchor) DealEvent(ctx context.Context, e *model.AggregatedEvent) error {
	if e.V2 != nil {
		return nil
	}
	if !e.Subject().Valid() {
		return nil
	}
	if e.EventType == 6 {
		if e.SSLDirection != model.SSLDirResponse || len(strings.TrimSpace(e.SSLData)) > 0 {
			return nil
		}
		repo, err := g.mapper.Get(ctx, e.Subject())
		if err != nil {
			return err
		}
		if repo != nil && repo.Prompt != "" {
			r := insufficient("context.empty_response", ErrTaskViolation)
			r.Category = solution.AlertLogic
			return r
		}
		return nil
	}
	if e.SyscallName() == "unknown" || (e.Path == "" && e.DstIP == "") {
		return nil
	}
	key := e.Subject()
	g.mu.Lock()
	patterns := g.expectedPatterns[key]
	g.mu.Unlock()
	if len(patterns) == 0 {
		return nil
	}
	matched := matchesAnyPattern(ctx, extractBehaviorKeywords(e), patterns)
	g.mu.Lock()
	defer g.mu.Unlock()
	if current := g.expectedPatterns[key]; len(current) == 0 || &current[0] != &patterns[0] {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if matched {
		delete(g.deviationCount, key)
		return nil
	}
	// A counter can exist only for a registered key.
	if g.deviationCount[key] < g.maxDeviations {
		g.deviationCount[key]++
	}
	if g.deviationCount[key] >= g.maxDeviations {
		r := result("context.pattern", ErrGoalDeviation, uint64(g.deviationCount[key]), uint64(g.maxDeviations), 0)
		r.Category = solution.AlertLogic
		return r
	}
	return nil
}

// 注册agent的预期行为模式
func (g *GoalAnchor) RegisterExpected(agentKey model.Subject, patterns []string) error {
	if !agentKey.Valid() || len(agentKey.Comm) > 128 || len(patterns) > 64 {
		return errors.New("goal pattern limit exceeded")
	}
	for _, p := range patterns {
		if len(p) > 4096 {
			return errors.New("goal pattern length exceeded")
		}
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if len(patterns) == 0 {
		delete(g.expectedPatterns, agentKey)
		delete(g.deviationCount, agentKey)
		return nil
	}
	if _, ok := g.expectedPatterns[agentKey]; !ok && len(g.expectedPatterns) >= detectorStateLimit {
		return ErrWindowCapacity
	}
	g.expectedPatterns[agentKey] = append([]string(nil), patterns...)
	delete(g.deviationCount, agentKey)
	return nil
}

// Match system operations without inspecting prompt content.
func extractBehaviorKeywords(e *model.AggregatedEvent) string {
	parts := []string{e.SyscallName()}
	if e.Path != "" {
		parts = append(parts, e.Path)
	}
	if e.DstIP != "" {
		parts = append(parts, e.DstIP)
	}
	return strings.Join(parts, "|")
}

func matchesAnyPattern(ctx context.Context, behavior string, patterns []string) bool {
	for _, p := range patterns {
		if ctx.Err() != nil {
			return false
		}
		if strings.Contains(behavior, p) {
			return true
		}
	}
	return false
}

func (*GoalAnchor) DetectorID() string { return "goal" }

func (g *GoalAnchor) Interrupt(e *model.AggregatedEvent, _ solution.EvidenceReason, _ time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.deviationCount, e.Subject())
}
