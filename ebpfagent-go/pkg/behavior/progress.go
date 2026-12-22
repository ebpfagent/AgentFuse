// Package behavior summarizes task evidence without retaining tool or conversation text.
package behavior

import (
	"math"
	"slices"
	"time"
)

type Policy struct {
	CycleRepeats  int   `yaml:"cycle_repeats"`
	PauseCycle    bool  `yaml:"pause_on_cycle"`
	Cost          int64 `yaml:"max_cost_without_progress_micros"`
	Tokens        int64 `yaml:"max_tokens_without_progress"`
	Failures      int   `yaml:"same_failure_threshold"`
	Pause         bool  `yaml:"pause_on_stall"`
	ContextGrowth int64 `yaml:"context_growth_percent"`
	RetentionDays int   `yaml:"completed_retention_days"`
}

type Summary struct {
	CycleCheckFailed bool      `json:"cycle_check_failed,omitempty"`
	ActionPeriod     int       `json:"failed_action_period,omitempty"`
	WorkspacePeriod  int       `json:"workspace_period,omitempty"`
	Instance         string    `json:"task_instance"`
	Task             string    `json:"task_id"`
	Session          string    `json:"session"`
	Project          string    `json:"project"`
	Epoch            uint64    `json:"epoch"`
	Updated          time.Time `json:"updated_at"`
	LastProgress     time.Time `json:"last_verified_progress"`
	Finished         time.Time `json:"finished_at"`
	Sequence         uint64    `json:"evidence_sequence"`
	CheckFailed      bool      `json:"check_failed"`
	WorkspaceChanges int64     `json:"workspace_changes"`
	Spent            int64     `json:"spent_micros"`
	InputCost        int64     `json:"priced_input_micros"`
	OutputCost       int64     `json:"priced_output_micros"`
	AfterFailure     int64     `json:"after_tool_failure_micros"`
	Input            int64     `json:"input_tokens"`
	Cached           int64     `json:"cached_input_tokens"`
	Output           int64     `json:"output_tokens"`
	SinceCost        int64     `json:"cost_since_progress_micros"`
	SinceTokens      int64     `json:"tokens_since_progress"`
	LastInput        int64     `json:"last_input_tokens"`
	BaseInput        int64     `json:"baseline_input_tokens"`
	ToolCalls        int64     `json:"tool_calls"`
	Failures         int64     `json:"tool_failures"`
	SameFailure      int       `json:"matching_failures_since_progress"`
	Pressure         float64   `json:"recent_failure_weight"`
	RecoveryAttempts int       `json:"recovery_attempts"`
	RecoveryTokens   int64     `json:"recovery_token_ceiling_used"`
	RecoveryCost     int64     `json:"recovery_cost_ceiling_used_micros"`
	LastAttempt      string    `json:"last_attempt_id"`
}

type State struct {
	Summary
	History       History   `json:"cycle_history"`
	Seen          []string  `json:"recent_ids,omitempty"`
	LastFailure   string    `json:"failure_digest,omitempty"`
	LastFailureAt time.Time `json:"last_failure_at"`
	Workspace     string    `json:"workspace_digest,omitempty"`
	Check         string    `json:"check_id"`
	CheckPackage  string    `json:"check_package,omitempty"`
}

func add(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// Replay protection is bounded; identifiers and signatures are keyed digests.
func (s *State) Tool(id, signature string, failed bool, now time.Time) {
	if slices.Contains(s.Seen, id) {
		return
	}
	if len(s.Seen) == 128 {
		s.Seen = s.Seen[1:]
	}
	s.Seen = append(s.Seen, id)
	s.ToolCalls++
	if !failed {
		return
	}
	s.Failures++
	if signature != s.LastFailure {
		s.SameFailure = 0
	}
	s.SameFailure++
	s.LastFailure = signature
	s.Pressure = s.Weight(now) + 1
	s.LastFailureAt = now
}

func (s *State) Weight(now time.Time) float64 {
	return s.Pressure * math.Exp2(-max(0, now.Sub(s.LastFailureAt).Minutes())/30)
}

func (s *State) Usage(input, cached, output int64) {
	s.Input = add(s.Input, input)
	s.Cached = add(s.Cached, cached)
	s.Output = add(s.Output, output)
	s.SinceTokens = add(s.SinceTokens, input+output)
	if s.BaseInput == 0 {
		s.BaseInput = input
	}
	s.LastInput = input
}

func (s *State) Verified(now time.Time) {
	s.ClearCycles()
	s.Epoch++
	s.LastProgress = now
	s.CheckFailed = false
	s.SinceTokens, s.SinceCost, s.SameFailure, s.BaseInput = 0, 0, 0, 0
	s.LastFailure = ""
	s.Pressure = 0
}

func (s Summary) Stalled(p Policy) bool {
	return s.SameFailure >= p.Failures && (s.SinceCost >= p.Cost || s.SinceTokens >= p.Tokens)
}

func (s Summary) Advice(p Policy) []string {
	var out []string
	if s.WorkspacePeriod > 0 {
		out = append(out, "workspace_cycle")
	}
	if s.ActionPeriod > 0 {
		out = append(out, "failed_action_cycle")
	}
	if s.BaseInput > 0 && s.LastInput*100 >= s.BaseInput*(100+p.ContextGrowth) {
		out = append(out, "compact_context")
	}
	if s.SameFailure >= p.Failures {
		out = append(out, "change_strategy")
	}
	if s.SinceCost >= p.Cost || s.SinceTokens >= p.Tokens {
		out = append(out, "verify_progress")
	}
	if s.Stalled(p) {
		out = append(out, "stalled_task")
	}
	return out
}
