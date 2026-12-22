package codexnative

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/behavior"
)

type policy struct {
	Cycles    int     `json:"cycle_repeats"`
	NewTokens int64   `json:"max_new_tokens"`
	Retries   int     `json:"max_retries"`
	Tokens    int64   `json:"max_tokens"`
	Reserve   float64 `json:"min_remaining_percent"`
	Delta     float64 `json:"max_percentage_points"`
	Failures  int     `json:"repeat_failures"`
}

func (p policy) valid() bool {
	return p.Cycles >= 2 && p.Cycles <= behavior.MaxRepeats && p.NewTokens > 0 && p.Tokens > 0 && p.Retries >= 0 && p.Retries <= 5 &&
		p.Reserve > 0 && p.Reserve < 100 && p.Delta > 0 && p.Delta <= 100 && p.Failures >= 2
}

type usage struct {
	Total     int64 `json:"totalTokens"`
	Input     int64 `json:"inputTokens"`
	Cached    int64 `json:"cachedInputTokens"`
	Output    int64 `json:"outputTokens"`
	Reasoning int64 `json:"reasoningOutputTokens"`
}
type report struct {
	FirstCycle   int             `json:"first_failed_cycle_period,omitempty"`
	FirstCycleAt int64           `json:"first_failed_cycle_command,omitempty"`
	ThreadUsage  []group         `json:"estimated_thread_usage,omitempty"`
	RetrySignals int             `json:"retry_signals,omitempty"`
	ErrorKind    string          `json:"last_error_kind,omitempty"`
	Plan         string          `json:"plan,omitempty"`
	Model        string          `json:"model,omitempty"`
	Policy       policy          `json:"policy"`
	Before       *snapshot       `json:"before,omitempty"`
	After        *snapshot       `json:"after,omitempty"`
	Usage        *usage          `json:"usage"`
	New          int64           `json:"uncached_input_plus_output,omitempty"`
	Updates      int             `json:"usage_updates"`
	First        int64           `json:"first_total_tokens,omitempty"`
	Commands     int64           `json:"commands"`
	Failed       int64           `json:"failed_commands"`
	LastFailure  *commandFailure `json:"last_command_failure,omitempty"`
	Status       string          `json:"status"`
	Stop         string          `json:"limit,omitempty"`
	Interrupt    bool            `json:"interrupt_requested,omitempty"`
	Elapsed      int64           `json:"elapsed_ms"`
}

type guard struct {
	report
	state    behavior.State
	previous snapshot
	increase [2]float64
}

// A reset changes the baseline of that window only. Never refund usage
// already observed during this task. Concurrent sessions count toward safety.
func (g *guard) quota(s snapshot, now int64) string {
	if s.ID != "" && s.ID != "codex" || s.Primary == nil {
		return "quota_unknown"
	}
	if s.Blocked || s.Reached != "" {
		return "quota_unavailable"
	}
	old := [2]*window{g.previous.Primary, g.previous.Secondary}
	for i, w := range []*window{s.Primary, s.Secondary} {
		prev := old[i]
		if w == nil && prev == nil {
			continue
		}
		if w == nil || w.Used == nil || *w.Used < 0 || *w.Used > 100 || (w.Reset != 0 && w.Reset <= now) {
			return "quota_unknown"
		}
		if 100-*w.Used <= g.Policy.Reserve {
			return "quota_reserve"
		}
		if prev != nil {
			if prev.Minutes != w.Minutes {
				return "quota_unknown"
			}
			if prev.Reset != 0 && prev.Reset <= now && w.Reset > prev.Reset {
				g.increase[i] += *w.Used
			} else {
				g.increase[i] += max(0, *w.Used-*prev.Used)
			}
			if g.increase[i] >= g.Policy.Delta {
				return "quota_delta"
			}
		}
	}
	g.previous = s
	return ""
}

// One fresh thread per run. Codex reports cumulative usage, including cache
// hits in input and reasoning in output. Never sum repeated snapshots.
func (g *guard) tokens(u usage) string {
	var prev usage
	if g.Usage != nil {
		prev = *g.Usage
	}
	if u == prev {
		return ""
	}
	if u.Total < prev.Total || u.Input < prev.Input || u.Output < prev.Output || u.Cached < prev.Cached || u.Cached > u.Input || u.Reasoning < prev.Reasoning || u.Reasoning > u.Output || u.Total-u.Input != u.Output {
		return "usage_invalid"
	}
	if g.Updates == 0 {
		g.First = u.Total
	}
	g.Updates++
	g.Usage = &u
	g.New = u.Total - u.Cached
	g.state.Usage(u.Input-prev.Input, u.Cached-prev.Cached, u.Output-prev.Output)
	return g.Policy.tokenLimit(u.Total, u.Cached)
}

func (p policy) tokenLimit(total, cached int64) string {
	if total >= p.Tokens {
		return "task_tokens"
	}
	if p.NewTokens > 0 && total-cached >= p.NewTokens {
		return "new_tokens"
	}
	return ""
}

type item struct {
	Type, ID, Status, Command, AggregatedOutput, Text, Phase string
	ExitCode                                                 *int
}

type commandFailure struct {
	Status   string `json:"status"`
	ExitCode *int   `json:"exit_code"`
}

func (g *guard) command(it item, now time.Time) string {
	if it.ID == "" {
		return "command_invalid"
	}
	failed := it.Status == "failed" || it.Status == "declined" || (it.ExitCode != nil && *it.ExitCode != 0)
	data, _ := json.Marshal([]any{it.Command, it.ExitCode, it.AggregatedOutput, failed})
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	g.state.Tool(it.ID, digest, failed, now)
	if g.state.ToolCalls == g.Commands {
		return ""
	}
	if failed {
		status := it.Status
		switch status {
		case "failed", "declined", "completed":
		default:
			status = "unknown"
		}
		g.LastFailure = &commandFailure{Status: status, ExitCode: it.ExitCode}
	} else {
		g.state.SameFailure = 0
	}
	g.Commands, g.Failed = g.state.ToolCalls, g.state.Failures
	g.state.Action(fmt.Sprintf("%x", sha256.Sum256([]byte(behavior.Template(string(data))))), failed, g.Policy.Cycles)
	if g.state.ActionPeriod > 0 && g.FirstCycle == 0 {
		g.FirstCycle = g.state.ActionPeriod
		g.FirstCycleAt = g.Commands
	}
	if g.state.SameFailure >= g.Policy.Failures {
		return "repeated_failure"
	}
	return ""
}
