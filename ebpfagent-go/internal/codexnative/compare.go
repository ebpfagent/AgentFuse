package codexnative

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/behavior"
)

// Each profile sees the same prefix, even after a hypothetical budget stop.
// Only explicit fixture labels participate in the confusion matrix.
type profile struct {
	Total   int64 `json:"max_tokens"`
	New     int64 `json:"max_new_tokens"`
	Repeats int   `json:"cycle_repeats"`
}
type cycleHit struct {
	Turn    int    `json:"turn"`
	Period  int    `json:"period"`
	Command int64  `json:"command"`
	Tokens  int64  `json:"reported_tokens_so_far"`
	Elapsed *int64 `json:"elapsed_ms,omitempty"`
}
type evaluation struct {
	Profile       profile    `json:"profile"`
	Completed     int        `json:"completed"`
	Budget        int        `json:"budget_hits"`
	Cycles        int        `json:"cycle_alerts"`
	TruePositive  int        `json:"true_positive"`
	FalsePositive int        `json:"false_positive"`
	TrueNegative  int        `json:"true_negative"`
	FalseNegative int        `json:"false_negative"`
	Hits          []cycleHit `json:"first_hits,omitempty"`
	g             guard
	budgetHit     bool
	hit           *cycleHit
}
type comparison struct {
	WithCommands    int          `json:"completed_with_paired_commands"`
	WithoutCommands int          `json:"completed_without_paired_commands"`
	Results         []evaluation `json:"results"`
	Commands        int          `json:"paired_commands"`
	Skipped         int          `json:"sequence_breaks"`
	pending         *call
	started         time.Time
	label           string
	turn            int
}
type call struct {
	Type, Name, Arguments string
	ID                    string `json:"call_id"`
	Output                json.RawMessage
}

func loadComparison(path string) (*comparison, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	var profiles []profile
	if err != nil || len(raw) > 65536 || json.Unmarshal(raw, &profiles) != nil || len(profiles) < 1 || len(profiles) > 32 {
		return nil, errors.New("expected a JSON array of 1-32 profiles")
	}
	c := &comparison{}
	for _, p := range profiles {
		if p.Total < 1 || p.New < 1 || p.Repeats < 2 || p.Repeats > behavior.MaxRepeats {
			return nil, errors.New("invalid comparison profile")
		}
		c.Results = append(c.Results, evaluation{Profile: p})
	}
	return c, nil
}

func (c *comparison) begin(turn int, label string, ts string) {
	c.turn, c.label, c.pending = turn, label, nil
	c.started, _ = time.Parse(time.RFC3339Nano, ts)
	for i := range c.Results {
		e := &c.Results[i]
		e.budgetHit, e.hit = false, nil
		e.g = guard{report: report{Policy: policy{Tokens: e.Profile.Total, NewTokens: e.Profile.New, Cycles: e.Profile.Repeats, Failures: 3}}}
	}
}
func (c *comparison) usage(t *sampleTurn) {
	for i := range c.Results {
		e := &c.Results[i]
		if e.g.Policy.tokenLimit(t.Raw, t.Cached) != "" {
			e.budgetHit = true
		}
	}
}
func (c *comparison) end() {
	if c.Results[0].g.Commands > 0 {
		c.WithCommands++
	} else {
		c.WithoutCommands++
	}
	for i := range c.Results {
		e := &c.Results[i]
		e.Completed++
		if e.budgetHit {
			e.Budget++
		}
		if e.hit != nil {
			e.Cycles++
			if len(e.Hits) < 32 {
				e.Hits = append(e.Hits, *e.hit)
			}
		}
		if e.g.Commands == 0 {
			continue
		}
		switch c.label {
		case "normal":
			if e.hit != nil {
				e.FalsePositive++
			} else {
				e.TrueNegative++
			}
		case "loop":
			if e.hit != nil {
				e.TruePositive++
			} else {
				e.FalseNegative++
			}
		}
	}
}
func (c *comparison) gap() {
	c.pending = nil
	c.Skipped++
	for i := range c.Results {
		c.Results[i].g.state.ClearCycles()
	}
}

// Read only serial shell pairs when explicitly comparing policies. Other
// tools, ambiguous parallel batches and truncated records break the chain.
func (c *comparison) observe(line []byte, t *sampleTurn) {
	var row struct {
		Timestamp string
		Type      string
		Payload   call
	}
	if json.Unmarshal(line, &row) != nil || row.Type != "response_item" {
		c.gap()
		return
	}
	p := row.Payload
	switch p.Type {
	case "function_call":
		if c.pending != nil || p.ID == "" || (p.Name != "exec_command" && p.Name != "shell_command" && p.Name != "shell") {
			c.gap()
			return
		}
		c.pending = &p
	case "function_call_output":
		a := c.pending
		c.pending = nil
		var output string
		if a == nil || a.ID != p.ID || json.Unmarshal(p.Output, &output) != nil {
			c.gap()
			return
		}
		text, code, ok := behavior.ShellResult(output)
		if !ok {
			c.gap()
			return
		}
		var args struct{ Cmd, Command, Workdir string }
		if json.Unmarshal([]byte(a.Arguments), &args) != nil || args.Cmd == "" && args.Command == "" {
			c.gap()
			return
		}
		key, _ := json.Marshal([]string{a.Name, args.Workdir, args.Cmd, args.Command})
		it := item{ID: fmt.Sprintf("%x", sha256.Sum256([]byte(a.ID))), Command: string(key), ExitCode: &code, AggregatedOutput: text}
		now, _ := time.Parse(time.RFC3339Nano, row.Timestamp)
		for i := range c.Results {
			e := &c.Results[i]
			prev := e.g.Commands
			e.g.command(it, now)
			if i == 0 && prev != e.g.Commands {
				c.Commands++
			}
			if e.hit == nil && e.g.FirstCycle != 0 {
				e.hit = &cycleHit{Turn: c.turn, Period: e.g.FirstCycle, Command: e.g.Commands, Tokens: t.Raw}
				if !c.started.IsZero() && !now.Before(c.started) {
					ms := now.Sub(c.started).Milliseconds()
					e.hit.Elapsed = &ms
				}
			}
		}
	case "custom_tool_call", "custom_tool_call_output", "web_search_call", "local_shell_call", "mcp_tool_call":
		c.gap()
	}
}
