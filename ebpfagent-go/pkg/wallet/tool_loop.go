package wallet

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/behavior"
)

type toolStep struct {
	action    [32]byte
	id        [32]byte
	signature [32]byte
	failed    bool
}

const (
	maxToolPeriod  = 8
	maxToolRepeats = 8
)

func toolResult(name string, raw json.RawMessage) (string, bool) {
	var output string
	if json.Unmarshal(raw, &output) != nil {
		return string(raw), false
	}
	if output == "unsupported call: "+name {
		return output, true
	}
	switch name {
	case "exec_command", "shell_command", "shell":
		body, code, ok := behavior.ShellResult(output)
		if ok {
			return strconv.Itoa(code) + "\n" + body, code != 0
		}
		return body, false
	}
	return output, false
}

// Inspect only the latest turn of the supplied history. Replaying a request
// never increments the cycle count. No cross-request prompt or tool text cache.
func (d *detector) toolLoop(session string, input json.RawMessage, now time.Time) bool {
	if d.cfg.ToolLoopRepeats == 0 {
		return false
	}
	return d.checkLoop(session, d.toolSteps(input), now)
}

func (d *detector) toolSteps(input json.RawMessage) []toolStep {
	if len(input) == 0 || isString(input) {
		return nil
	}
	var items []struct {
		responseItem
		Namespace string `json:"namespace"`
	}
	if json.Unmarshal(input, &items) != nil {
		return nil
	}
	// Only complete serial calls are evidence. A parallel batch or unmatched
	// result breaks the chain rather than inventing an execution order.
	var steps []toolStep
	seen := make(map[string]bool)
	for i := len(items) - 1; i >= 0 && len(steps) < maxToolPeriod*maxToolRepeats; i-- {
		item := items[i]
		if item.Type == "reasoning" || item.Role == "assistant" {
			continue
		}
		if item.Type != "function_call_output" || i == 0 || seen[item.CallID] {
			break
		}
		i--
		call := items[i]
		if call.Type != "function_call" || call.CallID != item.CallID || call.Arguments == nil {
			break
		}
		seen[item.CallID] = true
		args := *call.Arguments
		if canonical, err := canonicalRequest(bytes.NewBufferString(args)); err == nil {
			args = string(canonical)
		}
		result, failed := toolResult(call.Name, item.Output)
		data, _ := json.Marshal([4]string{call.Namespace, call.Name, args, result})
		// Keep exact signatures for the original rules. Only the second
		// digest abstracts numbered files for cross-request cycle detection.
		exact := d.fingerprint(data)
		action := exact
		if shape := behavior.Template(string(data)); shape != string(data) {
			action = d.fingerprint([]byte(shape))
		}
		steps = append(steps, toolStep{id: d.fingerprint([]byte(item.CallID)), signature: exact, action: action, failed: failed})
	}
	return steps
}

func (d *detector) checkLoop(session string, steps []toolStep, now time.Time) bool {
	threshold := d.cfg.ToolLoopRepeats
	if threshold == 0 {
		return false
	}
	for size := 1; size <= maxToolPeriod && size*threshold <= len(steps); size++ {
		repeats := 1
		for end := size * 2; end <= len(steps) && slices.EqualFunc(steps[:size], steps[end-size:end], func(a, b toolStep) bool { return a.signature == b.signature && a.failed == b.failed }); end += size {
			repeats++
		}
		if repeats < threshold {
			continue
		}
		code := "tool_loop"
		if slices.ContainsFunc(steps[:size], func(s toolStep) bool { return s.failed }) {
			code = "failed_tool_loop"
		}
		d.mu.Lock()
		d.forSession(session).seen[code] = Finding{Session: session, Code: code, Value: int64(repeats), Threshold: int64(threshold), At: now}
		d.mu.Unlock()
		return code == "failed_tool_loop" && d.cfg.PauseFailedLoop
	}
	return false
}
