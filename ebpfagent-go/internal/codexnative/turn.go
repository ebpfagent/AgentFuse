package codexnative

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

type turn struct{ ID, Status string }
type event struct {
	Error            struct{ CodexErrorInfo json.RawMessage }
	WillRetry        bool
	ThreadID, TurnID string
	Turn             turn
	RateLimits       snapshot
	TokenUsage       struct{ Total *usage }
	Item             item
}

func (c *client) start(dir, model string, g *guard) (string, error) {
	p := object{"cwd": dir, "ephemeral": true, "modelProvider": "openai", "sandbox": "read-only", "approvalPolicy": "never"}
	if c.tools != nil {
		p["dynamicTools"] = c.tools.Specs()
		p["allowProviderModelFallback"] = false
	}
	if model != "" {
		p["model"] = model
	}
	var r struct {
		Thread struct {
			ID        string
			Ephemeral bool
		}
		Model, ModelProvider, ApprovalPolicy string
		Sandbox                              struct {
			Type          string
			NetworkAccess bool
		}
	}
	if err := c.call("thread/start", p, &r); err != nil {
		return "", err
	}
	if r.ModelProvider != "openai" || r.Thread.ID == "" || !r.Thread.Ephemeral || r.ApprovalPolicy != "never" || r.Sandbox.Type != "readOnly" || r.Sandbox.NetworkAccess {
		return "", errors.New("unexpected thread provider, persistence or permissions")
	}
	g.Model = r.Model
	if model != "" && r.Model != model {
		return "", errors.New("unexpected model")
	}
	return r.Thread.ID, nil
}

func (c *client) supervise(cancel context.CancelFunc, g *guard, thread, prompt string, answer io.Writer) error {
	id, err := c.send("turn/start", object{"threadId": thread, "input": []object{{"type": "text", "text": prompt, "text_elements": []string{}}}})
	if err != nil {
		return err
	}
	var current string
	replies := make(map[string]object)
	var generating bool
	var running int
	var parallel bool
	var deadline *time.Timer
	defer func() {
		if deadline != nil {
			deadline.Stop()
		}
	}()
	for {
		m, err := c.read()
		if err != nil {
			return err
		}
		var e event
		var reason string
		switch {
		case m.Method == "item/tool/call" && c.tools != nil && m.ID != nil:
			var q struct {
				ThreadID, TurnID, CallID, Tool, Namespace string
				Arguments                                 json.RawMessage
			}
			if json.Unmarshal(m.Params, &q) != nil || q.ThreadID != thread || q.TurnID != current || current == "" || q.CallID == "" || q.Namespace != "" {
				return errors.New("invalid experimental tool request")
			}
			generating = true
			result, seen := replies[q.CallID]
			if !seen {
				if len(replies) >= 64 {
					return errors.New("tool request ceiling exceeded")
				}
				text, success := "experiment stopped", false
				if g.Stop == "" {
					var tokens int64
					if g.Usage != nil {
						tokens = g.Usage.Total
					}
					text, success, reason = c.tools.Call(q.Tool, q.Arguments, tokens)
				}
				result = object{"success": success, "contentItems": []object{{"type": "inputText", "text": text}}}
				replies[q.CallID] = result
			}
			if err := c.in.Encode(object{"id": m.ID, "result": result}); err != nil {
				return err
			}
		case string(m.ID) == fmt.Sprint(id):
			if m.Error != nil {
				return fmt.Errorf("turn/start rejected (code %d)", m.Error.Code)
			}
			if json.Unmarshal(m.Result, &e) != nil || e.Turn.ID == "" {
				return errors.New("invalid turn/start response")
			}
			current = e.Turn.ID
		case m.Method == "account/rateLimits/updated":
			if json.Unmarshal(m.Params, &e) != nil {
				return errors.New("invalid quota event")
			}
		case m.Method == "thread/tokenUsage/updated" || m.Method == "item/started" || m.Method == "item/completed" || m.Method == "turn/completed" || m.Method == "turn/started" || m.Method == "error":
			if json.Unmarshal(m.Params, &e) != nil {
				return errors.New("invalid turn event")
			}
			if e.ThreadID != thread {
				continue
			}
			if current != "" && e.TurnID != "" && e.TurnID != current {
				continue
			}
		default:
			continue
		}
		switch m.Method {
		case "error":
			g.ErrorKind = errorKind(e.Error.CodexErrorInfo)
			if e.WillRetry {
				g.RetrySignals++
				streamError := g.ErrorKind == "responseStreamDisconnected" || g.ErrorKind == "responseStreamConnectionFailed"
				if generating {
					reason = "retry_after_progress"
				} else if !streamError || g.RetrySignals > g.Policy.Retries {
					reason = "upstream_retry"
				}
			}
		case "turn/started":
			current = e.Turn.ID
		case "account/rateLimits/updated":
			if e.RateLimits.ID != "" && e.RateLimits.ID != "codex" {
				continue
			}
			reason = g.quota(e.RateLimits, time.Now().Unix())
		case "thread/tokenUsage/updated":
			if e.TokenUsage.Total == nil {
				return errors.New("usage missing")
			}
			reason = g.tokens(*e.TokenUsage.Total)
			generating = generating || g.Updates > 0
		case "item/started", "item/completed":
			switch e.Item.Type {
			case "agentMessage", "commandExecution", "reasoning":
				generating = true
			}
			if m.Method != "item/completed" {
				if e.Item.Type == "commandExecution" {
					running++
					if running > 1 {
						parallel = true
					}
				}
				continue
			}
			switch e.Item.Type {
			case "commandExecution":
				running = max(0, running-1)
				if parallel {
					g.state.ClearCycles()
					g.state.SameFailure = 0
				}
				reason = g.command(e.Item, time.Now())
				if parallel {
					g.state.ClearCycles()
					g.state.SameFailure = 0
					parallel = running > 0
				}
			case "agentMessage":
				if e.Item.Phase != "commentary" {
					fmt.Fprintln(answer, e.Item.Text)
				}
			}
		case "turn/completed":
			if current != "" && e.Turn.ID != current {
				continue
			}
			g.Status = e.Turn.Status
			if g.Status == "completed" && g.Updates == 0 {
				g.Status = "usage_missing"
				return errors.New("turn completed without usage")
			}
			if g.Status != "completed" && g.Status != "interrupted" {
				return errors.New("Codex turn failed")
			}
			return nil
		}
		if reason != "" && g.Stop == "" {
			g.Stop = reason
		}
		if g.Stop != "" && !g.Interrupt && current != "" {
			deadline = time.AfterFunc(5*time.Second, cancel)
			if _, err := c.send("turn/interrupt", object{"threadId": thread, "turnId": current}); err != nil {
				return err
			}
			g.Interrupt = true
		}
	}
}

func errorKind(raw json.RawMessage) string {
	var kind string
	var details map[string]json.RawMessage
	if json.Unmarshal(raw, &kind) != nil && json.Unmarshal(raw, &details) == nil {
		for k := range details {
			kind = k
		}
	}
	switch kind {
	case "httpConnectionFailed", "responseStreamConnectionFailed", "responseStreamDisconnected", "responseTooManyFailedAttempts", "unauthorized", "modelNotFound", "badRequest", "serverOverloaded", "rateLimitExceeded", "usageLimitExceeded", "sandboxError", "internalServerError":
		return kind
	}
	return "other"
}
