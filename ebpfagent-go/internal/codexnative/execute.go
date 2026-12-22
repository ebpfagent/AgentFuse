package codexnative

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
)

type Policy = policy
type Report = report
type Options struct {
	Dir, Model, ThreadID, Prompt string
	Status                       bool
	Policy                       Policy
	Answer                       io.Writer
	Tools                        Tools
}

// Tools is available only for explicitly instrumented experiments.
// All other server requests, including approvals, remain denied.
type Tools interface {
	Specs() []map[string]any
	Call(name string, args json.RawMessage, totalTokens int64) (reply string, success bool, stop string)
}

func Execute(parent context.Context, o Options) (Report, error) {
	if !o.Policy.valid() || o.Dir == "" || (!o.Status && o.ThreadID == "" && o.Prompt == "") {
		return Report{}, errors.New("invalid Codex options")
	}
	var g guard
	g.Policy = o.Policy
	if o.Answer == nil {
		o.Answer = io.Discard
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	start := time.Now()
	err := launch(ctx, o.Dir, func(c *client) error {
		c.tools = o.Tools
		plan, err := c.login()
		if err != nil {
			return err
		}
		g.Plan = plan
		if o.ThreadID != "" {
			g.ThreadUsage, err = c.threadUsage(o.ThreadID)
			if err == nil {
				g.Status = "observed"
			}
			return err
		}
		before, err := c.limits()
		if err != nil {
			return err
		}
		g.Before = &before
		g.Stop = g.quota(before, time.Now().Unix())
		if g.Stop != "" {
			g.Status = "blocked"
			return nil
		}
		if o.Status {
			g.Status = "ready"
			return nil
		}
		thread, err := c.start(o.Dir, o.Model, &g)
		if err != nil {
			return err
		}
		if err = c.supervise(cancel, &g, thread, o.Prompt, o.Answer); err != nil {
			return err
		}
		after, err := c.limits()
		if err != nil {
			return err
		}
		g.After = &after
		if reason := g.quota(after, time.Now().Unix()); g.Stop == "" {
			g.Stop = reason
		}
		return nil
	})

	g.Elapsed = time.Since(start).Milliseconds()
	if err != nil && g.Status == "" {
		g.Status = "error"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		g.Status = "timeout"
	}
	return g.report, err
}
