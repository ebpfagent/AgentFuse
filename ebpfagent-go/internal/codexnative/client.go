package codexnative

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

type object = map[string]any
type message struct {
	ID             json.RawMessage
	Method         string
	Params, Result json.RawMessage
	Error          *struct{ Code int }
}

type client struct {
	tools Tools
	in    *json.Encoder
	out   *json.Decoder
	next  int
}

// Use a private stdio connection. Never copy raw server errors, logs or
// account responses into the report (they may contain user information).
func launch(ctx context.Context, dir string, run func(*client) error) error {
	cmd := exec.CommandContext(ctx, "codex", "app-server", "--listen", "stdio://",
		"--disable", "apps", "--disable", "plugins", "--disable", "hooks", "--disable", "multi_agent", "--disable", "memories",
		"-c", "web_search=\"disabled\"", "-c", "model_provider=\"openai\"", "-c", "model_reasoning_effort=\"low\"")
	cmd.Dir = dir
	cmd.Env = []string{}
	for _, pair := range os.Environ() {
		key, _, _ := strings.Cut(pair, "=")
		switch strings.ToUpper(key) {
		case "OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL", "OPENAI_API_BASE", "OPENAI_ORG_ID", "CODEX_ACCESS_TOKEN":
			continue
		}
		cmd.Env = append(cmd.Env, pair)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	defer func() {
		stdin.Close()
		// Reap this private server even if graceful shutdown stalls.
		timer := time.AfterFunc(2*time.Second, func() { _ = cmd.Process.Kill() })
		defer timer.Stop()
		_ = cmd.Wait()
	}()
	c := &client{in: json.NewEncoder(stdin), out: json.NewDecoder(stdout)}
	if err = run(c); ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (c *client) send(method string, params object) (int, error) {
	c.next++
	return c.next, c.in.Encode(object{"id": c.next, "method": method, "params": params})
}

func (c *client) read() (message, error) {
	var m message
	if err := c.out.Decode(&m); err != nil {
		if errors.Is(err, io.EOF) {
			return m, errors.New("codex app-server exited")
		}
		return m, errors.New("cannot read app-server message")
	}
	if m.Method != "" && m.ID != nil {
		if c.tools != nil && m.Method == "item/tool/call" {
			return m, nil
		}
		// No interactive approvals, permission grants or out-of-band actions.
		return message{}, c.in.Encode(object{"id": m.ID, "error": object{"code": -32601, "message": "unsupported by wallet"}})
	}
	return m, nil
}

func (c *client) call(method string, params object, dest any) error {
	id, err := c.send(method, params)
	if err != nil {
		return err
	}
	for {
		m, err := c.read()
		if err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		if string(m.ID) != fmt.Sprint(id) {
			continue
		}
		if m.Error != nil {
			return fmt.Errorf("%s rejected (code %d)", method, m.Error.Code)
		}
		if dest != nil && json.Unmarshal(m.Result, dest) != nil {
			return fmt.Errorf("invalid %s response", method)
		}
		return nil
	}
}

func (c *client) login() (string, error) {
	params := object{"clientInfo": object{"name": "wallet_native", "version": "0.1.0"}}
	if c.tools != nil {
		params["capabilities"] = object{"experimentalApi": true}
	}
	if err := c.call("initialize", params, nil); err != nil {
		return "", err
	}
	if err := c.in.Encode(object{"method": "initialized", "params": object{}}); err != nil {
		return "", err
	}
	var a struct {
		Account struct{ Type, PlanType string }
	}
	if err := c.call("account/read", object{"refreshToken": false}, &a); err != nil {
		return "", err
	}
	if a.Account.Type != "chatgpt" {
		return "", errors.New("requires Codex signed in with ChatGPT")
	}
	return a.Account.PlanType, nil
}

type window struct {
	Used    *float64 `json:"usedPercent"`
	Minutes int      `json:"windowDurationMins"`
	Reset   int64    `json:"resetsAt"`
}
type snapshot struct {
	ID        string  `json:"limitId,omitempty"`
	Primary   *window `json:"primary,omitempty"`
	Secondary *window `json:"secondary,omitempty"`
	Blocked   bool    `json:"spendControlReached,omitempty"`
	Reached   string  `json:"rateLimitReachedType,omitempty"`
}

func (c *client) limits() (snapshot, error) {
	var r struct {
		OrdinaryUsageAllowed *bool
		RateLimits           snapshot
		RateLimitsByLimitID  map[string]snapshot
	}
	if err := c.call("account/rateLimits/read", object{}, &r); err != nil {
		return snapshot{}, err
	}
	s, ok := r.RateLimitsByLimitID["codex"]
	if !ok {
		s = r.RateLimits
	}
	if r.OrdinaryUsageAllowed != nil && !*r.OrdinaryUsageAllowed {
		s.Blocked = true
	}
	return s, nil
}
