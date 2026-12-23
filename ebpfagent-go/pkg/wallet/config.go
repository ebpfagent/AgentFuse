package wallet

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	maxTokens = 1_000_000
	maxRate   = 1_000_000_000_000
)

// Config binds one wallet to an explicitly managed scope and currency.
type Config struct {
	BehaviorBlockRules []string `yaml:"behavior_block_rules"`
	// CodexResponses enables the restricted Codex exec request profile.
	CodexResponses bool `yaml:"codex_responses"`
	// ClaudeCodeText opts into a deliberately restricted, non-thinking CLI profile.
	ClaudeCodeText bool               `yaml:"claude_code_text"`
	Reservation    ReservationOptions `yaml:"reservation"`
	Recovery       RecoveryConfig     `yaml:"recovery"`
	Plugin         PluginConfig       `yaml:"plugin"`
	Scope          string             `yaml:"scope"`
	Currency       string             `yaml:"currency"`
	Limit          int64              `yaml:"limit_micros"`
	Warn           int64              `yaml:"warn_micros"`
	Ledger         string             `yaml:"ledger"`
	Listen         string             `yaml:"listen"`
	Upstream       string             `yaml:"upstream"`
	Models         map[string]Price   `yaml:"models"`
	MaxInFlight    int                `yaml:"max_in_flight"`
	ControlSocket  string             `yaml:"control_socket"`
	Target         string             `yaml:"target"`
	DailyLimit     int64              `yaml:"daily_limit_micros"`
	Timezone       string             `yaml:"timezone"`
	Projects       map[string]int64   `yaml:"projects"`
	Sessions       map[string]Session `yaml:"sessions"`
	Detection      DetectionConfig    `yaml:"detection"`
	Progress       ProgressConfig     `yaml:"progress"`
	Routes         map[string]string  `yaml:"upstreams"`
	ControlVersion int                `yaml:"control_version"`
	ControlPeerUID *uint32            `yaml:"control_peer_uid"`
	Freeze         bool               `yaml:"freeze_on_trip"`
	Runtime        *RuntimeOptions    `yaml:"runtime_protection"`
	location       *time.Location
}

// Session is bound to a trusted configuration, not a request-supplied project.
type Session struct {
	TaskID       string          `yaml:"task_id"`
	CheckID      string          `yaml:"check_id"`
	CheckPackage string          `yaml:"check_package"`
	Project      string          `yaml:"project"`
	Limit        int64           `yaml:"limit_micros"`
	TokenEnv     string          `yaml:"token_env"`
	Runtime      *RuntimeOptions `yaml:"runtime_protection"`
}

// Price uses millionths of the wallet currency per million tokens.
// InputBound must include all input overhead for the configured model.
type Price struct {
	InputRate     int64  `yaml:"input_micros_per_million" json:"input_micros_per_million"`
	OutputRate    int64  `yaml:"output_micros_per_million" json:"output_micros_per_million"`
	InputBound    int64  `yaml:"input_token_bound" json:"input_token_bound"`
	OutputBound   int64  `yaml:"max_output_tokens" json:"max_output_tokens"`
	CachedRead    *int64 `yaml:"cached_read_micros_per_million" json:"cached_read_micros_per_million,omitempty"`
	CacheWrite    *int64 `yaml:"cache_write_micros_per_million" json:"cache_write_micros_per_million,omitempty"`
	ReportedModel string `yaml:"reported_model" json:"reported_model,omitempty"`
	Revision      string `yaml:"price_revision" json:"price_revision,omitempty"`
}

func LoadConfig(path, mode string) (Config, error) {
	var cfg Config
	f, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return cfg, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return cfg, errors.New("wallet config must contain exactly one YAML document")
	}
	err = cfg.validate(mode)
	return cfg, err
}

func (c *Config) validate(mode string) error {
	if !validID(c.Scope) || c.Ledger == "" || c.Limit <= 0 || c.Warn < 0 || c.Warn > c.Limit {
		return errors.New("wallet requires a scope, ledger and positive limit; warning must be within the limit")
	}
	if len(c.Currency) != 3 || strings.IndexFunc(c.Currency, func(r rune) bool { return r < 'A' || r > 'Z' }) >= 0 {
		return errors.New("currency must be a three-letter uppercase code")
	}
	c.location = time.UTC
	if c.Timezone != "" {
		loc, err := time.LoadLocation(c.Timezone)
		if err != nil || c.Timezone == "Local" {
			return errors.New("timezone must be an IANA time zone or UTC")
		}
		c.location = loc
	}
	if c.DailyLimit < 0 || len(c.Projects) > 128 || len(c.Sessions) > 256 {
		return errors.New("invalid daily limit or too many scopes")
	}
	for id, limit := range c.Projects {
		if !validSegment(id) || limit <= 0 {
			return fmt.Errorf("invalid project %q or limit", id)
		}
	}
	for id, session := range c.Sessions {
		if !validSegment(id) || session.Limit <= 0 || c.Projects[session.Project] <= 0 ||
			(mode == "gateway" && session.TokenEnv == "") {
			return fmt.Errorf("invalid session %q, budget, project or token binding", id)
		}
	}
	usedProjects := make(map[string]bool)
	for _, session := range c.Sessions {
		usedProjects[session.Project] = true
	}
	if len(usedProjects) != len(c.Projects) {
		return errors.New("configure projects and sessions together")
	}
	if err := c.Reservation.validate(); err != nil {
		return err
	}
	if err := c.Recovery.validate(); err != nil {
		return err
	}
	if err := c.Plugin.validate(); err != nil {
		return err
	}
	if err := c.Detection.validate(); err != nil {
		return err
	}
	if err := c.validateProgress(); err != nil {
		return err
	}
	baseLimits, err := runtimeLimits(c.Runtime, nil)
	if err != nil {
		return err
	}
	if c.Reservation.Mode == "incremental" && !baseLimits.Enabled {
		return errors.New("incremental reservation requires runtime protection")
	}
	for _, session := range c.Sessions {
		limits, err := runtimeLimits(c.Runtime, session.Runtime)
		if err != nil {
			return err
		}
		if c.Reservation.Mode == "incremental" && !limits.Enabled {
			return errors.New("incremental reservation requires runtime protection for every session")
		}
	}
	if err := c.validateBehavior(); err != nil {
		return err
	}
	switch mode {
	case "gateway":
		if (c.CodexResponses || c.Detection.ToolLoopRepeats > 0) && c.endpoint("responses") == "" {
			return errors.New("Codex and tool loop detection require a responses upstream")
		}
		host, _, err := net.SplitHostPort(c.Listen)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return errors.New("listen must use a loopback IP and port")
		}
		if (c.Upstream == "") == (len(c.Routes) == 0) {
			return errors.New("configure either upstream (Chat Completions) or upstreams")
		}
		for _, route := range []string{"chat", "responses", "messages"} {
			if endpoint := c.endpoint(route); endpoint != "" {
				if err := validateEndpoint(endpoint); err != nil {
					return err
				}
			}
		}
		for route, endpoint := range c.Routes {
			if endpoint == "" || (route != "chat" && route != "responses" && route != "messages") {
				return fmt.Errorf("invalid upstream route %q", route)
			}
		}
		if c.MaxInFlight == 0 {
			c.MaxInFlight = 4
		}
		if c.MaxInFlight < 1 || c.MaxInFlight > 64 || len(c.Models) == 0 {
			return errors.New("gateway requires a model price table and max_in_flight between 1 and 64")
		}
		for model, price := range c.Models {
			if !validID(model) || price.InputRate < 0 || price.InputRate > maxRate || price.OutputRate < 0 || price.OutputRate > maxRate ||
				price.InputBound <= 0 || price.InputBound > maxTokens || price.OutputBound <= 0 || price.OutputBound > maxTokens ||
				(price.InputRate == 0 && price.OutputRate == 0) || !validRate(price.CachedRead) || !validRate(price.CacheWrite) ||
				(price.ReportedModel != "" && !validID(price.ReportedModel)) {
				return fmt.Errorf("invalid pricing or token bounds for model %q", model)
			}
		}
	case "guard":
		if !validID(c.Target) || c.ControlSocket == "" {
			return errors.New("guard requires a configured target and control_socket")
		}
		if c.ControlVersion != 0 && c.ControlVersion != 1 && c.ControlVersion != 2 || c.Freeze && c.ControlVersion != 2 {
			return errors.New("freeze requires control protocol v2")
		}
	case "observe", "status", "attempts", "reconcile", "incidents", "resume", "doctor", "replay", "clear-halt", "resume-runtime":
	default:
		return fmt.Errorf("unknown wallet mode %q", mode)
	}
	return nil
}

func validID(s string) bool {
	return len(s) > 0 && len(s) <= 128 && strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) == -1
}

func validSegment(s string) bool {
	return validID(s) && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) < 0
}

func (c Config) endpoint(route string) string {
	if route == "chat" && c.Upstream != "" {
		return c.Upstream
	}
	return c.Routes[route]
}

func validateEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path == "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return errors.New("upstream must be a fixed HTTPS endpoint, or HTTP on a loopback IP")
	}
	return nil
}

func validRate(rate *int64) bool { return rate == nil || *rate >= 0 && *rate <= maxRate }

func (p Price) reserveCost(output int64) int64 {
	rate := p.InputRate
	if p.CachedRead != nil {
		rate = max(rate, *p.CachedRead)
	}
	if p.CacheWrite != nil {
		rate = max(rate, *p.CacheWrite)
	}
	return rounded(p.InputBound*rate) + rounded(output*p.OutputRate)
}

func rounded(value int64) int64 { return (value + 999_999) / 1_000_000 }
