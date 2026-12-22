package wallet

import (
	"errors"
	"time"
)

// Incremental reservations trade a strict up-front bound for smaller durable
// tranches. They require runtime metering and apply only to streaming requests.
type ReservationOptions struct {
	Mode               string `yaml:"mode" json:"mode"`
	InitialTokens      int64  `yaml:"initial_output_tokens" json:"initial_output_tokens"`
	StepTokens         int64  `yaml:"step_output_tokens" json:"step_output_tokens"`
	CancellationMargin int64  `yaml:"cancellation_margin_micros" json:"cancellation_margin_micros"`
	RetainBound        bool   `yaml:"retain_bound_on_cancel" json:"retain_bound_on_cancel"`
	MaxUnknownAttempts int64  `yaml:"max_unknown_attempts" json:"max_unknown_attempts"`
	MaxUnknownMicros   int64  `yaml:"max_unknown_micros" json:"max_unknown_micros"`
	BlockUncovered     bool   `yaml:"block_uncovered" json:"block_uncovered"`
}

func (c *ReservationOptions) validate() error {
	if c.Mode == "" {
		c.Mode = "full"
	}
	if c.InitialTokens == 0 {
		c.InitialTokens = 256
	}
	if c.StepTokens == 0 {
		c.StepTokens = 256
	}
	if (c.Mode != "full" && c.Mode != "incremental") || c.InitialTokens < 1 || c.InitialTokens > maxTokens || c.StepTokens < 1 || c.StepTokens > maxTokens {
		return errors.New("invalid reservation configuration")
	}
	if c.CancellationMargin < 0 || c.CancellationMargin > maxRate ||
		c.MaxUnknownAttempts < 0 || c.MaxUnknownAttempts > maxTokens ||
		c.MaxUnknownMicros < 0 || c.MaxUnknownMicros > maxRate {
		return errors.New("invalid cancellation margin or unknown liability limits")
	}
	return nil
}

type RecoveryConfig struct {
	Automatic         bool   `yaml:"automatic"`
	IncidentAttempts  int    `yaml:"max_attempts_per_incident"`
	TaskAttempts      int    `yaml:"max_attempts_per_task"`
	TaskCost          int64  `yaml:"max_recovery_cost_micros"`
	TaskTokens        int64  `yaml:"max_recovery_tokens"`
	Cooldown          string `yaml:"cooldown"`
	cooldown          time.Duration
	AdminTokenEnv     string `yaml:"admin_token_env"`
	ProbeTimeout      string `yaml:"probe_timeout"`
	ProbeOutputTokens int64  `yaml:"probe_output_tokens"`
	ProbeCostMicros   int64  `yaml:"probe_cost_micros"`
	timeout           time.Duration
}

func (c *RecoveryConfig) validate() error {
	if c.Cooldown == "" {
		c.Cooldown = "5s"
	}
	var cooldownErr error
	c.cooldown, cooldownErr = time.ParseDuration(c.Cooldown)
	if cooldownErr != nil || c.cooldown < 0 || c.cooldown > time.Hour {
		return errors.New("invalid recovery cooldown")
	}
	if c.ProbeTimeout == "" {
		c.ProbeTimeout = "30s"
	}
	if c.ProbeOutputTokens == 0 {
		c.ProbeOutputTokens = 128
	}
	if c.ProbeCostMicros == 0 {
		c.ProbeCostMicros = 50000
	}
	var err error
	c.timeout, err = time.ParseDuration(c.ProbeTimeout)
	if err != nil || c.timeout <= 0 || c.timeout > 5*time.Minute || c.ProbeOutputTokens < 1 || c.ProbeOutputTokens > 8192 || c.ProbeCostMicros < 1 || c.ProbeCostMicros > maxRate {
		return errors.New("invalid recovery probe limits")
	}
	return nil
}

type PluginConfig struct {
	Enabled  bool `yaml:"enabled"`
	Capacity int  `yaml:"event_capacity"`
}

func (c *PluginConfig) validate() error {
	if c.Capacity == 0 {
		c.Capacity = 128
	}
	if c.Capacity < 8 || c.Capacity > 1024 {
		return errors.New("plugin event_capacity must be between 8 and 1024")
	}
	return nil
}
