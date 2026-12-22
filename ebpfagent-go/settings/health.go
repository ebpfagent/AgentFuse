package settings

import (
	"fmt"
	"time"
)

// Zero numeric override fields inherit the defaults. Safety rules require an
// explicit per-rule opt-in to skipping, even with a global breaker enabled.
type DetectorPolicy struct {
	Enabled  *bool         `yaml:"enabled"`
	Timeout  time.Duration `yaml:"timeout"`
	Failures int           `yaml:"failures"`
	Cooldown time.Duration `yaml:"cooldown"`
	Probes   int           `yaml:"probes"`
}
type HealthConfig struct {
	Enabled   bool                      `yaml:"enabled"`
	Timeout   time.Duration             `yaml:"call_timeout"`
	Failures  int                       `yaml:"failures"`
	Cooldown  time.Duration             `yaml:"cooldown"`
	Probes    int                       `yaml:"probes"`
	Overrides map[string]DetectorPolicy `yaml:"detectors"`
}

func (c HealthConfig) Policy(id string, safety bool) (DetectorPolicy, bool) {
	p := c.Overrides[id]
	enabled := c.Enabled && !safety
	if p.Enabled != nil {
		enabled = *p.Enabled
	}
	if p.Timeout == 0 {
		p.Timeout = c.Timeout
	}
	if p.Failures == 0 {
		p.Failures = c.Failures
	}
	if p.Cooldown == 0 {
		p.Cooldown = c.Cooldown
	}
	if p.Probes == 0 {
		p.Probes = c.Probes
	}
	return p, enabled
}
func (c HealthConfig) validate() error {
	if len(c.Overrides) > 128 {
		return fmt.Errorf("too many detector policies")
	}
	valid := func(p DetectorPolicy) bool {
		return p.Timeout > 0 && p.Timeout <= time.Hour && p.Cooldown > 0 && p.Cooldown <= 24*time.Hour && p.Failures > 0 && p.Failures <= 1000000 && p.Probes > 0 && p.Probes <= 32
	}
	if !valid(DetectorPolicy{Timeout: c.Timeout, Cooldown: c.Cooldown, Failures: c.Failures, Probes: c.Probes}) {
		return fmt.Errorf("invalid detector health defaults")
	}
	for id := range c.Overrides {
		p, _ := c.Policy(id, false)
		if id == "" || len(id) > 128 || !valid(p) {
			return fmt.Errorf("invalid detector policy %q", id)
		}
	}
	return nil
}
