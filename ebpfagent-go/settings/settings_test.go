package settings

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPipelineConfig(t *testing.T) {
	cfg, err := LoadConfig("../config/config.yml")
	if err != nil || cfg.Pipeline.Timeout != 5*time.Second {
		t.Fatal(cfg, err)
	}
	path := filepath.Join(t.TempDir(), "cfg")
	for i, v := range []string{"detect: {max_api_calls: 7, max_same_prompt: 9}", "detect: {logic_window: -1s}", "pipeline: {workers: -1}", "pipeline: {queue_size: 256, max_event_bytes: 1048576}", "pipeline: {log_format: bad}", "pipeline: {alert_recovery: 1s}", "detect: {cycle_repeats: 9}"} {
		if err := os.WriteFile(path, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := LoadConfig(path)
		if i == 0 {
			if err != nil || c.Detect.MaxAPICalls != 7 || c.Detect.MaxSamePrompt != 9 || c.Pipeline.Workers != 4 {
				t.Fatal(c, err)
			}
		} else if err == nil {
			t.Fatal(v)
		}
	}
}

func TestThresholdMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfg")
	if err := os.WriteFile(path, []byte("detect: {max_api_calls: 1, max_connections: 0, max_consecutive_operations: 8, operation_burst_threshold: 12}"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil || cfg.Detect.MaxAPICalls != 0 || cfg.Detect.MaxSamePrompt != 8 || cfg.Detect.MaxTotalLoops != 12 || cfg.Detect.CycleRepeats != 3 {
		t.Fatal(cfg, err)
	}
}

func TestPolicies(t *testing.T) {
	f := filepath.Join(t.TempDir(), "cfg.yml")
	for _, s := range []string{"reserved_percent: 101", "reserved_percent: -1", "health: {probes: 0}", "health: {call_timeout: -1s}", "health: {detectors: {system: {cooldown: -2s}}}"} {
		if err := os.WriteFile(f, []byte("pipeline: {"+s+"}"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(f); err == nil {
			t.Fatal(s)
		}
	}
	if err := os.WriteFile(f, []byte("pipeline: {reserved_percent: 0, health: {detectors: {network: {failures: 2, timeout: 3ms, enabled: false}}}}"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(f)
	if err != nil {
		t.Fatal(err)
	}
	p, enabled := cfg.Pipeline.Health.Policy("network", false)
	if enabled || p.Failures != 2 || p.Timeout != 3*time.Millisecond || p.Cooldown <= 0 || cfg.Pipeline.ReservedPercent != 0 {
		t.Fatal(p, enabled)
	}
}

func TestProtocolOptions(t *testing.T) {
	f := filepath.Join(t.TempDir(), "local.yml")
	for _, s := range []string{"protocol: v3", "max_tombstones: -1", "max_streams: 0", "tombstone_ttl: 0s"} {
		if err := os.WriteFile(f, []byte("pipeline: {"+s+"}"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(f); err == nil {
			t.Fatal(s)
		}
	}
	if err := os.WriteFile(f, []byte("pipeline: {workers: 2}"), 0600); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadConfig(f); err != nil || c.Pipeline.Protocol != "legacy" {
		t.Fatal(err, c)
	}
	if c, err := LoadConfig("../config/config.yml"); err != nil || c.Pipeline.Protocol != "jsonl_v2" {
		t.Fatal(err, c)
	}
}
