package settings

import (
	"fmt"
	"os"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"gopkg.in/yaml.v3"
)

type Config struct {
	TaskBindings []model.TaskBinding `yaml:"task_bindings"`
	Redis        RedisConfig         `yaml:"redis"`
	Agent        AgentConfig         `yaml:"agent"`
	Detect       DetectConfig        `yaml:"detect"`
	Allow        AllowConfig         `yaml:"allow"`
	Pipeline     PipelineConfig      `yaml:"pipeline"`
}

type PipelineConfig struct {
	Protocol        string        `yaml:"protocol"`
	TombstoneTTL    time.Duration `yaml:"tombstone_ttl"`
	MaxTombstones   int           `yaml:"max_tombstones"`
	MaxStreams      int           `yaml:"max_streams"`
	Health          HealthConfig  `yaml:"health"`
	ReservedPercent int           `yaml:"reserved_percent"`
	Timeout         time.Duration `yaml:"detector_timeout"`
	LogFormat       string        `yaml:"log_format"`
	LogQueue        int           `yaml:"log_queue"`
	AlertStates     int           `yaml:"alert_states"`
	Cooldown        time.Duration `yaml:"alert_cooldown"`
	Recovery        time.Duration `yaml:"alert_recovery"`
	Workers         int           `yaml:"workers"`
	QueueSize       int           `yaml:"queue_size"`
	MaxEventBytes   int           `yaml:"max_event_bytes"`
	PromptContext   bool          `yaml:"prompt_context"`
}

// 连接参数
type RedisConfig struct {
	Addr   string `yaml:"addr"`
	Passwd string `yaml:"passwd"`
	DB     int    `yaml:"db"`
}

// 本地agent
type AgentConfig struct {
	ID             string `yaml:"id"`
	CleanupMinutes int    `yaml:"cleanup_minutes"`
}

type DetectConfig struct {
	CycleRepeats   int    `yaml:"cycle_repeats"`
	MaxAPICalls    int    `yaml:"max_api_calls"`
	MaxIOCounts    int    `yaml:"max_io_counts"`
	MaxTotalIO     int    `yaml:"max_total_io"`
	MaxSamePrompt  int    `yaml:"max_same_prompt"`
	MaxTotalLoops  int    `yaml:"max_total_loops"`
	ResourceWindow string `yaml:"resource_window"`
	LogicWindow    string `yaml:"logic_window"`
}

// Accept legacy names, including explicit zero values. New names take
// precedence when both appear during a configuration migration.
func (d *DetectConfig) UnmarshalYAML(node *yaml.Node) error {
	type legacy DetectConfig
	v := struct {
		Base        legacy `yaml:",inline"`
		Connections *int   `yaml:"max_connections"`
		Consecutive *int   `yaml:"max_consecutive_operations"`
		Burst       *int   `yaml:"operation_burst_threshold"`
	}{Base: legacy(*d)}
	if err := node.Decode(&v); err != nil {
		return err
	}
	*d = DetectConfig(v.Base)
	if v.Connections != nil {
		d.MaxAPICalls = *v.Connections
	}
	if v.Consecutive != nil {
		d.MaxSamePrompt = *v.Consecutive
	}
	if v.Burst != nil {
		d.MaxTotalLoops = *v.Burst
	}
	return nil
}

// 白名单配置，减少误报
type AllowConfig struct {
	ShellProcesses      []string `yaml:"shell_processes"`
	Debuggers           []string `yaml:"debuggers"`
	PackageManagers     []string `yaml:"package_managers"`
	Workspace           string   `yaml:"workspace"`
	TempDirs            []string `yaml:"temp_dirs"`
	AllowedDeleters     []string `yaml:"allowed_deleters"`
	MinAlertSeverity    string   `yaml:"min_alert_severity"`
	SilenceThresholdSec int      `yaml:"silence_threshold_sec"`
	MaxDeviations       int      `yaml:"max_deviations"`
}

// 读取并解析YAML配置文件
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置失败: %w", err)
	}
	cfg := Config{
		Agent:    AgentConfig{CleanupMinutes: 15},
		Detect:   DetectConfig{CycleRepeats: 3, MaxAPICalls: 100, MaxSamePrompt: 5, MaxTotalLoops: 100, MaxIOCounts: 50, MaxTotalIO: 100, ResourceWindow: "10s", LogicWindow: "10s"},
		Pipeline: PipelineConfig{Protocol: "legacy", TombstoneTTL: 30 * time.Second, MaxTombstones: 4096, MaxStreams: 4096, Health: HealthConfig{Enabled: true, Timeout: 100 * time.Millisecond, Failures: 5, Cooldown: 10 * time.Second, Probes: 1}, ReservedPercent: 25, Timeout: 5 * time.Second, LogFormat: "text", LogQueue: 128, AlertStates: 4096, Cooldown: 10 * time.Second, Recovery: 30 * time.Second},
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("解析配置失败: %w", err)
	}
	// 默认值
	if cfg.Allow.Workspace == "" {
		cfg.Allow.Workspace = "/home/ebpfagent/workspace"
	}
	if cfg.Allow.MinAlertSeverity == "" {
		cfg.Allow.MinAlertSeverity = "low"
	}
	if cfg.Allow.SilenceThresholdSec == 0 {
		cfg.Allow.SilenceThresholdSec = 30
	}
	if cfg.Allow.MaxDeviations == 0 {
		cfg.Allow.MaxDeviations = 3
	}
	if cfg.Pipeline.Workers == 0 {
		cfg.Pipeline.Workers = 4
	}
	if cfg.Pipeline.QueueSize == 0 {
		cfg.Pipeline.QueueSize = 32
	}
	if cfg.Pipeline.MaxEventBytes == 0 {
		cfg.Pipeline.MaxEventBytes = 256 << 10
	}
	p := cfg.Pipeline
	if (p.Protocol != "jsonl_v2" && p.Protocol != "legacy") || p.TombstoneTTL < time.Millisecond || p.TombstoneTTL > 24*time.Hour || p.MaxTombstones < 1 || p.MaxTombstones > 65536 || p.MaxStreams < 1 || p.MaxStreams > 65536 {
		return nil, fmt.Errorf("invalid pipeline protocol or lifecycle limits")
	}
	if err := p.Health.validate(); err != nil {
		return nil, err
	}
	for _, list := range [][]string{cfg.Allow.ShellProcesses, cfg.Allow.Debuggers, cfg.Allow.PackageManagers, cfg.Allow.TempDirs, cfg.Allow.AllowedDeleters, {cfg.Allow.Workspace}} {
		if len(list) > 1024 {
			return nil, fmt.Errorf("allowlist exceeds 1024 entries")
		}
		for _, v := range list {
			if len(v) > 4096 {
				return nil, fmt.Errorf("allowlist entry exceeds 4096 bytes")
			}
		}
	}
	if p.Timeout <= 0 || p.Timeout > time.Hour || p.LogQueue < 1 || p.LogQueue > 4096 || p.AlertStates < 1 || p.AlertStates > 65536 ||
		p.Cooldown < time.Millisecond || p.Recovery < p.Cooldown || (p.LogFormat != "text" && p.LogFormat != "json") {
		return nil, fmt.Errorf("invalid detector timeout or alert output settings")
	}
	d := cfg.Detect
	if d.CycleRepeats < 2 || d.CycleRepeats > 8 || min(d.MaxAPICalls, d.MaxSamePrompt, d.MaxTotalLoops, d.MaxIOCounts, d.MaxTotalIO) < 0 {
		return nil, fmt.Errorf("invalid detection threshold")
	}
	for _, window := range []string{d.ResourceWindow, d.LogicWindow} {
		if dur, err := time.ParseDuration(window); err != nil || dur <= 0 {
			return nil, fmt.Errorf("invalid detection window %q", window)
		}
	}
	if cfg.Agent.CleanupMinutes < 1 || cfg.Agent.CleanupMinutes > 525600 || cfg.Allow.SilenceThresholdSec < 1 || cfg.Allow.SilenceThresholdSec > 31536000 || cfg.Allow.MaxDeviations < 1 {
		return nil, fmt.Errorf("invalid activity settings")
	}
	switch cfg.Allow.MinAlertSeverity {
	case "info", "low", "medium", "high", "critical":
	default:
		return nil, fmt.Errorf("invalid alert severity")
	}
	if p.ReservedPercent < 0 || p.ReservedPercent > 100 || p.Workers < 1 || p.Workers > 32 || p.QueueSize < 1 || p.QueueSize > 256 ||
		p.MaxEventBytes < 1024 || p.MaxEventBytes > 1<<20 || p.QueueSize*p.MaxEventBytes > 32<<20 {
		return nil, fmt.Errorf("invalid pipeline workers, queue size or frame size")
	}
	if _, err := model.NewTaskBindings(cfg.TaskBindings); err != nil {
		return nil, err
	}
	return &cfg, nil
}
