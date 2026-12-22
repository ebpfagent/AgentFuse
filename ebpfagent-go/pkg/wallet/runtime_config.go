package wallet

import (
	"errors"
	"math"
	"time"
)

// Pointers distinguish an omitted setting from an explicit invalid zero or false.
type RuntimeOptions struct {
	TrendWindow        *string  `yaml:"trend_window"`
	BurnRate           *int64   `yaml:"max_burn_micros_per_second"`
	RepeatThreshold    *int     `yaml:"repeat_threshold"`
	RepeatBlockBytes   *int     `yaml:"repeat_block_bytes"`
	RepeatWindowBlocks *int     `yaml:"repeat_window_blocks"`
	Enabled            *bool    `yaml:"enabled"`
	Cost               *int64   `yaml:"per_request_cost_limit_micros"`
	OutputTokens       *int64   `yaml:"max_output_tokens"`
	Duration           *string  `yaml:"max_stream_duration"`
	Idle               *string  `yaml:"read_idle_timeout"`
	StreamBytes        *int64   `yaml:"max_stream_bytes"`
	EventBytes         *int     `yaml:"max_sse_event_bytes"`
	BytesPerToken      *float64 `yaml:"bytes_per_token"`
	Multiplier         *float64 `yaml:"safety_multiplier"`
	Action             *string  `yaml:"on_limit"`
}

type RuntimeLimits struct {
	TrendWindow        string `json:"trend_window"`
	BurnRate           int64  `json:"max_burn_micros_per_second"`
	RepeatThreshold    int    `json:"repeat_threshold"`
	RepeatBlockBytes   int    `json:"repeat_block_bytes"`
	RepeatWindowBlocks int    `json:"repeat_window_blocks"`
	trendWindow        time.Duration
	Enabled            bool    `json:"enabled"`
	Cost               int64   `json:"per_request_cost_limit_micros"`
	OutputTokens       int64   `json:"max_output_tokens"`
	Duration           string  `json:"max_stream_duration"`
	Idle               string  `json:"read_idle_timeout"`
	StreamBytes        int64   `json:"max_stream_bytes"`
	EventBytes         int     `json:"max_sse_event_bytes"`
	BytesPerToken      float64 `json:"bytes_per_token"`
	Multiplier         float64 `json:"safety_multiplier"`
	Action             string  `json:"on_limit"`
	duration           time.Duration
	idle               time.Duration
}

func runtimeLimits(base, override *RuntimeOptions) (RuntimeLimits, error) {
	l := RuntimeLimits{TrendWindow: "10s", BurnRate: 20000, RepeatThreshold: 8, RepeatBlockBytes: 128, RepeatWindowBlocks: 64, Enabled: true, Cost: 100000, OutputTokens: 8192, Duration: "180s", Idle: "30s",
		StreamBytes: 8 << 20, EventBytes: 256 << 10, BytesPerToken: 3, Multiplier: 1.5, Action: "session"}
	for _, options := range []*RuntimeOptions{base, override} {
		if options == nil {
			continue
		}
		if options.TrendWindow != nil {
			l.TrendWindow = *options.TrendWindow
		}
		if options.BurnRate != nil {
			l.BurnRate = *options.BurnRate
		}
		if options.RepeatThreshold != nil {
			l.RepeatThreshold = *options.RepeatThreshold
		}
		if options.RepeatBlockBytes != nil {
			l.RepeatBlockBytes = *options.RepeatBlockBytes
		}
		if options.RepeatWindowBlocks != nil {
			l.RepeatWindowBlocks = *options.RepeatWindowBlocks
		}
		if options.Enabled != nil {
			l.Enabled = *options.Enabled
		}
		if options.Cost != nil {
			l.Cost = *options.Cost
		}
		if options.OutputTokens != nil {
			l.OutputTokens = *options.OutputTokens
		}
		if options.Duration != nil {
			l.Duration = *options.Duration
		}
		if options.Idle != nil {
			l.Idle = *options.Idle
		}
		if options.StreamBytes != nil {
			l.StreamBytes = *options.StreamBytes
		}
		if options.EventBytes != nil {
			l.EventBytes = *options.EventBytes
		}
		if options.BytesPerToken != nil {
			l.BytesPerToken = *options.BytesPerToken
		}
		if options.Multiplier != nil {
			l.Multiplier = *options.Multiplier
		}
		if options.Action != nil {
			l.Action = *options.Action
		}
	}
	var err error
	l.duration, err = time.ParseDuration(l.Duration)
	if err != nil {
		return l, err
	}
	l.idle, err = time.ParseDuration(l.Idle)
	if err != nil {
		return l, err
	}
	l.trendWindow, err = time.ParseDuration(l.TrendWindow)
	if err != nil || l.trendWindow < time.Second || l.trendWindow > time.Hour || l.BurnRate < 0 || l.BurnRate > maxRate || l.RepeatBlockBytes < 32 || l.RepeatBlockBytes > 4096 || l.RepeatWindowBlocks < 2 || l.RepeatWindowBlocks > 256 || l.RepeatThreshold < 0 || l.RepeatThreshold == 1 || l.RepeatThreshold > l.RepeatWindowBlocks {
		return l, errors.New("invalid realtime trend or repeat limits")
	}
	if l.Cost <= 0 || l.OutputTokens <= 0 || l.OutputTokens > maxTokens ||
		l.duration <= 0 || l.duration > 24*time.Hour || l.idle <= 0 || l.idle > 24*time.Hour ||
		l.StreamBytes <= 0 || l.StreamBytes > 64<<20 || l.EventBytes < 128 || l.EventBytes > maxBody ||
		math.IsNaN(l.BytesPerToken) || math.IsInf(l.BytesPerToken, 0) || l.BytesPerToken < 1 || l.BytesPerToken > 16 ||
		math.IsNaN(l.Multiplier) || math.IsInf(l.Multiplier, 0) || l.Multiplier < 1 || l.Multiplier > 4 ||
		(l.Action != "request" && l.Action != "session" && l.Action != "project") {
		return l, errors.New("invalid runtime_protection limits")
	}
	return l, nil
}

func (l RuntimeLimits) estimate(n int64) int64 {
	return int64(math.Ceil(float64(n) / l.BytesPerToken * l.Multiplier))
}
