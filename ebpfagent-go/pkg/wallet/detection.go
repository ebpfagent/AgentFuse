package wallet

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

type DetectionConfig struct {
	ToolLoopRepeats      int   `yaml:"tool_loop_repeats"`
	PauseFailedLoop      bool  `yaml:"pause_failed_tool_loop"`
	WindowSeconds        int   `yaml:"window_seconds"`
	BurnMicros           int64 `yaml:"burn_micros"`
	RetryFailures        int   `yaml:"retry_failures"`
	RepeatRequests       int   `yaml:"repeat_requests"`
	ContextGrowthPercent int   `yaml:"context_growth_percent"`
	MaxRequests          int   `yaml:"max_requests_per_window"`
}

func (c *DetectionConfig) validate() error {
	if c.ToolLoopRepeats != 0 && (c.ToolLoopRepeats < 3 || c.ToolLoopRepeats > maxToolRepeats) || c.PauseFailedLoop && c.ToolLoopRepeats == 0 {
		return errors.New("tool_loop_repeats must be 3–8 when enabled and is required for pause_failed_tool_loop")
	}
	if c.WindowSeconds == 0 {
		c.WindowSeconds = 60
	}
	if c.WindowSeconds < 5 || c.WindowSeconds > 3600 || c.BurnMicros < 0 ||
		c.RetryFailures < 0 || c.RepeatRequests < 0 || c.ContextGrowthPercent < 0 ||
		c.ContextGrowthPercent > 1000 || c.MaxRequests < 0 || c.MaxRequests > 65536 {
		return errors.New("invalid wallet detection thresholds or window")
	}
	return nil
}

type Finding struct {
	Session   string    `json:"session,omitempty"`
	Code      string    `json:"reason_code"`
	Value     int64     `json:"value"`
	Threshold int64     `json:"threshold"`
	At        time.Time `json:"at"`
}

type sample struct {
	at          time.Time
	fingerprint [32]byte
	retryable   bool
	cost        int64
	input       int64
}

type detector struct {
	mu     sync.Mutex
	cfg    DetectionConfig
	key    [32]byte
	scopes map[string]*observations
}

type observations struct {
	samples []sample
	next    int
	starts  []int64
	start   int
	last    time.Time
	seen    map[string]Finding
}

func newDetector(cfg DetectionConfig) *detector {
	d := &detector{cfg: cfg, scopes: make(map[string]*observations)}
	rand.Read(d.key[:])
	return d
}

func (d *detector) fingerprint(body []byte) [32]byte {
	h := hmac.New(sha256.New, d.key[:])
	h.Write(body)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func (d *detector) window() time.Duration { return time.Duration(d.cfg.WindowSeconds) * time.Second }

func (d *detector) forSession(id string) *observations {
	o := d.scopes[id]
	if o == nil {
		o = &observations{seen: make(map[string]Finding)}
		d.scopes[id] = o
	}
	return o
}

func (d *detector) canStart(session string, at time.Time) bool {
	if d.cfg.MaxRequests == 0 {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	o := d.forSession(session)
	at = o.advance(at)
	if len(o.starts) < d.cfg.MaxRequests {
		o.starts = append(o.starts, at.UnixNano())
		return true
	}
	if at.UnixNano()-o.starts[o.start] < int64(d.window()) {
		return false
	}
	o.starts[o.start] = at.UnixNano()
	o.start = (o.start + 1) % len(o.starts)
	return true
}

// Serialize timestamps as well as writes when concurrent responses finish out of order.
func (o *observations) advance(at time.Time) time.Time {
	if at.After(o.last) {
		o.last = at
	}
	return o.last
}

const historyLimit = 1024

func (d *detector) record(session string, s sample) {
	d.mu.Lock()
	defer d.mu.Unlock()
	o := d.forSession(session)
	s.at = o.advance(s.at)
	var failures, repeats, samples, sumInput, burn int64
	for _, old := range o.samples {
		if s.at.Sub(old.at) >= d.window() {
			continue
		}
		if old.retryable && old.fingerprint == s.fingerprint {
			failures++
		}
		if old.fingerprint == s.fingerprint {
			repeats++
		}
		if old.input > 0 {
			samples++
			sumInput += old.input
		}
		burn = saturatedAdd(burn, old.cost)
	}
	if s.retryable {
		failures++
	}
	repeats++
	burn = saturatedAdd(burn, s.cost)
	emit := func(code string, value, threshold int64) {
		if threshold > 0 && value >= threshold {
			f, exists := o.seen[code]
			if !exists || s.at.Sub(f.At) >= d.window() {
				o.seen[code] = Finding{Session: session, Code: code, Value: value, Threshold: threshold, At: s.at}
			}
		}
	}
	if s.retryable {
		emit("retry_storm", failures, int64(d.cfg.RetryFailures))
	}
	emit("repeated_request", repeats, int64(d.cfg.RepeatRequests))
	emit("burn_rate", burn, d.cfg.BurnMicros)
	if samples >= 3 && s.input > 0 {
		emit("context_growth", s.input*100*samples/sumInput, growthThreshold(d.cfg.ContextGrowthPercent))
	}
	if len(o.samples) < historyLimit {
		o.samples = append(o.samples, s)
		return
	}
	if lost := o.samples[o.next].at; s.at.Sub(lost) < d.window() {
		// This lower bound remains incomplete until the newest lost sample expires.
		o.seen["history_incomplete"] = Finding{session, "history_incomplete", historyLimit + 1, historyLimit, lost}
	}
	o.samples[o.next] = s
	o.next = (o.next + 1) % historyLimit
}

func growthThreshold(percent int) int64 {
	if percent == 0 {
		return 0
	}
	return int64(100 + percent)
}

func (d *detector) findings(at time.Time) []Finding {
	d.mu.Lock()
	defer d.mu.Unlock()
	result := make([]Finding, 0)
	for id, o := range d.scopes {
		for code, f := range o.seen {
			if at.Sub(f.At) < d.window() {
				result = append(result, f)
			} else {
				delete(o.seen, code)
			}
		}
		if len(o.seen) == 0 && at.Sub(o.last) >= d.window() {
			delete(d.scopes, id)
		}
	}
	return result
}
