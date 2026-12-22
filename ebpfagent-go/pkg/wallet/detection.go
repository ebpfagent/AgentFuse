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
	WindowSeconds        int   `yaml:"window_seconds"`
	BurnMicros           int64 `yaml:"burn_micros"`
	RetryFailures        int   `yaml:"retry_failures"`
	RepeatRequests       int   `yaml:"repeat_requests"`
	ContextGrowthPercent int   `yaml:"context_growth_percent"`
	MaxRequests          int   `yaml:"max_requests_per_window"`
}

func (c *DetectionConfig) validate() error {
	if c.WindowSeconds == 0 {
		c.WindowSeconds = 60
	}
	if c.WindowSeconds < 5 || c.WindowSeconds > 3600 || c.BurnMicros < 0 ||
		c.RetryFailures < 0 || c.RepeatRequests < 0 || c.ContextGrowthPercent < 0 ||
		c.ContextGrowthPercent > 1000 || c.MaxRequests < 0 {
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
	samples     [64]sample
	next, size  int
	requests    int
	windowStart time.Time
	seen        map[string]Finding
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
	if o.windowStart.IsZero() || at.Sub(o.windowStart) >= d.window() {
		o.windowStart, o.requests = at, 0
	}
	if o.requests >= d.cfg.MaxRequests {
		return false
	}
	o.requests++
	return true
}

func (d *detector) record(session string, s sample) {
	d.mu.Lock()
	defer d.mu.Unlock()
	o := d.forSession(session)
	var failures, repeats, samples, sumInput, burn int64
	for i := range o.size {
		old := o.samples[i]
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
		burn += old.cost
	}
	if s.retryable {
		failures++
	}
	repeats++
	burn += s.cost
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
	o.samples[o.next] = s
	o.next = (o.next + 1) % len(o.samples)
	o.size = min(o.size+1, len(o.samples))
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
	for _, o := range d.scopes {
		for _, f := range o.seen {
			if at.Sub(f.At) < d.window() {
				result = append(result, f)
			}
		}
	}
	return result
}
