// Package alert serializes redacted results through one bounded output queue.
package alert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

type Options struct {
	Writer               io.Writer
	JSON                 bool
	QueueSize, MaxStates int
	Cooldown, Recovery   time.Duration
}

type ConsolePrinter struct {
	// Owned by run. Reverse links keep exit proportional to this process's alerts.
	bySubject                              map[model.Subject]map[key]struct{}
	opts                                   Options
	input                                  chan record
	done                                   chan struct{}
	gate                                   sync.RWMutex
	closed                                 bool
	failures, aborted, evicted, suppressed atomic.Uint64
}

type key struct {
	task        string
	binding     model.TaskStatus
	subject     model.Subject
	rule        string
	target      uint64
	status      solution.EvidenceStatus
	measurement solution.Measurement
	reasons     string
}

type record struct {
	exit    bool
	meta    *model.Metadata
	comm    string
	key     key
	result  solution.DetectionResult
	syscall string
	count   uint64
}

type state struct {
	last    record
	sent    time.Time
	repeats uint64
	highest solution.Severity
}

func NewConsolePrinter() *ConsolePrinter { return New(Options{}) }
func New(o Options) *ConsolePrinter {
	if o.Writer == nil {
		o.Writer = os.Stdout
	}
	if o.QueueSize <= 0 {
		o.QueueSize = 128
	}
	if o.MaxStates <= 0 {
		o.MaxStates = 4096
	}
	if o.Cooldown <= 0 {
		o.Cooldown = 10 * time.Second
	}
	if o.Recovery <= 0 {
		o.Recovery = 30 * time.Second
	}
	p := &ConsolePrinter{opts: o, input: make(chan record, o.QueueSize), done: make(chan struct{})}
	go p.run()
	return p
}

type Stats struct {
	Failures, Aborted, Evicted, Suppressed uint64
	Queued                                 int
}

func (p *ConsolePrinter) Stats() Stats {
	return Stats{p.failures.Load(), p.aborted.Load(), p.evicted.Load(), p.suppressed.Load(), len(p.input)}
}

// Legacy free-form reasons can contain paths, credentials or prompt text.
func (p *ConsolePrinter) Print(ctx context.Context, e *model.AggregatedEvent, _ string, sev solution.Severity, c solution.AlertType) {
	p.PrintResult(ctx, e, solution.DetectionResult{RuleID: "legacy." + c.String(), Category: c, Severity: sev, Message: "旧接口告警，原始描述已隐藏"})
}

// Rule messages and evidence kinds must be constant, non-sensitive labels.
// Never retain the input event, raw error, TLS fragment, path or destination.
func (p *ConsolePrinter) PrintResult(ctx context.Context, e *model.AggregatedEvent, r solution.DetectionResult) {
	if r.DetectedAt.IsZero() {
		r.DetectedAt = time.Now()
	}
	r.Cause = nil
	r.NormalizeEvidence()
	r.Reasons = slices.Clone(r.Reasons)
	r.Evidence = slices.Clone(r.Evidence)
	var reasons string
	for _, reason := range r.Reasons {
		reasons += string(reason) + "|"
	}
	v := record{key: key{subject: e.Subject(), rule: r.RuleID, target: r.Target, status: r.Status, measurement: r.Measurement, reasons: reasons}, result: r, syscall: e.SyscallName(), count: e.Count, meta: e.V2}
	if e.V2 != nil {
		v.comm = e.Comm
		v.key.task, v.key.binding = e.V2.TaskID, e.V2.TaskStatus
	}
	_ = p.enqueue(ctx, v)
}

// Enqueued after all preceding records for this subject. No callback waits
// for stdout while holding an index lock.
func (p *ConsolePrinter) OnProcessExit(ctx context.Context, k model.Subject) error {
	return p.enqueue(ctx, record{key: key{subject: k}, exit: true})
}
func (p *ConsolePrinter) enqueue(ctx context.Context, v record) error {
	p.gate.RLock()
	defer p.gate.RUnlock()
	if p.closed {
		p.aborted.Add(1)
		return errors.New("alert writer closed")
	}
	select {
	case p.input <- v:
		return nil
	case <-ctx.Done():
		p.aborted.Add(1)
		return ctx.Err()
	}
}

func (p *ConsolePrinter) Close() {
	p.gate.Lock()
	if !p.closed {
		close(p.input)
		p.closed = true
	}
	p.gate.Unlock()
	<-p.done
}

func (p *ConsolePrinter) run() {
	defer close(p.done)
	active := make(map[key]*state)
	p.bySubject = make(map[model.Subject]map[key]struct{})
	defer func() { p.bySubject = nil }()
	tick := time.NewTicker(min(p.opts.Recovery, p.opts.Cooldown, time.Second))
	defer tick.Stop()
	for {
		select {
		case v, ok := <-p.input:
			if !ok {
				for _, s := range active {
					p.flush(s)
				}
				return
			}
			switch {
			case v.exit:
				for k := range p.bySubject[v.key.subject] {
					p.flush(active[k])
					p.remove(active, k)
				}
			case v.meta != nil && v.meta.Kind == model.FuseTriggered:
				p.write(v, "audit", 0)
			default:
				p.accept(active, v)
			}
		case now := <-tick.C:
			if len(p.input) == 0 {
				p.expire(active, now)
			}
		}
	}
}

func (p *ConsolePrinter) flush(s *state) {
	if s.repeats > 0 {
		p.write(s.last, "summary", s.repeats)
		s.repeats = 0
	}
}

func (p *ConsolePrinter) remove(active map[key]*state, k key) {
	delete(active, k)
	keys := p.bySubject[k.subject]
	delete(keys, k)
	if len(keys) == 0 {
		delete(p.bySubject, k.subject)
	}
}

func (p *ConsolePrinter) expire(active map[key]*state, now time.Time) {
	for k, s := range active {
		if now.Sub(s.last.result.DetectedAt) >= p.opts.Recovery {
			p.write(s.last, "quiet", s.repeats)
			p.remove(active, k)
		} else if s.repeats > 0 && now.Sub(s.sent) >= p.opts.Cooldown {
			p.flush(s)
			s.sent = now
		}
	}
}

func (p *ConsolePrinter) accept(active map[key]*state, v record) {
	k, at := v.key, v.result.DetectedAt
	s := active[k]
	if s != nil && at.Sub(s.last.result.DetectedAt) >= p.opts.Recovery {
		p.write(s.last, "quiet", s.repeats)
		p.remove(active, k)
		s = nil
	}
	if s == nil {
		if len(active) >= p.opts.MaxStates {
			for old, prev := range active {
				p.flush(prev)
				p.remove(active, old)
				p.evicted.Add(1)
				break
			}
		}
		if p.bySubject[k.subject] == nil {
			p.bySubject[k.subject] = make(map[key]struct{})
		}
		p.bySubject[k.subject][k] = struct{}{}
		active[k] = &state{last: v, sent: at, highest: v.result.Severity}
		p.write(v, "first", 0)
		return
	}
	s.last = v
	if v.result.Severity > s.highest {
		p.write(v, "upgrade", s.repeats)
		s.highest = v.result.Severity
		s.repeats = 0
		s.sent = at
		return
	}
	s.repeats++
	p.suppressed.Add(1)
	if at.Sub(s.sent) >= p.opts.Cooldown {
		p.flush(s)
		s.sent = at
	}
}

type line struct {
	TaskDigest   string                    `json:"task_digest,omitempty"`
	Binding      model.TaskStatus          `json:"task_binding,omitempty"`
	CgroupID     *uint64                   `json:"cgroup_id,omitempty"`
	Schema       uint32                    `json:"schema_version,omitempty"`
	Identity     string                    `json:"identity_quality"`
	Kind         string                    `json:"kind,omitempty"`
	TGID         uint32                    `json:"tgid,omitempty"`
	TID          uint32                    `json:"tid,omitempty"`
	Comm         string                    `json:"comm,omitempty"`
	Start        *uint64                   `json:"process_start_boottime_ns,omitempty"`
	Kernel       *uint64                   `json:"event_monotonic_ns,omitempty"`
	Sequence     *uint64                   `json:"sequence,omitempty"`
	Stream       string                    `json:"stream_digest,omitempty"`
	Boot         string                    `json:"boot_digest,omitempty"`
	EventType    string                    `json:"event_type,omitempty"`
	Requested    *uint64                   `json:"requested_bytes,omitempty"`
	Port         *uint16                   `json:"dst_port,omitempty"`
	Level        solution.EvidenceLevel    `json:"evidence_level"`
	Completeness solution.EvidenceStatus   `json:"evidence_status"`
	Reasons      []solution.EvidenceReason `json:"evidence_reasons,omitempty"`
	Measurement  solution.Measurement      `json:"measurement"`
	UpperBound   *uint64                   `json:"upper_bound,omitempty"`
	Period       uint64                    `json:"period,omitempty"`
	Scope        string                    `json:"scope"`

	Time       time.Time           `json:"detected_at"`
	Status     string              `json:"status"`
	Rule       string              `json:"rule_id"`
	Category   string              `json:"category"`
	Severity   string              `json:"severity"`
	PID        uint32              `json:"pid"`
	Subject    string              `json:"subject"`
	Target     string              `json:"target,omitempty"`
	Syscall    string              `json:"syscall"`
	Count      uint64              `json:"count"`
	Observed   uint64              `json:"observed"`
	Threshold  uint64              `json:"threshold"`
	Window     time.Duration       `json:"window_ns"`
	Repeats    uint64              `json:"repeats"`
	Incomplete bool                `json:"incomplete"`
	Evidence   []solution.Evidence `json:"evidence,omitempty"`
	Message    string              `json:"message"`
}

var statusText = map[string]string{"audit": "审计", "first": "首次", "upgrade": "升级", "summary": "汇总", "quiet": "静默期内未再命中"}

func (p *ConsolePrinter) write(v record, status string, repeats uint64) {
	r := v.result
	l := line{
		Level: r.Level, Completeness: r.Status, Reasons: r.Reasons, Measurement: r.Measurement,
		Scope: "仅描述系统观测，无法确认 Agent 逻辑异常或 Token 消耗",
		Time:  r.DetectedAt, Status: status, Rule: r.RuleID, Category: r.Category.String(), Severity: r.Severity.String(),
		PID: v.key.subject.DisplayPID(), Subject: fmt.Sprintf("%016x", v.key.subject.Hash()),
		Syscall: v.syscall, Count: v.count, Observed: r.Observed, Threshold: r.Threshold, Window: r.Window,
		Repeats: repeats, Incomplete: r.Incomplete, Evidence: r.Evidence, Message: r.Message,
	}
	l.Identity = "legacy_comm_pid_unverified"
	if m := v.meta; m != nil {
		l.Schema = 2
		l.Binding, l.CgroupID = m.TaskStatus, m.CgroupID
		if m.TaskID != "" {
			l.TaskDigest = fmt.Sprintf("%016x", model.OpaqueID(m.TaskID))
		}
		l.Identity = "process_instance"
		l.TGID = m.Key.TGID
		l.TID = m.TID
		l.Comm = v.comm
		l.Kind = m.Kind
		l.Kernel = m.EventMonotonicNs
		l.EventType = m.EventType
		l.Requested = m.RequestedBytes
		l.Port = m.DstPort
		if m.StreamID != "" {
			l.Sequence = &m.Sequence
			l.Stream = fmt.Sprintf("%016x", model.OpaqueID(m.StreamID))
		}
		if m.Key.Valid() {
			l.Start = &m.Key.ProcessStartBoottimeNs
			l.Boot = fmt.Sprintf("%016x", model.OpaqueID(m.Key.BootID))
		} else {
			l.Subject = ""
			l.Identity = "stream_only"
		}
	}
	if r.Measurement == solution.Interval {
		l.UpperBound = &r.UpperBound
	}
	for _, ev := range r.Evidence {
		if ev.Kind == "period" {
			l.Period = ev.Value
		}
	}
	if r.Target != 0 {
		l.Target = fmt.Sprintf("%016x", r.Target)
	}
	var raw []byte
	if p.opts.JSON {
		b, err := json.Marshal(l)
		if err != nil {
			p.failures.Add(1)
			return
		}
		raw = append(b, '\n')
	} else {
		upper := ""
		if l.UpperBound != nil {
			upper = fmt.Sprintf(" 上界=%d", *l.UpperBound)
		}
		details := l.Identity
		if l.Schema == 2 {
			details = fmt.Sprintf("v2 %s kind=%s TGID=%d TID=%d comm=%q 流摘要=%s", l.Identity, l.Kind, l.TGID, l.TID, l.Comm, l.Stream)
			if l.Binding != "" {
				details += fmt.Sprintf(" 任务摘要=%s 归属=%s", l.TaskDigest, l.Binding)
			}
			if l.Sequence != nil {
				details += fmt.Sprintf(" 序号=%d", *l.Sequence)
			}
			if l.Requested != nil {
				details += fmt.Sprintf(" 请求字节数=%d", *l.Requested)
			}
		}
		raw = fmt.Appendf(nil, "%s [%s][%s/%s] 规则=%s 主体=%s PID=%d 目标摘要=%s 操作=%s 批内次数=%d 观测=%d 阈值=%d 窗口=%s 重复=%d 证据=%s/%s 计量=%s%s 原因=%v 详情=%v %q %s %s\n", l.Time.Format(time.RFC3339Nano), statusText[status], l.Category, l.Severity, l.Rule, l.Subject, l.PID, l.Target, l.Syscall, l.Count, l.Observed, l.Threshold, l.Window, l.Repeats, l.Level, l.Completeness, l.Measurement, upper, l.Reasons, l.Evidence, l.Message, l.Scope, details)
	}
	if n, err := p.opts.Writer.Write(raw); err != nil || n != len(raw) {
		p.failures.Add(1)
	}
}
