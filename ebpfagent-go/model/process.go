package model

import (
	"encoding/json"
	"errors"
	"hash/maphash"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	ProcessEventKind = "process_event"
	ProcessExit      = "process_exit"
	ThreadExit       = "thread_exit"
	FuseTriggered    = "fuse_triggered"
)

var (
	ErrVersion  = errors.New("unsupported schema_version")
	ErrKind     = errors.New("unsupported kind")
	ErrIdentity = errors.New("incomplete process identity")
	ErrFields   = errors.New("invalid or missing event fields")
	ErrJSON     = errors.New("invalid JSON")
)

type ProcessKey struct {
	BootID                 string
	TGID                   uint32
	ProcessStartBoottimeNs uint64
}

func validID(s string) bool {
	return len(s) <= 128 && strings.TrimSpace(s) != "" && utf8.ValidString(s)
}

func (k ProcessKey) Valid() bool { return k.TGID != 0 && validID(k.BootID) }

func (k ProcessKey) Hash() uint64 { return maphash.Comparable(seed, k) }

func OpaqueID(id string) uint64 { return maphash.String(seed, id) }

// ProcessEvent is the transport model. Pointers preserve explicit numeric
// zero. In particular, a null start on exit is NOT start time zero.
type ProcessEvent struct {
	SchemaVersion          uint32  `json:"schema_version"`
	Kind                   string  `json:"kind"`
	BootID                 string  `json:"boot_id"`
	TaskID                 string  `json:"task_id,omitempty"`
	TGID                   uint32  `json:"tgid"`
	ProcessStartBoottimeNs *uint64 `json:"process_start_boottime_ns"`
	TID                    uint32  `json:"tid"`
	EventMonotonicNs       *uint64 `json:"event_monotonic_ns"`
	CgroupID               *uint64 `json:"cgroup_id"`
	Comm                   string  `json:"comm"`
	StreamID               string  `json:"stream_id"`
	Sequence               *uint64 `json:"sequence"`
	EventType              string  `json:"event_type"`
	Path                   string  `json:"path,omitempty"`
	PathTruncated          bool    `json:"path_truncated,omitempty"`
	RequestedBytes         *uint64 `json:"requested_bytes"`
	FD                     *int32  `json:"fd"`
	DstPort                *uint16 `json:"dst_port"`
}

// Metadata never stores arbitrary extension fields or legacy payloads.
// Kernel monotonic time is not in the process-start clock domain.
type Metadata struct {
	NullFields                                 []string // Optional wire fields explicitly reported as null.
	Key                                        ProcessKey
	Kind, StreamID, EventType, TaskID          string
	TaskStatus                                 TaskStatus
	Sequence                                   uint64
	TID                                        uint32
	EventMonotonicNs, CgroupID, RequestedBytes *uint64
	FD                                         *int32
	DstPort                                    *uint16
}

// Only the wire layer needs the distinction between an absent field,
// explicit null and a numeric zero. Parse integer tokens without a float.
type number[T uint64 | uint16 | int32] struct {
	value         T
	present, null bool
}

func (n *number[T]) UnmarshalJSON(raw []byte) error {
	if n.present {
		return ErrFields
	}
	n.present = true
	if string(raw) == "null" {
		n.null = true
		return nil
	}
	switch any(n.value).(type) {
	case int32:
		v, err := strconv.ParseInt(string(raw), 10, 32)
		if err != nil {
			return ErrFields
		}
		n.value = T(v)
	default:
		v, err := strconv.ParseUint(string(raw), 10, 64)
		if err != nil || uint64(T(v)) != v {
			return ErrFields
		}
		n.value = T(v)
	}
	return nil
}

func (n *number[T]) ptr() *T {
	if !n.present || n.null {
		return nil
	}
	return &n.value
}

// Reject duplicate identity or evidence fields instead of silently using the last value.
type uniqueField[T string | bool] struct {
	value         T
	present, null bool
}

func (v *uniqueField[T]) UnmarshalJSON(raw []byte) error {
	if v.present {
		return ErrFields
	}
	v.present = true
	v.null = string(raw) == "null"
	return json.Unmarshal(raw, &v.value)
}

func DecodeV2(line []byte) (AggregatedEvent, error) {
	var empty AggregatedEvent
	var w struct {
		ProcessEvent
		Operation  uniqueField[string] `json:"event_type"`
		PathValue  uniqueField[string] `json:"path"`
		Truncated  uniqueField[bool]   `json:"path_truncated"`
		Task       uniqueField[string] `json:"task_id"`
		Boot       uniqueField[string] `json:"boot_id"`
		Kernel     number[uint64]      `json:"event_monotonic_ns"`
		Start      number[uint64]      `json:"process_start_boottime_ns"`
		Requested  number[uint64]      `json:"requested_bytes"`
		Port       number[uint16]      `json:"dst_port"`
		Descriptor number[int32]       `json:"fd"`
		Group      number[uint64]      `json:"cgroup_id"`
	}
	if !utf8.Valid(line) {
		return empty, ErrJSON
	}
	if err := json.Unmarshal(line, &w); err != nil {
		if _, ok := err.(*json.SyntaxError); ok {
			return empty, ErrJSON
		}
		return empty, ErrFields
	}
	w.EventType = w.Operation.value
	w.TaskID, w.BootID, w.EventMonotonicNs = w.Task.value, w.Boot.value, w.Kernel.ptr()
	if w.TaskID != "" && !validTaskID(w.TaskID) {
		return empty, ErrFields
	}
	w.ProcessStartBoottimeNs = w.Start.ptr()
	w.RequestedBytes = w.Requested.ptr()
	w.DstPort = w.Port.ptr()
	w.FD = w.Descriptor.ptr()
	w.CgroupID = w.Group.ptr()
	if w.SchemaVersion != 2 {
		return empty, ErrVersion
	}
	if !validID(w.StreamID) || w.Sequence == nil || len(w.EventType) > 96 || len(w.Comm) > 128 || len(w.BootID) > 128 {
		return empty, ErrFields
	}
	// Rust can emit syscall entry names with or without --guard-events.
	// Normalize only known entry events, never exits or arbitrary extensions.
	if op, ok := strings.CutSuffix(w.EventType, "_enter"); w.Kind == ProcessEventKind && ok && knownSyscall(op) {
		w.EventType = op
	}
	m := &Metadata{TaskID: w.TaskID, Kind: w.Kind, StreamID: w.StreamID, Sequence: *w.Sequence, EventType: w.EventType, TID: w.TID, EventMonotonicNs: w.EventMonotonicNs, CgroupID: w.CgroupID, RequestedBytes: w.RequestedBytes, FD: w.FD, DstPort: w.DstPort}
	m.TaskStatus = TaskMissing
	if m.TaskID != "" {
		m.TaskStatus = TaskUnverified
	}
	e := AggregatedEvent{V2: m, Comm: w.Comm}
	// Never resolve an fd via /proc after the event: it may have been reused.
	// Discard unusable path evidence without losing the independent IO sample.
	if w.Kind == ProcessEventKind && !w.Truncated.value && !w.Truncated.null &&
		len(w.PathValue.value) <= 4096 && !strings.ContainsRune(w.PathValue.value, 0) {
		e.Path = w.PathValue.value
	}
	if w.PathValue.null {
		m.NullFields = append(m.NullFields, "path")
	}
	if w.DstPort != nil {
		e.DstPort = *w.DstPort
	}
	if w.ProcessStartBoottimeNs != nil {
		m.Key = ProcessKey{w.BootID, w.TGID, *w.ProcessStartBoottimeNs}
	}
	if w.Task.null {
		m.NullFields = append(m.NullFields, "task_id")
	}
	if w.Requested.null {
		m.NullFields = append(m.NullFields, "requested_bytes")
	}
	if w.Port.null {
		m.NullFields = append(m.NullFields, "dst_port")
	}
	if w.Group.null {
		m.NullFields = append(m.NullFields, "cgroup_id")
	}
	if w.Descriptor.null {
		m.NullFields = append(m.NullFields, "fd")
	}
	switch w.Kind {
	case ProcessEventKind:
		if !m.Key.Valid() {
			return empty, ErrIdentity
		}
		if w.TID == 0 || w.EventMonotonicNs == nil || strings.TrimSpace(w.EventType) == "" {
			return empty, ErrFields
		}
		if w.EventType != ThreadExit {
			e.Count = 1
		}
	case ProcessExit:
		if !w.Start.present || w.ProcessStartBoottimeNs != nil && !m.Key.Valid() {
			return empty, ErrIdentity
		}
	case FuseTriggered:
		// Only the common stream envelope is defined for a fuse notification.
		if !m.Key.Valid() {
			m.Key = ProcessKey{}
		}
	default:
		return empty, ErrKind
	}
	return e, nil
}
