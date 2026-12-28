package model

import "hash/maphash"

// 事件
type AggregatedEvent struct {
	// Immutable after normalization. Absent only on the isolated v1 path.
	V2          *Metadata `json:"-"`
	PID         uint32    `json:"pid"`
	Comm        string    `json:"comm"`
	EventType   uint32    `json:"event_type"`
	Count       uint64    `json:"count"`
	FirstTimeNs uint64    `json:"first_time_ns"`
	LastTimeNs  uint64    `json:"last_time_ns"`
	Path        string    `json:"path,omitempty"`
	DstIP       string    `json:"dst_ip,omitempty"`
	DstPort     uint16    `json:"dst_port,omitempty"`

	// eBPF uprobe 从SSL_write/SSL_read截获的明文
	SSLData      string `json:"ssl_data,omitempty"`
	SSLDirection uint8  `json:"ssl_direction,omitempty"` // 0=Prompt(write), 1=Response(read)
}

// SSL 数据方向常量
const (
	SSLDirPrompt   uint8 = 0 // Agent发给大模型的Prompt
	SSLDirResponse uint8 = 1 // 大模型返回的Response
)

// 将数字事件类型映射到系统调用名称字符串
var eventTypeNames = map[uint32]string{
	1: "execve",
	2: "openat",
	3: "connect",
	4: "unlinkat",
	5: "clone",
	6: "ssl_data",
}

func knownSyscall(op string) bool {
	switch op {
	case "read", "write", "connect", "execve", "unlinkat", "openat", "clone":
		return true
	}
	return false
}

// 返回事件类型的系统调用名称
func (e *AggregatedEvent) SyscallName() string {
	if e.V2 != nil {
		if e.V2.Kind != ProcessEventKind {
			return e.V2.Kind
		}
		if e.V2.EventType == ThreadExit || knownSyscall(e.V2.EventType) {
			return e.V2.EventType
		}
		return "unknown"
	}
	if name, ok := eventTypeNames[e.EventType]; ok {
		return name
	}
	return "unknown"
}

// Subject is a disjoint union. V2 uses only ProcessKey. Legacy events
// use only Comm/PID, and cannot match even a partially formed v2 key.
type Subject struct {
	ProcessKey
	Comm string
	PID  uint32
}

func Legacy(comm string, pid uint32) Subject { return Subject{Comm: comm, PID: pid} }

func (e *AggregatedEvent) Subject() Subject {
	if e.V2 != nil {
		return Subject{ProcessKey: e.V2.Key}
	}
	return Legacy(e.Comm, e.PID)
}

func (s Subject) Valid() bool {
	if s.ProcessKey != (ProcessKey{}) {
		return s.ProcessKey.Valid() && s.PID == 0 && s.Comm == ""
	}
	return s.Comm != "" && s.PID != 0
}

var seed = maphash.MakeSeed()

func (s Subject) Hash() uint64 {
	if s.BootID != "" {
		return s.ProcessKey.Hash()
	}
	return maphash.Comparable(seed, struct {
		Comm string
		PID  uint32
	}{s.Comm, s.PID})
}

func (s Subject) DisplayPID() uint32 {
	if s.BootID != "" {
		return s.TGID
	}
	return s.PID
}
