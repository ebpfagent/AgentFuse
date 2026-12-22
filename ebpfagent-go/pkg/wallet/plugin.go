package wallet

import "time"

// Pull protocol v1: adapters may pause retries or suggest context/model changes;
// events never authorize budget changes or automatically reopen a circuit.
type PluginEvent struct {
	Version     int       `json:"schema_version"`
	Sequence    uint64    `json:"sequence"`
	PauseID     string    `json:"pause_id"`
	Scope       string    `json:"scope"`
	Attempt     string    `json:"attempt_id,omitempty"`
	State       string    `json:"state"`
	Reason      string    `json:"reason"`
	At          time.Time `json:"at"`
	Suggestions []string  `json:"suggestions,omitempty"`
}
type pluginBuffer struct {
	enabled  bool
	capacity int
	instance string
	sequence uint64
	events   []PluginEvent
}

func newPluginBuffer(cfg PluginConfig) pluginBuffer {
	return pluginBuffer{enabled: cfg.Enabled, capacity: cfg.Capacity, instance: newID()}
}
func (m *runtimeManager) emitLocked(p RuntimePause, state string) {
	b := &m.plugin
	if !b.enabled {
		return
	}
	b.sequence++
	e := PluginEvent{Version: 1, Sequence: b.sequence, PauseID: p.ID, Scope: p.Scope, Attempt: p.Attempt, State: state, Reason: p.Reason, At: m.now().UTC()}
	if state == "paused" {
		e.Suggestions = []string{"pause_retries", "compact_context", "prefer_cheaper_model"}
	}
	if len(b.events) == b.capacity {
		copy(b.events, b.events[1:])
		b.events[len(b.events)-1] = e
	} else {
		b.events = append(b.events, e)
	}
}

type PluginPage struct {
	Version       int           `json:"schema_version"`
	Instance      string        `json:"instance_id"`
	Cursor        uint64        `json:"cursor"`
	ResetRequired bool          `json:"reset_required"`
	Events        []PluginEvent `json:"events"`
}

func (m *runtimeManager) pluginEvents(session, instance string, after uint64) PluginPage {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := &m.plugin
	out := PluginPage{Version: 1, Instance: b.instance, Cursor: b.sequence, Events: make([]PluginEvent, 0)}
	if instance != "" && instance != b.instance || after > b.sequence || len(b.events) > 0 && after < b.events[0].Sequence-1 {
		out.ResetRequired = true
		after = 0
	}
	project := m.ledger.cfg.Sessions[session].Project
	for _, e := range b.events {
		if e.Sequence > after && (session == "" || e.Scope == "global" || e.Scope == "session/"+session || e.Scope == "project/"+project) {
			out.Events = append(out.Events, e)
		}
	}
	return out
}
