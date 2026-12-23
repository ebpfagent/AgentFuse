package model

import (
	"errors"
	"strings"
	"time"
)

// TaskBinding comes exclusively from the operator's trusted configuration.
// FromNS uses the same kernel CLOCK_MONOTONIC domain as event_monotonic_ns.
type TaskBinding struct {
	TaskID    string    `yaml:"task_id" json:"task_id"`
	BootID    string    `yaml:"boot_id" json:"boot_id"`
	CgroupID  uint64    `yaml:"cgroup_id" json:"cgroup_id"`
	Target    string    `yaml:"target" json:"target"`
	FromNS    uint64    `yaml:"valid_from_monotonic_ns" json:"valid_from_monotonic_ns"`
	ExpiresAt time.Time `yaml:"expires_at" json:"expires_at"`
}

type TaskStatus string

const (
	TaskMissing    TaskStatus = "missing"
	TaskUnverified TaskStatus = "unverified"
	TaskMismatch   TaskStatus = "mismatch"
	TaskExpired    TaskStatus = "outside_binding"
	TaskVerified   TaskStatus = "verified"
)

type TaskBindings map[string]TaskBinding

func NewTaskBindings(records []TaskBinding) (TaskBindings, error) {
	if len(records) > 4096 {
		return nil, errors.New("too many task bindings")
	}
	type group struct {
		boot string
		id   uint64
	}
	groups := make(map[group]bool)
	targets := make(map[string]bool)
	byTask := make(TaskBindings, len(records))
	for _, b := range records {
		g := group{b.BootID, b.CgroupID}
		if !validTaskID(b.TaskID) || !validID(b.BootID) || !validID(b.Target) || b.CgroupID == 0 || b.FromNS == 0 || b.ExpiresAt.IsZero() {
			return nil, errors.New("task binding requires task_id, boot_id, nonzero cgroup_id, target, valid_from_monotonic_ns and expires_at")
		}
		if _, ok := byTask[b.TaskID]; ok || groups[g] || targets[b.Target] {
			return nil, errors.New("ambiguous task, boot/cgroup or target binding")
		}
		b.ExpiresAt = b.ExpiresAt.UTC()
		byTask[b.TaskID] = b
		groups[g], targets[b.Target] = true, true
	}
	return byTask, nil
}

func validTaskID(id string) bool {
	return validID(id) && strings.IndexFunc(id, func(r rune) bool { return r < 33 || r == 127 }) < 0
}

func (bindings TaskBindings) Verify(m *Metadata, now time.Time) TaskStatus {
	if m == nil || m.TaskID == "" {
		return TaskMissing
	}
	b, ok := bindings[m.TaskID]
	if !ok {
		return TaskUnverified
	}
	return b.Verify(m, now)
}

func (b TaskBinding) Verify(m *Metadata, now time.Time) TaskStatus {
	if m == nil || !m.Key.Valid() || m.TaskID == "" || m.TaskID != b.TaskID || m.Key.BootID != b.BootID || m.CgroupID == nil || *m.CgroupID != b.CgroupID || b.CgroupID == 0 || m.EventMonotonicNs == nil {
		return TaskMismatch
	}
	if b.FromNS == 0 || *m.EventMonotonicNs < b.FromNS || !now.Before(b.ExpiresAt) {
		return TaskExpired
	}
	return TaskVerified
}
