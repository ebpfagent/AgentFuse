package maprepo

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
)

func TestSingleShardCapacityDetectorEffect(t *testing.T) {
	ctx := context.Background()
	m := New()
	defer m.Shutdown(ctx)
	const comm = "test-agent"
	target := m.getShard(model.Legacy(comm, 1))
	pids := make([]uint32, 0, maxPerShard+1)
	for pid := uint32(1); len(pids) < cap(pids); pid++ {
		if m.getShard(model.Legacy(comm, pid)) == target {
			pids = append(pids, pid)
		}
	}
	v := rl_handle.NewInfoVerifier(m)
	now := time.Now()
	for i, pid := range pids[:maxPerShard] {
		if err := m.Isolation(ctx, model.Legacy(comm, pid), "fixture prompt", 0); err != nil {
			t.Fatal(err)
		}
		target.data[model.Legacy(comm, pid)].LastActiveTime = now.Add(-time.Second + time.Duration(i)*time.Millisecond)
		if err := v.DealEvent(ctx, &model.AggregatedEvent{EventType: 2, Count: 1, Comm: comm, PID: pid, Path: fmt.Sprintf("/mock/%d", pid)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Isolation(ctx, model.Legacy(comm, pids[maxPerShard]), "fixture prompt", 0); err != nil {
		t.Fatal(err)
	}
	lost, alerts := 0, 0
	for i, pid := range pids[:maxPerShard] {
		context, err := m.Get(ctx, model.Legacy(comm, pid))
		if err != nil {
			t.Fatal(err)
		}
		detected := errors.Is(v.DealEvent(ctx, &model.AggregatedEvent{EventType: 2, Count: 1, Comm: "peer", PID: 999999, Path: fmt.Sprintf("/mock/%d", pid)}), rl_handle.ErrInfoWithheld)
		if detected {
			alerts++
		}
		if context == nil {
			if i != 0 {
				t.Fatalf("evicted recent context %d instead of oldest %d", pid, pids[0])
			}
			lost++
			if detected {
				t.Fatal("missing prompt still alerted")
			}
		} else if !detected {
			t.Fatal("preserved prompt did not alert")
		}
	}
	if lost != 1 || alerts != maxPerShard-1 {
		t.Fatalf("lost=%d alerts=%d", lost, alerts)
	}
	t.Logf("capacity=%d active_contexts_lost=%d retained_context_alerts=%d suppressed_alerts=%d", maxPerShard, lost, alerts, lost)
}

func TestHeartbeatAndExpiry(t *testing.T) {
	m := New()
	defer m.Shutdown(t.Context())
	m.Isolation(t.Context(), model.Legacy("a", 1), "prompt", 1)
	m.Isolation(t.Context(), model.Legacy("a", 1), "", 0)
	got, err := m.Get(t.Context(), model.Legacy("a", 1))
	if err != nil || got == nil || got.Prompt != "prompt" {
		t.Fatal(got, err)
	}
	got.Prompt = "mutated"
	again, _ := m.Get(t.Context(), model.Legacy("a", 1))
	if again.Prompt != "prompt" {
		t.Fatal("aliased snapshot")
	}
	k := model.Legacy("a", 1)
	s := m.getShard(k)
	s.mu.Lock()
	s.data[k].LastActiveTime = time.Now().Add(-time.Hour)
	s.mu.Unlock()
	m.cleanExpired()
	if repo, _ := m.Get(t.Context(), model.Legacy("a", 1)); repo != nil {
		t.Fatal("not expired")
	}
}
