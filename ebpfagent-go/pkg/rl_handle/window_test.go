package rl_handle

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

func TestWindowBoundariesAndPID(t *testing.T) {
	w := newWindows("10s")
	now := time.Unix(10000, 0)
	emit := func(second int, pid uint32, count uint64) error {
		return w.observe(&model.AggregatedEvent{Comm: "cli", PID: pid, Count: count}, now.Add(time.Duration(second)*time.Second), 1, limits{run: rule{"test", ErrHighAPICalls, 3}, strictRun: true})
	}
	if emit(0, 1, 1) != nil || emit(9, 1, 2) != nil || emit(10, 2, 2) != nil || !errors.Is(emit(11, 1, 2), ErrHighAPICalls) {
		t.Fatal("fixed boundary or shared PID history")
	}
	if emit(20, 2, 2) != nil || !errors.Is(emit(22, 1, math.MaxUint64), ErrHighAPICalls) {
		t.Fatal("expiry or aggregate count")
	}
	for range 255 {
		emit(22, 1, 1)
	}
	if !errors.Is(emit(22, 1, 1), ErrWindowCapacity) {
		t.Fatal("missing capacity signal")
	}
	if emit(35, 1, 1) != nil || len(w.shard(model.Subject{Comm: "cli", PID: 1}).processes) != 1 {
		t.Fatal("idle histories not collected")
	}
}
