// 高频网络连接检测
package rl_handle

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
)

var ErrHighAPICalls = errors.New("高频网络连接")

// 监测每个进程在固定时间窗口内的连接频率，
// 超过阈值则判定为资源异常
type NetWorker struct {
	mu         sync.Mutex
	windows    map[string]connectionWindow
	maxCalls   int
	windowSize time.Duration
}

type connectionWindow struct {
	started time.Time
	count   uint64
	alerted bool
}

func NewNetWorker(cfg *settings.DetectConfig) *NetWorker {
	dur, _ := time.ParseDuration(cfg.ResourceWindow)
	if dur == 0 {
		dur = 10 * time.Second
	}
	return &NetWorker{
		windows:    make(map[string]connectionWindow),
		maxCalls:   cfg.MaxAPICalls,
		windowSize: dur,
	}
}

func (nw *NetWorker) Init(_ context.Context) error { return nil }

// 按事件发生次数累加计数，窗口内超阈值则返回错误
func (nw *NetWorker) DealEvent(_ context.Context, e *model.AggregatedEvent) error {
	if e.SyscallName() != "connect" || nw.maxCalls <= 0 {
		return nil
	}
	nw.mu.Lock()
	defer nw.mu.Unlock()

	agentID := e.Comm

	w := nw.windows[agentID]
	now := time.Now()
	if now.Sub(w.started) > nw.windowSize {
		w = connectionWindow{started: now}
	}
	if w.alerted {
		return nil
	}
	if e.Count > uint64(nw.maxCalls)-w.count {
		w.alerted = true
	} else {
		w.count += e.Count
	}
	makeRoom(nw.windows, agentID)
	nw.windows[agentID] = w
	if w.alerted {
		return ErrHighAPICalls
	}
	return nil
}
