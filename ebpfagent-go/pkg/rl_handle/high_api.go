package rl_handle

import (
	"context"
	"errors"
	"hash/maphash"
	"net/netip"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

var errHighPort = errors.New("同一目的端口的连接尝试次数超过阈值，无法确认目标服务器或连接结果")
var ErrHighConnections = errors.New("同一目标的网络连接尝试次数超过阈值")
var ErrHighAPICalls = ErrHighConnections

type NetWorker struct {
	*windows
	repeat int
}

func NewNetWorker(cfg *settings.DetectConfig) *NetWorker {
	return &NetWorker{newWindows(cfg.ResourceWindow), cfg.MaxAPICalls}
}

func (w *NetWorker) Init(context.Context) error { return nil }
func (w *NetWorker) DealEvent(ctx context.Context, e *model.AggregatedEvent) error {
	if e.SyscallName() != "connect" || w.repeat <= 0 {
		return nil
	}
	if e.V2 != nil {
		if e.V2.DstPort == nil || e.DstPort == 0 {
			w.Interrupt(e, solution.MissingField, solution.Arrival(ctx))
			return insufficient("network.port_missing", errMissing)
		}
		return w.windows.observe(e, solution.Arrival(ctx), maphash.Comparable(fingerprintSeed, e.DstPort), limits{target: rule{"network.port_attempts", errHighPort, w.repeat}, strictTarget: true})
	}
	ip, err := netip.ParseAddr(e.DstIP)
	if err != nil || e.DstPort == 0 || ip.IsUnspecified() {
		w.Interrupt(e, solution.MissingField, solution.Arrival(ctx))
		return insufficient("network.missing", errMissing)
	}
	key := maphash.Comparable(fingerprintSeed, netip.AddrPortFrom(ip.Unmap(), e.DstPort))
	return w.windows.observe(e, solution.Arrival(ctx), key, limits{target: rule{"network.connect", ErrHighConnections, w.repeat}, strictTarget: true})
}

func (*NetWorker) DetectorID() string { return "network" }

func (w *NetWorker) Interrupt(e *model.AggregatedEvent, reason solution.EvidenceReason, at time.Time) {
	if e.SyscallName() == "connect" && w.repeat > 0 {
		w.windows.Interrupt(e, reason, at)
	}
}
