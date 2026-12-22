package rl_handle

import (
	"context"
	"errors"
	"sync"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

var ErrSharedResource = errors.New("不同进程观察到相同路径，无法判断是否共享信息")
var ErrInfoWithheld = ErrSharedResource

// There is no global ordering across workers. Report only co-observation.
type InfoVerifier struct {
	mu             sync.Mutex
	mapper         solution.AgentMapper
	resourceAccess map[uint64]model.Subject
}

func NewInfoVerifier(m solution.AgentMapper) *InfoVerifier {
	return &InfoVerifier{mapper: m, resourceAccess: make(map[uint64]model.Subject)}
}

func (v *InfoVerifier) Init(context.Context) error { return nil }
func (v *InfoVerifier) DealEvent(ctx context.Context, e *model.AggregatedEvent) error {
	if e.Path == "" || !e.Subject().Valid() || e.SyscallName() != "openat" {
		return nil
	}
	key := fingerprint("openat", e.Path)
	v.mu.Lock()
	other, ok := v.resourceAccess[key]
	makeRoom(v.resourceAccess, key)
	v.resourceAccess[key] = e.Subject()
	v.mu.Unlock()
	if !ok || other == e.Subject() {
		return nil
	}
	repo, err := v.mapper.Get(ctx, other.Comm, other.PID)
	if err != nil {
		return err
	}
	if repo == nil || repo.Prompt == "" {
		return nil
	}
	r := insufficient("context.shared_path", ErrSharedResource)
	r.Category = solution.AlertLogic
	return r
}

func (*InfoVerifier) DetectorID() string { return "shared" }
