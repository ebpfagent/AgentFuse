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
	paths          map[model.Subject]map[uint64]struct{}
}

func NewInfoVerifier(m solution.AgentMapper) *InfoVerifier {
	return &InfoVerifier{mapper: m, paths: make(map[model.Subject]map[uint64]struct{}), resourceAccess: make(map[uint64]model.Subject)}
}

func (v *InfoVerifier) Init(context.Context) error { return nil }
func (v *InfoVerifier) DealEvent(ctx context.Context, e *model.AggregatedEvent) error {
	if e.V2 != nil {
		return nil
	}
	if e.Path == "" || !e.Subject().Valid() || e.SyscallName() != "openat" {
		return nil
	}
	key := fingerprint("openat", e.Path)
	v.mu.Lock()
	other, ok := v.resourceAccess[key]
	if ok && other == e.Subject() {
		v.mu.Unlock()
		return nil
	}
	unlink := func(path uint64) {
		k := v.resourceAccess[path]
		delete(v.paths[k], path)
		if len(v.paths[k]) == 0 {
			delete(v.paths, k)
		}
		delete(v.resourceAccess, path)
	}
	if ok {
		unlink(key)
	} else if len(v.resourceAccess) >= detectorStateLimit {
		for old := range v.resourceAccess {
			unlink(old)
			break
		}
	}
	if v.paths[e.Subject()] == nil {
		v.paths[e.Subject()] = make(map[uint64]struct{})
	}
	v.paths[e.Subject()][key] = struct{}{}
	v.resourceAccess[key] = e.Subject()
	v.mu.Unlock()
	if !ok {
		return nil
	}
	repo, err := v.mapper.Get(ctx, other)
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
