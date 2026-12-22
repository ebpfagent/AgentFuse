package maprepo

import (
	"container/list"
	"context"
	"sync"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

const (
	numShards   = 16
	maxPerShard = 256
)

type entry struct {
	solution.AgentRepository
	position *list.Element
}

type shard struct {
	mu     sync.RWMutex
	data   map[model.Subject]*entry
	recent list.List
}

type Maprepo struct {
	shards [numShards]shard
	ttl    time.Duration
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func New() *Maprepo { return NewWithTTL(15 * time.Minute) }
func NewWithTTL(ttl time.Duration) *Maprepo {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Maprepo{ttl: ttl, cancel: cancel}
	for i := range m.shards {
		m.shards[i].data = make(map[model.Subject]*entry)
	}
	m.wg.Go(func() {
		ticker := time.NewTicker(min(ttl, time.Minute))
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.cleanExpired()
			}
		}
	})
	return m
}

func buildKey(comm string, pid uint32) model.Subject { return model.Subject{Comm: comm, PID: pid} }
func (m *Maprepo) getShard(k model.Subject) *shard   { return &m.shards[k.Hash()%numShards] }
func (s *shard) remove(k model.Subject) {
	if e := s.data[k]; e != nil {
		s.recent.Remove(e.position)
		delete(s.data, k)
	}
}

func (m *Maprepo) Isolation(_ context.Context, comm string, pid uint32, prompt string, state int) error {
	k := buildKey(comm, pid)
	s := m.getShard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	e := s.data[k]
	if e == nil {
		if len(s.data) >= maxPerShard {
			pos := s.recent.Front()
			old := pos.Value.(model.Subject)
			e = s.data[old]
			delete(s.data, old)
			e.AgentRepository = solution.AgentRepository{}
			pos.Value = k
			s.recent.MoveToBack(pos)
		} else {
			e = &entry{position: s.recent.PushBack(k)}
		}
		s.data[k] = e
	} else {
		s.recent.MoveToBack(e.position)
		if now.Sub(e.LastActiveTime) >= m.ttl {
			e.Prompt = ""
		}
	}
	// An ordinary event is a heartbeat, not a new prompt.
	if prompt != "" {
		e.Prompt = prompt
	}
	e.State = state
	e.LastActiveTime = now
	return nil
}

func (m *Maprepo) Get(_ context.Context, comm string, pid uint32) (*solution.AgentRepository, error) {
	k := buildKey(comm, pid)
	s := m.getShard(k)
	s.mu.RLock()
	defer s.mu.RUnlock()
	e := s.data[k]
	if e == nil || time.Since(e.LastActiveTime) >= m.ttl {
		return nil, nil
	}
	copy := e.AgentRepository
	return &copy, nil
}

func (m *Maprepo) Delete(_ context.Context, comm string, pid uint32) error {
	k := buildKey(comm, pid)
	s := m.getShard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.remove(k)
	return nil
}

func (m *Maprepo) Shutdown(context.Context) error { m.cancel(); m.wg.Wait(); return nil }
func (m *Maprepo) cleanExpired() {
	now := time.Now()
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		for s.recent.Len() > 0 {
			k := s.recent.Front().Value.(model.Subject)
			if now.Sub(s.data[k].LastActiveTime) < m.ttl {
				break
			}
			s.remove(k)
		}
		s.mu.Unlock()
	}
}
