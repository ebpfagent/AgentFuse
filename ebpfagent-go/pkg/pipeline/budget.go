package pipeline

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

// Most built-ins perform bounded CPU work without waiting on Done. Only
// observers of the cancellation signal need a child timer and parent link.
type callBudget struct {
	parent   context.Context
	deadline time.Time
	once     sync.Once
	signal   context.Context
	cancel   context.CancelFunc
	finished atomic.Bool
}

var stopped = func() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}()

func (c *callBudget) ArrivalTime() time.Time      { return solution.Arrival(c.parent) }
func (c *callBudget) Deadline() (time.Time, bool) { return c.deadline, true }
func (c *callBudget) child() context.Context {
	c.once.Do(func() { c.signal, c.cancel = context.WithDeadline(c.parent, c.deadline) })
	return c.signal
}
func (c *callBudget) Done() <-chan struct{} { return c.child().Done() }
func (c *callBudget) Value(k any) any {
	if v := c.child(); v != stopped {
		return v.Value(k)
	}
	return c.parent.Value(k)
}
func (c *callBudget) Err() error {
	if !c.finished.Load() && c.parent.Err() == nil && time.Now().Before(c.deadline) {
		return nil
	}
	return c.child().Err()
}
func (c *callBudget) stop() {
	c.once.Do(func() { c.signal = stopped })
	if c.cancel != nil {
		c.cancel()
	}
	c.finished.Store(true)
}
