package behavior

import (
	"fmt"
	"testing"
	"time"
)

func TestCyclesBoundaries(t *testing.T) {
	for repeat := 2; repeat <= 8; repeat++ {
		for size := 2; size <= 8; size++ {
			var s State
			for i := 0; i <= size*repeat; i++ {
				key := fmt.Sprint(i % size)
				s.WorkspaceChanged(key, repeat)
				if s.WorkspaceChanged(key, repeat) {
					t.Fatal("duplicate changed state")
				}
				if i < size*repeat {
					s.Action(key, i%size == size-1, repeat)
					if (s.ActionPeriod == size) != (i == size*repeat-1) {
						t.Fatal(size, repeat, i, s.ActionPeriod)
					}
				}
				if (s.WorkspacePeriod == size) != (i == size*repeat) {
					t.Fatal(size, repeat, i, s.WorkspacePeriod)
				}
			}
			if s.CorroboratedCycle() {
				t.Fatal("unverified failure")
			}
			s.CheckFailed, s.CycleCheckFailed = true, true
			if !s.CorroboratedCycle() {
				t.Fatal("missing independent evidence")
			}
			s.Verified(time.Now())
			if s.ActionPeriod != 0 || s.WorkspacePeriod != 0 || s.CorroboratedCycle() {
				t.Fatal("evidence survived verification")
			}
		}
	}
}

func TestCycleCounterexamples(t *testing.T) {
	var s State
	for i := 0; i < 10000; i++ {
		s.WorkspaceChanged(fmt.Sprint(i), 3)
		s.Action("read", false, 3)
	}
	if len(s.History.Actions) > 64 || len(s.History.States) > 65 || s.ActionPeriod != 0 || s.WorkspacePeriod != 0 {
		t.Fatal("unbounded or false positive")
	}
	for _, key := range []string{"A", "B", "A", "C", "A", "D", "A"} {
		s.WorkspaceChanged(key, 3)
	}
	if s.WorkspacePeriod != 0 {
		t.Fatal("different rollbacks classified as cycle")
	}
	for _, value := range []string{"file_1.go:42: error 5", "file_2.go:42: error 5", "file_3.go:42: error 6"} {
		s.Action(Template(value), true, 3)
	}
	if s.ActionPeriod != 0 || Template("file_123.go:42: error 6") != "file_#.go:42: error 6" {
		t.Fatal("changed errors must not collapse")
	}
}

func BenchmarkCycle(b *testing.B) {
	var s State
	for b.Loop() {
		s.Action("a", false, 3)
		s.Action("b", true, 3)
		s.WorkspaceChanged("1", 3)
		s.WorkspaceChanged("2", 3)
	}
}
