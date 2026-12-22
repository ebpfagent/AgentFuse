package behavior

import (
	"regexp"
	"slices"
)

const (
	MaxPeriod  = 8
	MaxRepeats = 8
	MaxHistory = MaxPeriod * MaxRepeats
)

// Normalize only numbered filename suffixes, never arbitrary numbers such as
// error codes, test counts, versions or standalone command arguments.
var numberedFile = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9_-]*[_-])[0-9]+(\.[a-zA-Z][a-zA-Z0-9]*\b)`)

func Template(s string) string {
	if !numberedFile.MatchString(s) {
		return s
	}
	return numberedFile.ReplaceAllString(s, "$1#$2")
}

// History holds only digests. Each distinct workspace transition is recorded
// once. Action keys include outcome and failure details.
type History struct {
	Threshold int      `json:"threshold,omitempty"`
	Actions   []string `json:"action_keys,omitempty"`
	States    []string `json:"workspace_keys,omitempty"`
}

// Policy changes must not reuse a verdict reached with a lower threshold.
func (s *State) SetThreshold(n int) {
	if s.History.Threshold != n {
		s.ClearCycles()
		s.History.Threshold = n
	}
}

func appendKey(keys []string, key string, limit int) []string {
	if len(keys) >= limit {
		copy(keys, keys[len(keys)-limit+1:])
		keys = keys[:limit-1]
	}
	return append(keys, key)
}

// period compares the suffix with its shifted copy. A state cycle must return
// to the starting vertex after the last transition as well.
func period[T comparable](keys []T, repeats int, closed bool) int {
	if repeats < 2 || repeats > MaxRepeats {
		return 0
	}
	extra := 0
	if closed {
		extra = 1
	}
	for size := 1; size <= MaxPeriod && size*repeats+extra <= len(keys); size++ {
		start := len(keys) - size*repeats - extra
		if slices.Equal(keys[start:len(keys)-size], keys[start+size:]) {
			return size
		}
	}
	return 0
}

// Call only for a new, serially paired tool result. A repeated success alone
// never produces a failure cycle.
func (s *State) Action(digest string, failed bool, repeats int) {
	s.SetThreshold(repeats)
	s.History.Actions = appendKey(s.History.Actions, digest, MaxHistory)
	s.ActionPeriod = 0
	if failed {
		s.ActionPeriod = period(s.History.Actions, repeats, false)
	}
}

func (s *State) WorkspaceChanged(digest string, repeats int) bool {
	s.SetThreshold(repeats)
	if digest == "" || digest == s.Workspace {
		return false
	}
	s.Workspace = digest
	s.CycleCheckFailed = false
	s.WorkspaceChanges++
	s.History.States = appendKey(s.History.States, digest, MaxHistory+1)
	s.WorkspacePeriod = period(s.History.States, repeats, true)
	return true
}

func (s Summary) CorroboratedCycle() bool {
	return s.ActionPeriod > 0 && s.WorkspacePeriod > 0 && s.CycleCheckFailed && s.CheckFailed
}

func (s *State) ClearCycles() {
	s.History = History{}
	s.CycleCheckFailed = false
	s.ActionPeriod, s.WorkspacePeriod = 0, 0
}

// OperationPeriod checks an already ordered sequence of individual operations.
// It makes no inference about failures, task progress, or model requests.
func OperationPeriod(keys []uint64, repeats int) int { return period(keys, repeats, false) }
