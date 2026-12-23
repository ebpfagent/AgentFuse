package behavior

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBoundedProgress(t *testing.T) {
	now := time.Unix(10000, 0)
	s := State{}
	p := Policy{Cost: 500, Tokens: 30000, Failures: 8, ContextGrowth: 100}
	for i := range 10000 {
		now = now.Add(time.Hour)
		id := fmt.Sprintf("%032x", i)
		s.Tool(id, strings.Repeat("a", 32), true, now)
		s.Tool(id, "ignored", true, now)
		s.Usage(10, 2, 1)
	}
	s.Usage(20, 10, 1)
	raw, _ := json.Marshal(s)
	t.Logf("simulated_hours=10000 checkpoint_bytes=%d retained_ids=%d", len(raw), len(s.Seen))
	if len(s.Seen) != 128 || len(raw) > 8192 || s.ToolCalls != 10000 || s.SameFailure != 10000 || !s.Stalled(p) || !slices.Contains(s.Advice(p), "compact_context") {
		t.Fatalf("unexpected summary %+v", s.Summary)
	}
	if s.Weight(now.Add(30*time.Minute)) != s.Pressure/2 {
		t.Fatal("wrong decay")
	}
	s.Verified(now)
	if s.Stalled(p) || s.SinceTokens != 0 || s.Input != 100020 || s.Failures != 10000 {
		t.Fatal("verification changed lifetime totals")
	}
}
