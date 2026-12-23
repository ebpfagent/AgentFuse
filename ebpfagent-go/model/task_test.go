package model

import (
	"strings"
	"testing"
	"time"
)

func TestTaskBinding(t *testing.T) {
	const base = `{"schema_version":2,"kind":"process_event","task_id":"work","boot_id":"boot","tgid":9,"tid":1,"cgroup_id":18446744073709551615,"process_start_boottime_ns":7,"stream_id":"s","sequence":5,"event_type":"write","event_monotonic_ns":100}`
	now := time.Now()
	b := TaskBinding{"work", "boot", ^uint64(0), "fixed", 100, now.Add(time.Minute)}
	bs, err := NewTaskBindings([]TaskBinding{b})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		old, new string
		want     TaskStatus
	}{
		{"work", "work", TaskVerified}, {"work", "other", TaskUnverified},
		{`"task_id":"work",`, "", TaskMissing}, {`"work"`, "null", TaskMissing},
		{`"boot"`, `"bad"`, TaskMismatch}, {"18446744073709551615", "0", TaskMismatch}, {"18446744073709551615", "null", TaskMismatch}, {"100", "99", TaskExpired},
	} {
		e, err := DecodeV2([]byte(strings.Replace(base, tc.old, tc.new, 1)))
		if err != nil || bs.Verify(e.V2, now) != tc.want {
			t.Fatal(tc, e, err)
		}
		if tc.want == TaskVerified && (e.V2.TaskID != "work" || bs.Verify(e.V2, b.ExpiresAt) != TaskExpired) {
			t.Fatal("incorrect expiry or task")
		}
	}
	for _, raw := range []string{`"task_id":"x"`, `"boot_id":"x"`, `"cgroup_id":42`, `"event_monotonic_ns":300`} {
		if _, err := DecodeV2([]byte("{" + raw + "," + base[1:])); err == nil {
			t.Fatal(raw)
		}
	}
	for _, k := range []string{`123`, `"no space"`, `"` + strings.Repeat("a", 129) + `"`} {
		if _, err := DecodeV2([]byte(strings.Replace(base, `"work"`, k, 1))); err == nil {
			t.Fatal(k)
		}
	}
	other := b
	other.TaskID = "two"
	other.Target = "other"
	if _, err := NewTaskBindings([]TaskBinding{b, other}); err == nil {
		t.Fatal("ambiguous cgroup accepted")
	}
}
