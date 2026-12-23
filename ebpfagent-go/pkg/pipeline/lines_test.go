package pipeline

import (
	"context"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

const wireSample = `{"schema_version":2,"kind":"process_event","boot_id":"boot-a","tgid":77,"process_start_boottime_ns":9007199254740993,"tid":78,"event_monotonic_ns":18446744073709551615,"cgroup_id":0,"comm":"","stream_id":"stream-a","sequence":18446744073709551615,"event_type":"write","requested_bytes":18446744073709551615,"fd":-2,"dst_port":443}`

func TestLinesV2(t *testing.T) {
	raw := "\r\n" + wireSample + "\r\n{invalid}\n" + strings.Repeat("z", 200000) + "\n" + strings.Replace(wireSample, "write", "future", 1)
	for _, split := range []bool{true, false} {
		var r LineReader
		var got []model.AggregatedEvent
		src := strings.NewReader(raw)
		var input io.Reader = src
		if split {
			input = iotest.OneByteReader(src)
		}
		err := r.Read(t.Context(), input, len(wireSample)+1, func(e model.AggregatedEvent) error { got = append(got, e); return nil })
		s := r.Stats()
		if err != nil || len(got) != 2 || s.Blank != 1 || s.InvalidJSON != 1 || s.Oversize != 1 || s.LastBadLine != 4 || s.UnknownType != 1 {
			t.Fatal(err, s)
		}
		m := got[0].V2
		if !got[0].Subject().Valid() || got[0].Count != 1 || m.Key.ProcessStartBoottimeNs != 9007199254740993 || *m.EventMonotonicNs != math.MaxUint64 || *m.RequestedBytes != math.MaxUint64 || m.Sequence != math.MaxUint64 || *m.FD != -2 || got[0].DstPort != 443 {
			t.Fatal(m)
		}
	}
}

func TestLineValidation(t *testing.T) {
	for _, c := range []struct {
		from, to string
		want     error
	}{
		{"version\":2", "version\":3", model.ErrVersion}, {"process_event", "unexpected", model.ErrKind}, {"9007199254740993", "null", model.ErrIdentity}, {`"process_start_boottime_ns":9007199254740993,`, "", model.ErrIdentity}, {`"sequence":18446744073709551615`, `"sequence":null`, model.ErrFields}, {"9007199254740993", "0", nil}, {`"tid":78,`, "", model.ErrFields}} {
		if _, err := model.DecodeV2([]byte(strings.Replace(wireSample, c.from, c.to, 1))); !errors.Is(err, c.want) {
			t.Fatal(c, err)
		}
	}
	const prefix = `{"schema_version":2,"kind":"process_exit","stream_id":"s","sequence":0`
	if _, err := model.DecodeV2([]byte(prefix + "}")); err != model.ErrIdentity {
		t.Fatal(err)
	}
	if e, err := model.DecodeV2([]byte(prefix + `,"process_start_boottime_ns":null}`)); err != nil || e.Subject().Valid() {
		t.Fatal(e, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := new(LineReader).Read(ctx, strings.NewReader(wireSample), 4096, nil); err != context.Canceled {
		t.Fatal(err)
	}
}

func FuzzLinesV2(f *testing.F) {
	f.Add(wireSample)
	f.Add("bad\n" + wireSample)
	f.Add(strings.Repeat("x", 8192) + "\r\n")
	f.Fuzz(func(t *testing.T, raw string) {
		var r LineReader
		err := r.Read(t.Context(), strings.NewReader(raw), 4096, func(e model.AggregatedEvent) error {
			if e.V2 == nil || e.V2.Kind == model.ProcessEventKind && !e.Subject().Valid() {
				t.Fatal(e)
			}
			return nil
		})
		if err != nil || r.Stats().Lines > uint64(len(raw)) {
			t.Fatal(err, r.Stats())
		}
	})
}

func TestOptionalFields(t *testing.T) {
	for _, v := range []struct {
		raw        string
		zero, null bool
	}{{"", false, false}, {`"fd":null,`, false, true}, {`"fd":0,`, true, false}} {
		e, err := model.DecodeV2([]byte(strings.Replace(wireSample, `"fd":-2,`, v.raw, 1)))
		if err != nil || (e.V2.FD != nil) != v.zero || (len(e.V2.NullFields) > 0) != v.null {
			t.Fatal(e, err)
		}
	}
	for _, v := range []string{"-1", "65536", "1.5", "1e2"} {
		if _, err := model.DecodeV2([]byte(strings.Replace(wireSample, "443", v, 1))); err == nil {
			t.Fatal(v)
		}
	}
}
