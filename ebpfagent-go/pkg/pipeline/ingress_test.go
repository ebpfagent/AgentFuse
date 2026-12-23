package pipeline

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

func TestReadBatches(t *testing.T) {
	var paths []string
	err := ReadBatches(context.Background(), strings.NewReader(
		` [] [{"path":"\\\"[}{","unknown":[{"object":true}]}] [{"path":"cfg.yml"}, {"path":"code.go"}]`),
		256, func(evt model.AggregatedEvent) error { paths = append(paths, evt.Path); return nil })
	if err != nil || len(paths) != 3 || paths[1] != "cfg.yml" || paths[2] != "code.go" {
		t.Fatalf("events = %v, err = %v", paths, err)
	}
}

func TestReadBatchesRejectsOversizeOrTruncatedEvents(t *testing.T) {
	cases := []struct {
		input    string
		limit    int
		fragment string
	}{
		{`[{"path":"1234567890"}]`, 16, "size limit"},
		{`[{"a":` + strings.Repeat("[", 64), 256, "nesting limit"},
		{`[{"path":"unfinished`, 100, "unexpected EOF"},
		{`[{},]`, 100, "expected JSON event object"},
	}
	for _, c := range cases {
		err := ReadBatches(context.Background(), strings.NewReader(c.input), c.limit, func(model.AggregatedEvent) error { return nil })
		if err == nil || !strings.Contains(err.Error(), c.fragment) {
			t.Errorf("%q: got %v", c.input, err)
		}
	}
	err := ReadBatches(context.Background(), strings.NewReader(`[{}`), 32, func(model.AggregatedEvent) error { return nil })
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v, want unexpected EOF", err)
	}
}

func FuzzReadBatches(f *testing.F) {
	f.Add([]byte(`[{"path":"[{}]","pid":42}]`))
	f.Add([]byte(`[{},]`))
	f.Fuzz(func(t *testing.T, input []byte) {
		emitted := 0
		_ = ReadBatches(context.Background(), strings.NewReader(string(input)), 4096, func(model.AggregatedEvent) error {
			emitted++
			if emitted > len(input)/2 {
				t.Fatal("emitted events without a complete object")
			}
			return nil
		})
	})
}

func BenchmarkReadBatches(b *testing.B) {
	raw := "[" + strings.Repeat(`{"pid":1,"comm":"cli","event_type":2,"count":1,"path":"/work/a"},`, 999) + "{}]"
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := ReadBatches(context.Background(), strings.NewReader(raw), 256<<10, func(model.AggregatedEvent) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}
