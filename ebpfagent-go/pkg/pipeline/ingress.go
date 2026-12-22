package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

// ReadBatches accepts the existing stream of JSON arrays while bounding each object.
func ReadBatches(ctx context.Context, input io.Reader, maxEvent int, emit func(model.AggregatedEvent) error) error {
	if maxEvent <= 0 {
		return errors.New("event size limit must be positive")
	}
	r := bufio.NewReader(input)
	// Unmarshal copies string fields. Only the bounded frame buffer is reused.
	raw := make([]byte, 0, min(maxEvent, 1024))
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ch, err := nextJSONByte(r)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if ch != '[' {
			return errors.New("expected JSON event array")
		}
		ch, err = nextJSONByte(r)
		if err != nil {
			return unexpectedEnd(err)
		}
		if ch == ']' {
			continue
		}
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			if ch != '{' {
				return errors.New("expected JSON event object")
			}
			raw, err = nextEvent(r, maxEvent, raw[:0])
			if err != nil {
				return err
			}
			var event model.AggregatedEvent
			if err := json.Unmarshal(raw, &event); err != nil {
				return fmt.Errorf("invalid JSON event at input: %w", err)
			}
			if len(event.Comm) > 128 || len(event.Path) > 4096 || len(event.DstIP) > 128 {
				return errors.New("JSON event field size limit exceeded")
			}
			if err := emit(event); err != nil {
				return err
			}
			ch, err = nextJSONByte(r)
			if err != nil {
				return unexpectedEnd(err)
			}
			if ch == ']' {
				break
			}
			if ch != ',' {
				return errors.New("expected comma or end of event array")
			}
			ch, err = nextJSONByte(r)
			if err != nil {
				return unexpectedEnd(err)
			}
		}
	}
}

func nextEvent(r *bufio.Reader, limit int, raw []byte) ([]byte, error) {
	raw = append(raw, '{')
	depth, quoted, escape := 1, false, false
	for depth > 0 {
		if len(raw) == limit {
			return nil, errors.New("JSON event size limit exceeded")
		}
		ch, err := r.ReadByte()
		if err != nil {
			return nil, unexpectedEnd(err)
		}
		raw = append(raw, ch)
		if quoted {
			switch {
			case escape:
				escape = false
			case ch == '\\':
				escape = true
			case ch == '"':
				quoted = false
			}
			continue
		}
		switch ch {
		case '"':
			quoted = true
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		}
		if depth > 64 {
			return nil, errors.New("JSON event nesting limit exceeded")
		}
	}
	return raw, nil
}

func nextJSONByte(r *bufio.Reader) (byte, error) {
	for {
		ch, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		if ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r' {
			return ch, nil
		}
	}
}

func unexpectedEnd(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
