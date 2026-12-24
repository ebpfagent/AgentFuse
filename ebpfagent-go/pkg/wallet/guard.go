package wallet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"time"
)

const maxControlFrame = 4096

type usageEvent struct {
	Version    int       `json:"schema_version"`
	Type       string    `json:"type"`
	ID         string    `json:"attempt_id"`
	Scope      string    `json:"scope"`
	Currency   string    `json:"currency"`
	Amount     *int64    `json:"amount_micros"`
	Session    string    `json:"session,omitempty"`
	OccurredAt time.Time `json:"occurred_at,omitempty"`
	Source     string    `json:"source_instance,omitempty"`
	Sequence   uint64    `json:"sequence,omitempty"`
	Request    string    `json:"request_id,omitempty"`
}

type controlCommand struct {
	Version int    `json:"schema_version"`
	ID      string `json:"command_id"`
	Target  string `json:"target"`
	Action  string `json:"action"`
}

type controlAck struct {
	Version int    `json:"schema_version"`
	ID      string `json:"command_id"`
	Target  string `json:"target"`
	State   string `json:"state"`
}

// RunTelemetry consumes already priced usage from a trusted ingress. Legacy system-call events
// use the original observer and never authorize a control action.
func RunTelemetry(ctx context.Context, mode string, cfg Config, ledger *Ledger, input io.Reader) error {
	return runTelemetry(ctx, mode, cfg, ledger, input, nil)
}

func runTelemetry(ctx context.Context, mode string, cfg Config, ledger *Ledger, input io.Reader, behavior *BehaviorGuard) error {
	var trips <-chan BehaviorEvidence
	if behavior != nil {
		trips = behavior.trips
	}
	var pending *BehaviorEvidence
	type frame struct {
		event usageEvent
		err   error
	}
	ctx, cancel := context.WithCancel(ctx)
	// A caller may reuse or close the usage pipe as soon as we return.
	// Only join readers that explicitly support interrupting an idle Read.
	// A plain io.Reader (including stdin) can block indefinitely.
	scanDone := make(chan struct{})
	if reader, ok := input.(interface {
		WithReadContext(context.Context) io.Reader
	}); ok {
		input = reader.WithReadContext(ctx)
		defer func() {
			cancel()
			<-scanDone
		}()
	} else {
		defer cancel()
	}
	frames := make(chan frame)
	go func(frames chan<- frame) {
		defer close(scanDone)
		defer close(frames)
		scanner := bufio.NewScanner(input)
		scanner.Buffer(make([]byte, maxControlFrame), maxControlFrame)
		for scanner.Scan() {
			var e usageEvent
			err := decodeFrame(scanner.Bytes(), &e)
			select {
			case frames <- frame{event: e, err: err}:
			case <-ctx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil {
			select {
			case frames <- frame{err: err}:
			case <-ctx.Done():
			}
		}
	}(frames)

	var previousState string
	var lastCheck time.Time
	var lastResult error
	recheck := func() error {
		s, err := ledger.Status()
		if err != nil {
			return err
		}
		state := s.State
		if pending != nil && s.Control != nil && s.Control.State != "resolved" {
			pending = nil
		}
		if mode == "guard" && (pending != nil || s.tripReason() != "" || s.Control != nil && s.Control.State != "resolved") {
			// Do not let a recently applied network-only behavior block
			// delay a separately configured budget freeze.
			promote := s.Control.behaviorOnly() && s.tripReason() != ""
			if promote || lastCheck.IsZero() || time.Since(lastCheck) >= 5*time.Second {
				lastResult = ensureGuardFor(ctx, cfg, ledger, s, behavior, pending)
				if lastResult != nil {
					log.Printf("wallet guard 未确认: %v", lastResult)
				}
				lastCheck = time.Now()
			}
			state = "block_unconfirmed"
			if lastResult == nil {
				state = "block_verified"
			}
		}
		if state != previousState {
			log.Printf("wallet mode=%s scope=%s state=%s spent_micros=%d limit_micros=%d", mode, cfg.Scope, state, s.Spent, s.Limit)
			previousState = state
		}
		return nil
	}
	if err := recheck(); err != nil {
		return err
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := recheck(); err != nil {
				return err
			}
		case trip, ok := <-trips:
			if !ok {
				trips = nil
				if frames == nil {
					return lastResult
				}
				continue
			}
			pending = &trip
			if err := recheck(); err != nil {
				return err
			}
		case f, ok := <-frames:
			if !ok {
				frames = nil
				if trips == nil {
					return lastResult
				}
				continue
			}
			if f.err != nil {
				return fmt.Errorf("invalid wallet usage frame: %w", f.err)
			}
			if err := ledger.accept(f.event); err != nil {
				return err
			}
			if err := recheck(); err != nil {
				return err
			}
		}
	}
}

func applyBlock(ctx context.Context, cfg Config, command controlCommand) error {
	var ack controlAck
	if err := exchangeControl(ctx, cfg, command, &ack); err != nil {
		return err
	}
	if ack.Version != 1 || ack.ID != command.ID || ack.Target != command.Target || ack.State != "applied" {
		return errors.New("executor did not verify the requested egress block")
	}
	return nil
}

func decodeFrame(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.Decode(new(json.RawMessage)) != io.EOF {
		return errors.New("expected exactly one JSON object per frame")
	}
	return nil
}
