package wallet

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
)

type onceBody struct {
	io.ReadCloser
	once sync.Once
	err  error
}

func (b *onceBody) Close() error { b.once.Do(func() { b.err = b.ReadCloser.Close() }); return b.err }

type observedReader struct {
	body    io.Reader
	request *runningRequest
	total   int64
}

func (r *observedReader) Read(p []byte) (int, error) {
	n, err := r.body.Read(p)
	if n > 0 {
		r.request.lastRead.Store(time.Now().UnixNano())
		r.total += int64(n)
		r.request.manager.mu.Lock()
		r.request.report.StreamBytes = r.total
		r.request.manager.mu.Unlock()
		limits := r.request.report.Limits
		if limits.Enabled && r.total > limits.StreamBytes {
			r.request.stop("stream_size_limit", limits.Action)
			return 0, &stopError{"stream_size_limit"}
		}
	}
	return n, err
}

type guardedStream struct {
	restricted bool
	body       *onceBody
	reader     *observedReader
	scanner    *bufio.Scanner
	request    *runningRequest
	meter      streamMeter
	pending    []byte
	terminal   bool
	outcome    *sample
}

func newGuardedStream(body *onceBody, r *runningRequest, kind provider, req preparedRequest, outcome *sample) *guardedStream {
	model := req.price.ReportedModel
	if model == "" {
		model = req.model
	}
	reader := &observedReader{body: body, request: r}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, min(4096, r.report.Limits.EventBytes)), r.report.Limits.EventBytes)
	return &guardedStream{restricted: req.restricted, body: body, reader: reader, scanner: scanner, request: r,
		outcome: outcome, meter: streamMeter{usage: streamUsage{protocol: kind, model: model}, price: req.price, limits: r.report.Limits, requestOutput: req.output}}
}

func (s *guardedStream) Close() error { return s.body.Close() }

func (s *guardedStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := s.request.ctx.Err(); err != nil {
		return 0, context.Cause(s.request.ctx)
	}
	if len(s.pending) == 0 {
		if s.terminal {
			return 0, io.EOF
		}
		if err := s.nextEvent(); err != nil {
			return 0, err
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

// Gate whole SSE events before passing bytes to ReverseProxy. At most one
// bounded event is pending. Comments are flushed without waiting for completion.
func (s *guardedStream) nextEvent() error {
	var frame, data bytes.Buffer
	for s.scanner.Scan() {
		line := s.scanner.Text()
		if frame.Len()+len(line)+1 > s.meter.limits.EventBytes {
			s.request.stop("sse_event_size_limit", "request")
			return &stopError{"sse_event_size_limit"}
		}
		frame.WriteString(line)
		frame.WriteByte('\n')
		if value, ok := strings.CutPrefix(line, "data:"); ok {
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(value, " "))
		}
		if line != "" {
			continue
		}
		if data.Len() > 0 {
			if s.restricted && !validProbeResponse(data.Bytes(), true) {
				return s.fail("recovery_response_rejected")
			}
			reason, err := s.meter.observe(data.Bytes())
			s.meter.report.StreamBytes = s.reader.total
			s.request.update(s.meter.report)
			if reason != "" || err != nil {
				if reason == "provider_usage_bound_violated" && s.meter.usage.done && s.meter.usage.reported {
					if cost, trusted := s.meter.usage.usage.amount(s.meter.price, s.meter.usage.protocol); trusted {
						if err := s.request.complete(cost, true); err != nil {
							return err
						}
						s.outcome.cost, s.outcome.input = cost, s.meter.usage.usage.totalInput()
						return &stopError{reason}
					}
				}
				action := s.meter.limits.Action
				if reason == "malformed_stream" || reason == "unpriceable_usage" {
					action = "request"
				}
				s.request.stop(reason, action)
				return &stopError{reason}
			}
			if err := s.request.accountProgress(); err != nil {
				return err
			}
			if s.meter.usage.done {
				if s.meter.usage.reported {
					cost, ok := s.meter.usage.usage.amount(s.meter.price, s.meter.usage.protocol)
					if !ok {
						return s.fail("unpriceable_usage")
					}
					breach := s.meter.usage.usage.totalInput() > s.meter.price.InputBound ||
						s.meter.usage.usage.Output > s.meter.requestOutput
					if err := s.request.complete(cost, breach); err != nil {
						return err
					}
					s.outcome.cost, s.outcome.input = cost, s.meter.usage.usage.totalInput()
				} else {
					s.request.endUnsettled()
				}
				s.terminal = true
			}
		}
		s.pending = frame.Bytes()
		return nil
	}
	if s.request.ctx.Err() != nil {
		return context.Cause(s.request.ctx)
	}
	if err := s.scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return s.fail("sse_event_size_limit")
		}
		return s.fail("upstream_stream_error")
	}
	return s.fail("unexpected_stream_eof")
}

func (s *guardedStream) fail(reason string) error {
	s.request.stop(reason, "request")
	return &stopError{reason}
}

func (r *runningRequest) endUnsettled() {
	m := r.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.report.Reason == "" {
		r.report.Reason = "usage_unavailable"
		r.done = true
	}
}
