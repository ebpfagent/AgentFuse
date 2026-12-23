package pipeline

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

type ParseStats struct {
	Lines, Parsed, Blank, InvalidJSON, Oversize                     uint64
	UnsupportedVersion, UnknownKind, InvalidFields, MissingIdentity uint64
	UnknownType, ProcessExits, ThreadExits, Fuses, LastBadLine      uint64
}

type LineReader struct {
	stats   atomic.Pointer[ParseStats]
	OnError func(line uint64, reason error)
}

func (r *LineReader) Stats() ParseStats {
	if v := r.stats.Load(); v != nil {
		return *v
	}
	return ParseStats{}
}

var ErrLineSize = errors.New("line size limit exceeded")

// Read publishes bounded snapshots. ReadSlice drains an oversize line in
// fragments without accumulating it. The limit excludes the CRLF delimiter.
func (r *LineReader) Read(ctx context.Context, src io.Reader, limit int, emit func(model.AggregatedEvent) error) error {
	if limit < 1 || limit > 1<<20 {
		return ErrLineSize
	}
	in := bufio.NewReaderSize(src, min(limit+2, 32<<10))
	var s ParseStats
	publish := func() { v := s; r.stats.Store(&v) }
	defer publish()
	var buf []byte
	over := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		part, err := in.ReadSlice('\n')
		if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
			return err
		}
		if err == io.EOF && len(part) == 0 && len(buf) == 0 && !over {
			return nil
		}
		if len(part)+len(buf) > limit+2 {
			over = true
		}
		if err == bufio.ErrBufferFull {
			if !over {
				buf = append(buf, part...)
			}
			continue
		}
		if len(buf) > 0 && !over {
			part = append(buf, part...)
		}
		part = bytes.TrimSuffix(bytes.TrimSuffix(part, []byte{'\n'}), []byte{'\r'})
		s.Lines++
		var bad error
		if over || len(part) > limit {
			s.Oversize++
			bad = ErrLineSize
		} else if len(bytes.TrimSpace(part)) == 0 {
			s.Blank++
		} else {
			e, dec := model.DecodeV2(part)
			bad = dec
			switch dec {
			case nil:
				s.Parsed++
				switch e.SyscallName() {
				case "unknown":
					s.UnknownType++
				case model.ProcessExit:
					s.ProcessExits++
				case model.ThreadExit:
					s.ThreadExits++
				case model.FuseTriggered:
					s.Fuses++
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err := emit(e); err != nil {
					return err
				}
			case model.ErrJSON:
				s.InvalidJSON++
			case model.ErrVersion:
				s.UnsupportedVersion++
			case model.ErrKind:
				s.UnknownKind++
			case model.ErrIdentity:
				s.MissingIdentity++
			default:
				s.InvalidFields++
			}
		}
		if bad != nil {
			s.LastBadLine = s.Lines
			if r.OnError != nil {
				r.OnError(s.Lines, bad)
			}
		}
		if s.Lines%256 == 0 || s.Lines == 1 {
			publish()
		}
		buf = buf[:0]
		over = false
		if err == io.EOF {
			return nil
		}
	}
}
