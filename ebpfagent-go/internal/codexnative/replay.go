package codexnative

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// The local rollout format is distinct from app-server's live protocol.
type counts struct {
	Input  int64 `json:"input_tokens"`
	Cached int64 `json:"cached_input_tokens"`
	Output int64 `json:"output_tokens"`
	Total  int64 `json:"total_tokens"`
}

type sampleTurn struct {
	Status  string `json:"status"`
	Samples int    `json:"samples"`
	Raw     int64  `json:"total_tokens"`
	Cached  int64  `json:"cached_input"`
	New     int64  `json:"uncached_input_plus_output"`
	Peak    int64  `json:"peak_step_tokens"`
	PeakNew int64  `json:"peak_step_uncached_plus_output"`
	HitAt   int    `json:"first_limit_step,omitempty"`
	Limit   string `json:"limit,omitempty"`
}
type replayReport struct {
	Comparison *comparison  `json:"comparison,omitempty"`
	Turns      []sampleTurn `json:"turns"`
	Completed  int          `json:"completed_turns"`
	Limited    int          `json:"completed_turns_hitting_token_limit"`
	Duplicate  int          `json:"duplicates"`
	Gaps       int          `json:"counter_gaps"`
	Policy     policy       `json:"policy"`
}

func currentRollout() (string, error) {
	id := os.Getenv("CODEX_THREAD_ID")
	if !regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`).MatchString(id) {
		return "", errors.New("invalid CODEX_THREAD_ID")
	}
	home := os.Getenv("CODEX_HOME")
	if home == "" {
		dir, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		home = filepath.Join(dir, ".codex")
	}
	files, err := filepath.Glob(filepath.Join(home, "sessions", "*", "*", "*", "rollout-*-"+id+".jsonl"))
	if err != nil || len(files) != 1 {
		return "", errors.New("cannot locate a unique rollout for the current Codex thread")
	}
	return files[0], nil
}

func replayFile(path string, p policy, compare *comparison) (replayReport, error) {
	if path == "current" {
		var err error
		path, err = currentRollout()
		if err != nil {
			return replayReport{}, err
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return replayReport{}, errors.New("cannot open rollout")
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		return replayReport{}, errors.New("expected regular rollout file")
	}
	return replayWithComparison(io.LimitReader(f, stat.Size()), p, compare)
}

// The default mode never decodes tool content.
func replayUsage(src io.Reader, p policy) (replayReport, error) {
	return replayWithComparison(src, p, nil)
}

func replayWithComparison(src io.Reader, p policy, compare *comparison) (replayReport, error) {
	out := replayReport{Policy: p, Comparison: compare}
	r := bufio.NewReaderSize(src, 256<<10)
	var last int64
	var active *sampleTurn
	for {
		line, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			if compare != nil && active != nil {
				compare.gap()
			}
			if bytes.Contains(line[:min(512, len(line))], []byte(`"token_count"`)) {
				return out, errors.New("oversized usage event")
			}
			for err == bufio.ErrBufferFull {
				_, err = r.ReadSlice('\n')
			}
			if err == nil {
				continue
			}
		}
		if err == io.EOF {
			if !json.Valid(line) {
				break
			}
			err = nil
		}
		if err != nil {
			return out, err
		}
		header := line[:min(len(line), 512)]
		if compare != nil && active != nil && bytes.Contains(header, []byte(`"response_item"`)) && bytes.Contains(header, []byte("call")) && !bytes.Contains(header, []byte(`"event_msg"`)) {
			compare.observe(line, active)
			continue
		}
		if !bytes.Contains(header, []byte(`"event_msg"`)) {
			continue
		}
		var row struct {
			Timestamp string
			Type      string
			Payload   struct {
				Label string `json:"wallet_label"`
				Type  string
				Info  *struct {
					Total counts `json:"total_token_usage"`
					Last  counts `json:"last_token_usage"`
				}
			}
		}
		if json.Unmarshal(line, &row) != nil {
			return out, errors.New("invalid rollout event")
		}
		if row.Type != "event_msg" {
			continue
		}
		switch row.Payload.Type {
		case "task_started":
			out.Turns = append(out.Turns, sampleTurn{Status: "open"})
			active = &out.Turns[len(out.Turns)-1]
			if compare != nil {
				compare.begin(len(out.Turns), row.Payload.Label, row.Timestamp)
			}
		case "task_complete", "turn_aborted":
			if active != nil {
				active.Status = row.Payload.Type
				if active.Status == "task_complete" && active.Samples > 0 {
					if compare != nil {
						compare.end()
					}
					out.Completed++
					if active.HitAt > 0 {
						out.Limited++
					}
				}
				active = nil
			}
		case "token_count":
			info := row.Payload.Info
			if info == nil {
				continue
			}
			if last == info.Total.Total {
				out.Duplicate++
				continue
			}
			c := info.Last
			if info.Total.Total-last != c.Total {
				out.Gaps++
			}
			last = info.Total.Total
			if c.Input < 0 || c.Output < 0 || c.Cached < 0 || c.Cached > c.Input || c.Total <= 0 || c.Total-c.Input != c.Output {
				return out, errors.New("invalid rollout token counts")
			}
			if active == nil {
				out.Turns = append(out.Turns, sampleTurn{Status: "partial"})
				active = &out.Turns[len(out.Turns)-1]
				if compare != nil {
					compare.begin(len(out.Turns), "", "")
				}
			}
			active.Samples++
			active.Raw += c.Total
			active.Cached += c.Cached
			active.New += c.Total - c.Cached
			if compare != nil {
				compare.usage(active)
			}
			active.Peak = max(active.Peak, c.Total)
			active.PeakNew = max(active.PeakNew, c.Total-c.Cached)
			if active.HitAt == 0 {
				if reason := p.tokenLimit(active.Raw, active.Cached); reason != "" {
					active.HitAt = active.Samples
					active.Limit = reason
				}
			}
		}
	}
	if last == 0 {
		return out, errors.New("no token_count samples in rollout")
	}
	return out, nil
}
