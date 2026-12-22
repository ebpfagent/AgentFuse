package agentplugin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Claude supervises isolated print-mode turns. It never attaches to a user's
// existing session. Context recovery starts a fresh turn with the caller's
// checkpoint prompt, rather than invoking paid /compact while the wallet pauses.
type Claude struct {
	applyMu                       sync.Mutex
	mu                            sync.Mutex
	db                            *bolt.DB
	target, executable, directory string
	env                           []string
	cancel                        context.CancelFunc
	done                          chan struct{}
}
type claudeState struct {
	Model         string
	Owner         string
	Paused        bool
	Applied       map[string]bool `json:",omitempty"` // legacy migration only
	SequenceOwner string          `json:",omitempty"`
	Generation    uint64          `json:",omitempty"`
	Incident      string          `json:",omitempty"`
	Order         uint8           `json:",omitempty"`
}

var claudeBucket = []byte("claude-controller-v1")
var claudeLegacyIDs = []byte("claude-applied-v1")

func (c *Claude) WalletCommandVersion() int { return 2 }

func OpenClaude(path, target, executable, directory, model string, env []string) (*Claude, error) {
	if target == "" || executable == "" || directory == "" || model == "" {
		return nil, errors.New("missing Claude controller binding")
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	c := &Claude{db: db, target: target, executable: executable, directory: directory, env: append([]string(nil), env...)}
	err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(claudeBucket)
		if err != nil {
			return err
		}
		if old := b.Get([]byte("target")); old != nil && string(old) != target {
			return errors.New("controller belongs to another target")
		}
		if err = b.Put([]byte("target"), []byte(target)); err != nil {
			return err
		}
		legacy, err := tx.CreateBucketIfNotExists(claudeLegacyIDs)
		if err != nil {
			return err
		}
		s := claudeState{Model: model}
		if raw := b.Get([]byte("state")); raw != nil {
			if err := json.Unmarshal(raw, &s); err != nil {
				return err
			}
			if len(s.Applied) == 0 {
				return nil
			}
			for id, applied := range s.Applied {
				if applied {
					if err := legacy.Put([]byte(id), []byte{1}); err != nil {
						return err
					}
				}
			}
			s.Applied = nil
		}
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		return b.Put([]byte("state"), raw)
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return c, nil
}
func (c *Claude) load(tx *bolt.Tx) (claudeState, error) {
	var s claudeState
	err := json.Unmarshal(tx.Bucket(claudeBucket).Get([]byte("state")), &s)
	return s, err
}
func (c *Claude) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel != nil {
		c.cancel()
	}
	return c.db.Close()
}

func (c *Claude) Apply(ctx context.Context, command Command) (Receipt, error) {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	c.mu.Lock()
	if ctx.Err() != nil {
		c.mu.Unlock()
		return Receipt{}, ctx.Err()
	}
	if (command.Version != 1 && command.Version != 2) || command.Target != c.target || command.ID == "" || command.Owner == "" || !time.Now().Before(command.Deadline) {
		c.mu.Unlock()
		return Receipt{}, errors.New("invalid controller command")
	}
	state := "applied"
	err := c.db.Update(func(tx *bolt.Tx) error {
		s, err := c.load(tx)
		if err != nil {
			return err
		}
		legacy := tx.Bucket(claudeLegacyIDs)
		if command.Version == 1 {
			if legacy.Get([]byte(command.ID)) != nil {
				return nil
			}
			if s.SequenceOwner != "" {
				return errors.New("legacy commands retired for the sequenced controller")
			}
		} else {
			disposition, err := s.checkOrder(command)
			if err != nil {
				return err
			}
			if disposition != "" {
				if disposition == "retired" {
					state = disposition
				}
				return nil
			}
		}
		if s.Owner != "" && s.Owner != command.Owner {
			return errors.New("pause owned by another controller")
		}
		switch command.Action {
		case "pause_retries":
			s.Owner = command.Owner
			s.Paused = true
		case "compact_context":
			if !s.Paused {
				return errors.New("context reset requires pause")
			}
		case "set_model":
			if !s.Paused || command.Model == "" {
				return errors.New("model change requires pause and model")
			}
			s.Model = command.Model
		case "resume_retries":
			s.Paused = false
			s.Owner = ""
		default:
			return errors.New("unsupported controller action")
		}
		if command.Version == 1 {
			if err := legacy.Put([]byte(command.ID), []byte{1}); err != nil {
				return err
			}
		} else {
			s.SequenceOwner, s.Generation, s.Incident, s.Order = command.Owner, command.Generation, command.Incident, command.Order
		}
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		return tx.Bucket(claudeBucket).Put([]byte("state"), raw)
	})
	// Cancellation is idempotent, including replay after a durable write.
	var stopped <-chan struct{}
	if err == nil && state == "applied" && c.cancel != nil {
		var current claudeState
		if readErr := c.db.View(func(tx *bolt.Tx) error { var e error; current, e = c.load(tx); return e }); readErr != nil {
			c.mu.Unlock()
			return Receipt{}, readErr
		}
		if current.Paused {
			c.cancel()
			stopped = c.done
		}
	}
	c.mu.Unlock()
	if err != nil {
		return Receipt{}, err
	}
	if stopped != nil {
		select {
		case <-stopped:
		case <-ctx.Done():
			return Receipt{}, ctx.Err()
		}
	}
	return Receipt{Version: command.Version, ID: command.ID, State: state}, nil
}

func (s claudeState) checkOrder(command Command) (string, error) {
	order := actionOrder(command.Action)
	if command.Generation == 0 || command.Incident == "" || order == 0 || command.Order != order ||
		command.ID != actionID(command.Owner, command.Generation, command.Incident, command.Action, command.Model) {
		return "", errors.New("invalid sequenced command identity")
	}
	if s.SequenceOwner != "" && s.SequenceOwner != command.Owner {
		return "", errors.New("sequenced controller belongs to another owner")
	}
	if command.Generation < s.Generation {
		return "retired", nil
	}
	if command.Generation > s.Generation {
		if order != 1 {
			return "", errors.New("generation must begin with pause")
		}
		return "", nil
	}
	if command.Incident != s.Incident {
		return "", errors.New("incident differs from current generation")
	}
	if order <= s.Order {
		return "duplicate", nil
	}
	if order != 4 && order != s.Order+1 {
		return "", errors.New("sequenced action arrived before its predecessor")
	}
	return "", nil
}

// Turn never retries, continues an old session, or enables tools. Its caller
// supplies a bounded checkpoint, and all model calls must use the wallet origin
// in env. CLI dollar estimates are supplementary; the gateway owns the budget.
func (c *Claude) Turn(ctx context.Context, prompt string, output io.Writer) error {
	_, err := c.TurnWithEvidence(ctx, prompt, output)
	return err
}

type TurnEvidence struct {
	Started    *time.Time `json:"process_started_at,omitempty"`
	Waited     *time.Time `json:"process_wait_completed_at,omitempty"`
	ExitStatus *int       `json:"process_exit_status,omitempty"`
}

// TurnWithEvidence runs one Turn and records when the supervisor started and
// reaped the CLI. A rejected request has no child-process timestamps.
func (c *Claude) TurnWithEvidence(ctx context.Context, prompt string, output io.Writer) (TurnEvidence, error) {
	var evidence TurnEvidence
	c.mu.Lock()
	if c.cancel != nil {
		c.mu.Unlock()
		return evidence, errors.New("Claude turn already active")
	}
	var s claudeState
	err := c.db.View(func(tx *bolt.Tx) error { var err error; s, err = c.load(tx); return err })
	if err != nil || s.Paused {
		c.mu.Unlock()
		if err != nil {
			return evidence, err
		}
		return evidence, errors.New("Claude controller paused")
	}
	child, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	c.done = make(chan struct{})
	cmd := exec.CommandContext(child, c.executable, "--bare", "-p", prompt, "--model", s.Model, "--tools", "", "--disable-slash-commands", "--no-session-persistence", "--setting-sources", "", "--strict-mcp-config", "--mcp-config", `{"mcpServers":{}}`, "--system-prompt", "You are a concise test assistant. Follow the test prompt.", "--max-budget-usd", "0.04", "--output-format", "json")
	cmd.Dir = c.directory
	cmd.Env = c.env
	cmd.Stdout = output
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	c.mu.Unlock()
	if err = cmd.Start(); err == nil {
		started := time.Now().UTC()
		evidence.Started = &started
		err = cmd.Wait()
		waited := time.Now().UTC()
		evidence.Waited = &waited
		if cmd.ProcessState != nil {
			status := cmd.ProcessState.ExitCode()
			evidence.ExitStatus = &status
		}
	}
	c.mu.Lock()
	c.cancel = nil
	close(c.done)
	c.done = nil
	c.mu.Unlock()
	cancel()
	return evidence, err
}
