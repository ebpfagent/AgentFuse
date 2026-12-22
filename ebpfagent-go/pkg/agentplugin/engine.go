// Package agentplugin implements restart-safe wallet-to-agent coordination.
package agentplugin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/wallet"
	bolt "go.etcd.io/bbolt"
)

// Controllers must persist idempotency keys before acknowledging applied effects,
// and must scope pause/resume ownership to Owner (never clear a user's own pause).
type Command struct {
	Version    int       `json:"schema_version"`
	ID         string    `json:"command_id"`
	Owner      string    `json:"owner"`
	Target     string    `json:"target"`
	Action     string    `json:"action"`
	Model      string    `json:"model,omitempty"`
	Deadline   time.Time `json:"deadline"`
	Generation uint64    `json:"generation,omitempty"`
	Incident   string    `json:"incident,omitempty"`
	Order      uint8     `json:"order,omitempty"`
}
type Receipt struct {
	Version int    `json:"schema_version"`
	ID      string `json:"command_id"`
	State   string `json:"state"`
}
type Controller interface {
	Apply(context.Context, Command) (Receipt, error)
}

// OrderedController opts into explicit action generations. Legacy Unix peers
// use v1 unless they have independently negotiated the newer format.
type OrderedController interface {
	Controller
	WalletCommandVersion() int
}

type state struct {
	Protocol   int
	Generation uint64
	Owner      string
	Target     string
	Model      string
	Incident   string
	Owned      bool
	Applied    map[string]bool
}
type Engine struct {
	mu            sync.Mutex
	db            *bolt.DB
	controller    Controller
	target, model string
}

var bucket = []byte("plugin-v1")

// One engine owns the state file. Sync calls must be serialized by the runner.
func Open(path, target, model string, controller Controller) (*Engine, error) {
	if path == "" || target == "" || model == "" || controller == nil {
		return nil, errors.New("plugin requires state, target, fallback model and controller")
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	e := &Engine{db: db, controller: controller, target: target, model: model}
	err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucket)
		if err != nil {
			return err
		}
		if raw := b.Get([]byte("state")); raw != nil {
			var s state
			if err := json.Unmarshal(raw, &s); err != nil {
				return err
			}
			if s.Target != target || s.Model != model {
				return errors.New("state belongs to another target/model; retain original binding")
			}
			return nil
		}
		var random [16]byte
		rand.Read(random[:])
		raw, _ := json.Marshal(state{Owner: hex.EncodeToString(random[:]), Target: target, Model: model, Applied: map[string]bool{}})
		return b.Put([]byte("state"), raw)
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return e, nil
}
func (e *Engine) Close() error { return e.db.Close() }
func (e *Engine) load() (state, error) {
	var s state
	err := e.db.View(func(tx *bolt.Tx) error { return json.Unmarshal(tx.Bucket(bucket).Get([]byte("state")), &s) })
	return s, err
}
func (e *Engine) save(s state) error {
	return e.db.Update(func(tx *bolt.Tx) error {
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		return tx.Bucket(bucket).Put([]byte("state"), raw)
	})
}

// Sync uses an authenticated current snapshot, so missed/reordered events cannot
// undo a newer pause. Half-open remains paused until the gateway reports closed.
func (e *Engine) Sync(ctx context.Context, snapshot wallet.RuntimeStatus) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	s, err := e.load()
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(snapshot.Pauses))
	for _, p := range snapshot.Pauses {
		if p.ID == "" || (p.State != "paused" && p.State != "half_open") {
			return errors.New("invalid circuit snapshot")
		}
		ids = append(ids, p.ID)
	}
	if snapshot.StorageFailed {
		ids = append(ids, "storage-failed")
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		if !s.Owned {
			return nil
		}
		if s.Protocol == 2 && !s.Applied["pause_retries"] {
			if err := e.apply(ctx, &s, "pause_retries"); err != nil {
				return err
			}
		}
		if err := e.apply(ctx, &s, "resume_retries"); err != nil {
			return err
		}
		s.Owned = false
		s.Incident = ""
		s.Applied = map[string]bool{}
		return e.save(s)
	}
	raw, _ := json.Marshal(ids)
	digest := sha256.Sum256(raw)
	incident := hex.EncodeToString(digest[:])
	if s.Incident != incident {
		if s.Generation == ^uint64(0) {
			return errors.New("plugin generation exhausted")
		}
		s.Generation++
		s.Protocol = 1
		if controller, ok := e.controller.(OrderedController); ok && controller.WalletCommandVersion() == 2 {
			s.Protocol = 2
		}
		s.Incident = incident
		s.Applied = map[string]bool{}
		s.Owned = true
		if err := e.save(s); err != nil {
			return err
		}
	}
	for _, action := range []string{"pause_retries", "compact_context", "set_model"} {
		if err := e.apply(ctx, &s, action); err != nil {
			return err
		}
	}
	return nil
}
func (e *Engine) apply(ctx context.Context, s *state, action string) error {
	if s.Applied[action] {
		return nil
	}
	version := max(1, s.Protocol)
	command := Command{Version: version, Owner: s.Owner, Target: e.target, Action: action, Deadline: time.Now().Add(5 * time.Second)}
	if action == "set_model" {
		command.Model = e.model
	}
	command.ID = actionID(s.Owner, s.Generation, s.Incident, action, "")
	if version == 2 {
		command.Generation, command.Incident, command.Order = s.Generation, s.Incident, actionOrder(action)
		command.ID = actionID(command.Owner, command.Generation, command.Incident, action, command.Model)
	}
	child, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	receipt, err := e.controller.Apply(child, command)
	if err != nil {
		return err
	}
	if receipt.Version != command.Version || receipt.ID != command.ID || receipt.State != "applied" {
		return fmt.Errorf("agent action %s not confirmed applied", action)
	}
	s.Applied[action] = true
	return e.save(*s)
}

func actionID(owner string, generation uint64, incident, action, model string) string {
	input := fmt.Sprintf("%s/%d/%s/%s", owner, generation, incident, action)
	if model != "" {
		input += "/" + model
	}
	digest := sha256.Sum256([]byte(input))
	return hex.EncodeToString(digest[:])
}

func actionOrder(action string) uint8 {
	switch action {
	case "pause_retries":
		return 1
	case "compact_context":
		return 2
	case "set_model":
		return 3
	case "resume_retries":
		return 4
	}
	return 0
}
