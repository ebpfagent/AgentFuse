package wallet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

type MaintenanceReport struct {
	Source         string            `json:"source"`
	Destination    string            `json:"destination,omitempty"`
	DryRun         bool              `json:"dry_run"`
	Published      bool              `json:"published"`
	Before         LedgerStatistics  `json:"before"`
	After          *LedgerStatistics `json:"after,omitempty"`
	RecoveredBytes int64             `json:"recovered_bytes,omitempty"`
}

// MaintainLedger performs an offline audit or publishes a verified compacted
// copy at a new path. The existing path remains the operator's authority.
func MaintainLedger(ctx context.Context, cfg Config, output string, apply bool) (MaintenanceReport, error) {
	return maintainLedger(ctx, cfg, output, apply, func(string) {})
}

func maintainLedger(ctx context.Context, cfg Config, output string, apply bool, checkpoint func(string)) (MaintenanceReport, error) {
	r := MaintenanceReport{Source: cfg.Ledger, Destination: output, DryRun: !apply}
	if apply && output == "" {
		return r, errors.New("compaction requires an explicit new output path")
	}
	info, err := os.Lstat(cfg.Ledger)
	if err != nil {
		return r, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return r, errors.New("maintenance source must be an existing regular wallet ledger")
	}
	if output != "" {
		if _, err := os.Lstat(output); err == nil {
			return r, errors.New("maintenance output already exists; choose a new path")
		} else if !errors.Is(err, os.ErrNotExist) {
			return r, err
		}
	}
	b, err := bolt.Open(cfg.Ledger, 0600, &bolt.Options{ReadOnly: !apply, Timeout: time.Second})
	if err != nil {
		if errors.Is(err, bolt.ErrTimeout) {
			return r, fmt.Errorf("wallet ledger %q is locked by another instance: %w", cfg.Ledger, err)
		}
		return r, err
	}
	l := &Ledger{db: b, cfg: cfg, now: time.Now}
	defer l.Close()
	r.Before, err = l.Statistics(true)
	if err != nil || !apply {
		return r, err
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	dir := filepath.Dir(output)
	tmp, err := os.CreateTemp(dir, ".wallet-compact-*")
	if err != nil {
		return r, err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Close(); err != nil {
		return r, err
	}
	destination, err := bolt.Open(name, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return r, err
	}
	err = bolt.Compact(destination, b, 16<<20)
	if err = errors.Join(err, destination.Close()); err != nil {
		return r, err
	}
	checkpoint("copy_complete")
	if err := ctx.Err(); err != nil {
		return r, err
	}
	destination, err = bolt.Open(name, 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return r, err
	}
	copied := &Ledger{db: destination, cfg: cfg, now: time.Now}
	copied.cfg.Ledger = name
	after, err := copied.Statistics(true)
	if err == nil {
		err = destination.View(func(tx *bolt.Tx) error {
			var first error
			for err := range tx.Check() {
				if first == nil {
					first = err
				}
			}
			return first
		})
	}
	if err = errors.Join(err, destination.Close()); err != nil {
		return r, err
	}
	r.After = &after
	if r.Before.LogicalSHA256 != after.LogicalSHA256 {
		return r, errors.New("compacted copy differs from original ledger records")
	}
	checkpoint("verified")
	if err := ctx.Err(); err != nil {
		return r, err
	}
	// Link publishes atomically without replacing any existing file.
	if err := os.Link(name, output); err != nil {
		return r, err
	}
	r.Published = true
	r.RecoveredBytes = r.Before.FileBytes - after.FileBytes
	checkpoint("published")
	parent, err := os.Open(dir)
	if err != nil {
		return r, err
	}
	return r, errors.Join(parent.Sync(), parent.Close())
}
