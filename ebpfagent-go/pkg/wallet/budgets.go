package wallet

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	budgetBucket = []byte("budgets-v2")
	layoutKey    = []byte("layout-v2")
)

type budgetLayout struct {
	DayZone  string            `json:"day_zone,omitempty"`
	Sessions map[string]string `json:"sessions,omitempty"`
}

func (c Config) layout() budgetLayout {
	layout := budgetLayout{}
	if c.DailyLimit > 0 {
		layout.DayZone = c.location.String()
	}
	if len(c.Sessions) > 0 {
		layout.Sessions = make(map[string]string, len(c.Sessions))
		for id, s := range c.Sessions {
			layout.Sessions[id] = s.Project
		}
	}
	return layout
}

func (l *Ledger) checkLayout(meta, records *bolt.Bucket, create bool) error {
	layout := l.cfg.layout()
	if previous := meta.Get(layoutKey); previous != nil {
		var saved budgetLayout
		if err := json.Unmarshal(previous, &saved); err != nil {
			return err
		}
		if saved.DayZone != layout.DayZone || !maps.Equal(saved.Sessions, layout.Sessions) {
			return errors.New("budget layout differs from the saved day zone or session bindings")
		}
		return nil
	}
	if layout.DayZone != "" || len(layout.Sessions) > 0 {
		if k, _ := records.Cursor().First(); k != nil {
			return errors.New("existing unscoped attempts require a budget layout migration")
		}
	}
	if create {
		return putJSON(meta, layoutKey, layout)
	}
	return nil
}

type usageTotals struct {
	Spent     int64 `json:"spent_micros"`
	Unsettled int64 `json:"unsettled_micros"`
}

func (u usageTotals) apply(spent, reserved int64) (usageTotals, error) {
	if u.Spent < 0 || u.Unsettled < 0 || spent < -u.Spent || reserved < -u.Unsettled ||
		(spent > 0 && spent > math.MaxInt64-u.Spent) ||
		(reserved > 0 && reserved > math.MaxInt64-u.Unsettled) {
		return u, errors.New("invalid budget balance adjustment")
	}
	u.Spent += spent
	u.Unsettled += reserved
	if u.Spent > math.MaxInt64-u.Unsettled {
		return u, errors.New("budget balance overflow")
	}
	return u, nil
}

type budgetLimit struct {
	Key   string
	Limit int64
}

type BudgetStatus struct {
	Key string `json:"key"`
	usageTotals
	Limit     int64 `json:"limit_micros"`
	Available int64 `json:"available_micros"`
	OverLimit int64 `json:"over_limit_micros"`
}

func (s BudgetStatus) exhausted() bool {
	return s.Available == 0
}

func (l *Ledger) day(at time.Time) string {
	if l.cfg.DailyLimit == 0 {
		return ""
	}
	return at.In(l.cfg.location).Format(time.DateOnly)
}

func (l *Ledger) assign(scope string, at time.Time) (attempt, error) {
	if len(l.cfg.Sessions) == 0 && scope == "" {
		return attempt{Day: l.day(at)}, nil
	}
	session, ok := l.cfg.Sessions[scope]
	if !ok {
		return attempt{}, errors.New("unknown or missing session binding")
	}
	return attempt{Project: session.Project, Session: scope, Day: l.day(at)}, nil
}

func (l *Ledger) limits(a attempt) []budgetLimit {
	list := make([]budgetLimit, 0, 3)
	if a.Project != "" {
		list = append(list, budgetLimit{"project/" + a.Project, l.cfg.Projects[a.Project]},
			budgetLimit{"session/" + a.Session, l.cfg.Sessions[a.Session].Limit})
	}
	if a.Day != "" {
		list = append(list, budgetLimit{"day/" + a.Day, l.cfg.DailyLimit})
	}
	return list
}

func readUsage(b *bolt.Bucket, key string) (usageTotals, error) {
	var u usageTotals
	if b != nil {
		if raw := b.Get([]byte(key)); raw != nil {
			if err := json.Unmarshal(raw, &u); err != nil {
				return u, err
			}
			if u.Spent < 0 || u.Unsettled < 0 || u.Spent > math.MaxInt64-u.Unsettled {
				return u, errors.New("invalid scoped budget counter")
			}
		}
	}
	return u, nil
}

func limitStatus(b *bolt.Bucket, limit budgetLimit, outstanding int64) (BudgetStatus, error) {
	u, err := readUsage(b, limit.Key)
	if err != nil {
		return BudgetStatus{}, err
	}
	if isDay(limit.Key) {
		// Every unresolved attempt remains a liability on subsequent days.
		u.Unsettled = outstanding
	}
	return BudgetStatus{Key: limit.Key, Limit: limit.Limit, usageTotals: u,
		Available: max(0, limit.Limit-u.Spent-u.Unsettled),
		OverLimit: max(0, u.Spent+u.Unsettled-limit.Limit)}, nil
}

func isDay(key string) bool { return len(key) >= 4 && key[:4] == "day/" }

func (l *Ledger) checkReserve(b *bolt.Bucket, a attempt, outstanding, amount int64) error {
	for _, limit := range l.limits(a) {
		s, err := limitStatus(b, limit, outstanding)
		if err != nil {
			return err
		}
		if amount > s.Available {
			return fmt.Errorf("%w: %s", errBudget, s.Key)
		}
	}
	return nil
}

func (l *Ledger) adjustBudgets(b *bolt.Bucket, a attempt, spent, reserved int64) error {
	for _, limit := range l.limits(a) {
		u, err := readUsage(b, limit.Key)
		if err != nil {
			return err
		}
		delta := reserved
		if isDay(limit.Key) {
			delta = 0
		}
		u, err = u.apply(spent, delta)
		if err != nil {
			return err
		}
		if err := putJSON(b, []byte(limit.Key), u); err != nil {
			return err
		}
	}
	return nil
}

func (l *Ledger) scopedStatus(b *bolt.Bucket, at time.Time, outstanding int64) ([]BudgetStatus, error) {
	var limits []budgetLimit
	if day := l.day(at); day != "" {
		limits = append(limits, budgetLimit{"day/" + day, l.cfg.DailyLimit})
	}
	for _, id := range slices.Sorted(maps.Keys(l.cfg.Projects)) {
		limits = append(limits, budgetLimit{"project/" + id, l.cfg.Projects[id]})
	}
	for _, id := range slices.Sorted(maps.Keys(l.cfg.Sessions)) {
		limits = append(limits, budgetLimit{"session/" + id, l.cfg.Sessions[id].Limit})
	}
	out := make([]BudgetStatus, 0, len(limits))
	for _, limit := range limits {
		status, err := limitStatus(b, limit, outstanding)
		if err != nil {
			return nil, err
		}
		out = append(out, status)
	}
	return out, nil
}
