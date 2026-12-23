package wallet

import (
	"encoding/json"
	"fmt"

	bolt "go.etcd.io/bbolt"
)

// Independently recompute global and every scoped balance from the durable
// attempts within one read transaction, while concurrent writers are running.
func auditSoakLedger(l *Ledger) error {
	return l.db.View(func(tx *bolt.Tx) error {
		total, err := l.readTotals(tx)
		if err != nil {
			return err
		}
		var global usageTotals
		expected := map[string]usageTotals{}
		err = tx.Bucket(attempts).ForEach(func(_, raw []byte) error {
			var a attempt
			if err := json.Unmarshal(raw, &a); err != nil {
				return err
			}
			spent, reserved := a.Amount, int64(0)
			if a.State == "reserved" {
				spent, reserved = 0, a.Amount
			}
			var err error
			global, err = global.apply(spent, reserved)
			if err != nil {
				return err
			}
			for _, limit := range l.limits(a) {
				r := reserved
				if isDay(limit.Key) {
					r = 0
				}
				v, err := expected[limit.Key].apply(spent, r)
				if err != nil {
					return err
				}
				expected[limit.Key] = v
			}
			return nil
		})
		if err != nil {
			return err
		}
		if global != total.usageTotals {
			return fmt.Errorf("global balance mismatch: attempts=%+v totals=%+v", global, total.usageTotals)
		}
		for key, want := range expected {
			got, err := readUsage(tx.Bucket(budgetBucket), key)
			if err != nil {
				return err
			}
			if got != want {
				return fmt.Errorf("scoped balance mismatch %s: %+v != %+v", key, got, want)
			}
		}
		return tx.Bucket(budgetBucket).ForEach(func(key, _ []byte) error {
			got, err := readUsage(tx.Bucket(budgetBucket), string(key))
			if err != nil {
				return err
			}
			if got != expected[string(key)] {
				return fmt.Errorf("orphaned counter %s", key)
			}
			return nil
		})
	})
}
