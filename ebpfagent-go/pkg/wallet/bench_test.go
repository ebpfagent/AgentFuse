package wallet

import (
	"fmt"
	"math"
	"path/filepath"
	"testing"
)

func BenchmarkBudgetTransaction(b *testing.B) {
	for _, sessions := range []int{1, 64} {
		b.Run(fmt.Sprintf("sessions=%d", sessions), func(b *testing.B) {
			cfg := Config{Scope: "bench", Currency: "USD", Ledger: filepath.Join(b.TempDir(), "wallet.db"),
				Limit: math.MaxInt64, DailyLimit: math.MaxInt64,
				Projects: map[string]int64{"work": math.MaxInt64}, Sessions: make(map[string]Session)}
			price := Price{InputRate: 1_000_000, OutputRate: 1_000_000, InputBound: 100, OutputBound: 30}
			ids := make([]string, sessions)
			for i := range ids {
				ids[i] = fmt.Sprintf("session-%d", i)
				cfg.Sessions[ids[i]] = Session{Project: "work", Limit: math.MaxInt64}
			}
			l, err := OpenLedger(cfg, "gateway")
			if err != nil {
				b.Fatal(err)
			}
			defer l.Close()
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				id := newID()
				if err := l.reserve(id, "demo", price, 130, ids[i%sessions]); err != nil {
					b.Fatal(err)
				}
				if err := l.settle(id, 45, false); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
