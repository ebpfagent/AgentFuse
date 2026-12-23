package maprepo

import (
	"context"
	"testing"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

func BenchmarkIsolation(b *testing.B) {
	for _, n := range []uint32{128, 16384} {
		name := "resident"
		if n > 4096 {
			name = "churn"
		}
		b.Run(name, func(b *testing.B) {
			m := New()
			defer m.Shutdown(context.Background())
			b.ReportAllocs()
			for i := range b.N {
				m.Isolation(context.Background(), model.Legacy("cli", uint32(i)%n+1), "", 0)
			}
		})
	}
}
