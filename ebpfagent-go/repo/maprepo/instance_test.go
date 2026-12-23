package maprepo

import (
	"testing"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

func TestInstances(t *testing.T) {
	m := New()
	defer m.Shutdown(t.Context())
	for i, k := range []model.ProcessKey{{BootID: "b", TGID: 5, ProcessStartBoottimeNs: 1}, {BootID: "b", TGID: 5, ProcessStartBoottimeNs: 2}, {BootID: "c", TGID: 5, ProcessStartBoottimeNs: 1}} {
		e := model.AggregatedEvent{Comm: "worker", V2: &model.Metadata{Key: k}}
		if got, _ := m.Get(t.Context(), e.Subject()); got != nil {
			t.Fatal(got)
		}
		if err := m.Isolation(t.Context(), e.Subject(), "", i); err != nil {
			t.Fatal(err)
		}
		e.Comm = ""
		e.V2.TID = 57
		e.V2.StreamID = "other"
		c := uint64(45)
		e.V2.CgroupID = &c
		if got, _ := m.Get(t.Context(), e.Subject()); got == nil || got.State != i {
			t.Fatal(got)
		}
	}
	if got, _ := m.Get(t.Context(), model.Legacy("worker", 5)); got != nil {
		t.Fatal(got)
	}
}
