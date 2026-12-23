package redisrepo

import (
	"testing"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
)

func TestNamespaces(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range []model.Subject{model.Legacy("a", 5), {ProcessKey: model.ProcessKey{BootID: "a", TGID: 5}}, {ProcessKey: model.ProcessKey{BootID: "b", TGID: 5}}, {ProcessKey: model.ProcessKey{BootID: "a", TGID: 5, ProcessStartBoottimeNs: 1}}} {
		if seen[keyName(k)] {
			t.Fatal(k)
		}
		seen[keyName(k)] = true
	}
}
