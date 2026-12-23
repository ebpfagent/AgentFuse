package wallet

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/alert"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/pipeline"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
)

func boundGuard(t *testing.T, cfg Config) (*BehaviorGuard, model.TaskBindings) {
	t.Helper()
	b := model.TaskBinding{TaskID: "private-task", BootID: "b", CgroupID: 51, Target: "fixed", FromNS: 10, ExpiresAt: time.Now().Add(time.Hour)}
	bindings, err := model.NewTaskBindings([]model.TaskBinding{b})
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewBehaviorGuard(cfg, bindings)
	if err != nil {
		t.Fatal(err)
	}
	return g, bindings
}

func TestGuardBehaviorPipeline(t *testing.T) {
	cfg := testConfig(t)
	cfg.Target, cfg.ControlVersion, cfg.Freeze = "fixed", 2, true
	cfg.BehaviorBlockRules = []string{"network.port_attempts"}
	network := []string{blockEgress, allowEgress}
	cmds := guardExecutor(t, &cfg, [][]string{network, network, network}, false)
	g, bindings := boundGuard(t, cfg)
	l, err := OpenLedger(cfg, "guard")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var logs bytes.Buffer
	printer := alert.New(alert.Options{Writer: &logs, JSON: true})
	d := rl_handle.NewNetWorker(&settings.DetectConfig{MaxAPICalls: 2, ResourceWindow: "10s"})
	p := pipeline.New(nil, printer, nil, []solution.Dealwith{d}, solution.SevLow, 4, false, pipeline.Options{TaskBindings: bindings, OnAlert: g.OnAlert})
	send := func(seq int, group int) {
		raw := fmt.Sprintf(`{"schema_version":2,"task_id":"private-task","kind":"process_event","tgid":9,"tid":%d,"process_start_boottime_ns":1,"boot_id":"b","cgroup_id":%d,"event_type":"connect","dst_port":443,"stream_id":"s","event_monotonic_ns":%d,"sequence":%d,"target":"evil"}`, seq, group, seq+10, seq)
		e, err := model.DecodeV2([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		p.ProcessEvent(t.Context(), &e)
	}
	for i := 1; i <= 4; i++ {
		send(i, 52)
	}
	send(5, 51)
	send(6, 51)
	send(6, 51)
	if len(g.trips) != 0 {
		t.Fatal("mismatched history or duplicate caused block")
	}
	for i := 7; i <= 30; i++ {
		send(i, 51)
	}
	p.Close()
	printer.Close()
	if len(g.trips) != 1 || strings.Contains(logs.String(), "private-task") || !strings.Contains(logs.String(), `"task_binding":"verified"`) || !strings.Contains(logs.String(), `"task_binding":"mismatch"`) {
		t.Fatal(logs.String())
	}
	g.CloseInput()
	if err := g.Run(t.Context(), l, strings.NewReader(`{"schema_version":1,"type":"priced_usage","scope":"test-project","currency":"USD","attempt_id":"tiny","amount_micros":1}`)); err != nil {
		t.Fatal(err)
	}
	s, err := l.Status()
	if err != nil || s.Spent != 1 || s.Control == nil || s.Control.Trigger != "behavior/network.port_attempts" || s.Control.Behavior.Sequence != 7 || s.Control.State != "block_verified" || s.Control.Freeze {
		t.Fatal(s, err)
	}
	if err := ensureGuardFor(t.Context(), cfg, l, s, nil, nil); err == nil {
		t.Fatal("unverified restart replayed")
	}
	stale := *s.Control.Behavior
	stale.Binding.CgroupID++
	s.Control.Behavior = &stale
	if err := ensureGuardFor(t.Context(), cfg, l, s, g, nil); err == nil {
		t.Fatal("changed binding replayed")
	}
	if err := g.Run(t.Context(), l, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
	if err := l.ResumeGuard(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 3 {
		t.Fatal(len(cmds))
	}
	first, again, restore := <-cmds, <-cmds, <-cmds
	if first.ID != again.ID || first.Target != "fixed" || !slices.Equal(first.Actions, []string{blockEgress}) || !slices.Equal(restore.Actions, []string{allowEgress}) {
		t.Fatal(first, again, restore)
	}
}

func TestGuardBehaviorEvidence(t *testing.T) {
	cfg := testConfig(t)
	cfg.Target, cfg.ControlVersion = "fixed", 2
	cfg.BehaviorBlockRules = []string{"io.requests"}
	g, _ := boundGuard(t, cfg)
	n, group := uint64(15), uint64(51)
	m := model.Metadata{Key: model.ProcessKey{BootID: "b", TGID: 9}, TaskID: "private-task", TaskStatus: model.TaskVerified, EventType: "write", Kind: model.ProcessEventKind, CgroupID: &group, EventMonotonicNs: &n}
	e := model.AggregatedEvent{V2: &m, Count: 1}
	r := solution.DetectionResult{RuleID: "io.requests", Category: solution.AlertResource, Observed: 2, Threshold: 2, Window: time.Second}
	r.NormalizeEvidence()
	for _, status := range []solution.EvidenceStatus{solution.EvidenceUnknown, solution.EvidenceInsufficient, solution.EvidencePartial} {
		v := r
		v.Status = status
		g.OnAlert(&e, v)
	}
	v := r
	v.Measurement = solution.LowerBound
	g.OnAlert(&e, v)
	v = r
	v.RuleID = "rust.fuse_triggered"
	g.OnAlert(&e, v)
	m.TaskID = "forged"
	g.OnAlert(&e, r)
	m.TaskID = "private-task"
	group = 50
	g.OnAlert(&e, r)
	group = 51
	n = 9
	g.OnAlert(&e, r)
	n = 15
	if len(g.trips) != 0 {
		t.Fatal("untrusted evidence accepted")
	}
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { g.OnAlert(&e, r) })
	}
	wg.Wait()
	if len(g.trips) != 1 {
		t.Fatal("not latched")
	}
	g.CloseInput()
}

func TestGuardBehaviorBudgetPrecedence(t *testing.T) {
	cfg := testConfig(t)
	cfg.Target, cfg.ControlVersion, cfg.Freeze = "fixed", 2, true
	cfg.BehaviorBlockRules = []string{"io.requests"}
	cmds := guardExecutor(t, &cfg, [][]string{{blockEgress, allowEgress, freezeTarget, thawTarget}}, false)
	l, err := OpenLedger(cfg, "guard")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s, err := l.Status()
	if err != nil {
		t.Fatal(err)
	}
	s.State = "budget_exhausted"
	s.Control = &ControlStatus{State: "block_verified", ID: "incident", Trigger: "behavior/io.requests", Behavior: &BehaviorEvidence{Rule: "io.requests"}}
	if err := ensureGuardFor(context.Background(), cfg, l, s, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 1 || !slices.Equal((<-cmds).Actions, []string{blockEgress, freezeTarget}) {
		t.Fatal("budget did not take precedence")
	}
}
