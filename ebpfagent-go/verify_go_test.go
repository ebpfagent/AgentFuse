package main

import (
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/wallet"
)

func testReport(at time.Time, result string) string {
	return fmt.Sprintf(`{"Time":"%[1]s","Action":"run","Package":"sample/pkg","Test":"TestBuild"}
{"Time":"%[1]s","Action":"%[2]s","Package":"sample/pkg","Test":"TestBuild"}
{"Time":"%[1]s","Action":"%[2]s","Package":"sample/pkg"}
`, at.UTC().Format(time.RFC3339Nano), result)
}
func TestTrustedReports(t *testing.T) {
	now := time.Now()
	session := wallet.Session{CheckID: "TestBuild", CheckPackage: "sample/pkg"}
	valid := testReport(now, "pass")
	for _, bad := range []string{valid + valid, "", testReport(now, "skip"), strings.ReplaceAll(valid, "sample/pkg", "elsewhere"), strings.ReplaceAll(valid, "TestBuild", "TestOther"), testReport(now.Add(-time.Hour), "pass"), strings.Replace(valid, `"Package":"sample/pkg"}`, `"Package":"sample/pkg","Output":"ok (cached)"}`, 1)} {
		if _, err := goEvidence(strings.NewReader(bad), session, now.Add(-time.Minute)); err == nil {
			t.Fatal("accepted invalid test report", bad)
		}
	}
}
func TestVerifyGoAgainstLocalGateway(t *testing.T) {
	t.Setenv("WALLET_TEST_ADMIN", "local-admin-token-000000000000000")
	t.Setenv("WALLET_TEST_SESSION", "local-session-token-0000000000000")
	cfg := wallet.Config{Scope: "sample", Currency: "USD", Ledger: filepath.Join(t.TempDir(), "verify.db"), Limit: 1000, Listen: "127.0.0.1:8765",
		Projects: map[string]int64{"p": 1000}, Sessions: map[string]wallet.Session{"dev": {TaskID: "t", CheckID: "TestBuild", CheckPackage: "sample/pkg", TokenEnv: "WALLET_TEST_SESSION", Project: "p", Limit: 1000}},
		Routes: map[string]string{"responses": "http://127.0.0.1:9000/v1/responses"}, Models: map[string]wallet.Price{"demo": {InputBound: 10, OutputBound: 10, InputRate: 1000}},
		Recovery: wallet.RecoveryConfig{AdminTokenEnv: "WALLET_TEST_ADMIN", Automatic: true}}
	l, err := wallet.OpenLedger(cfg, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	handler, err := wallet.NewGateway(cfg, l)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()
	cfg.Listen = strings.TrimPrefix(srv.URL, "http://")
	time.Sleep(5 * time.Millisecond)
	if err := verifyGo(t.Context(), cfg, "dev", strings.NewReader(testReport(time.Now(), "fail"))); err == nil || err.Error() != "recorded failed check" {
		t.Fatal("missing failure:", err)
	}
	time.Sleep(5 * time.Millisecond)
	report := testReport(time.Now(), "pass")
	if err := verifyGo(t.Context(), cfg, "dev", strings.NewReader(report)); err != nil {
		t.Fatal(err)
	}
	if err := verifyGo(t.Context(), cfg, "dev", strings.NewReader(report)); err == nil {
		t.Fatal("replayed test result accepted")
	}
}
