package report

import (
	"strings"
	"testing"

	"auditek/internal/findings"
)

func TestRenderConfirmedBadge(t *testing.T) {
	fs := []findings.Finding{
		{RuleID: "secrets-validated", RuleName: "Secretos confirmados", Target: "http://x/.env", Severity: "critical"},
		{RuleID: "exposed-env-file", RuleName: ".env expuesto", Target: "http://x/.env", Severity: "critical"},
	}
	html, err := Render(BuildReportData("scan-x", "http://x", fs, ""))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, "CONFIRMADO") || !strings.Contains(html, "badge confirmed") {
		t.Fatal("badge CONFIRMADO ausente para finding confirmado")
	}
}

func TestRenderNoConfirmedForDetection(t *testing.T) {
	fs := []findings.Finding{{RuleID: "exposed-env-file", RuleName: ".env", Target: "http://x/.env", Severity: "critical"}}
	html, _ := Render(BuildReportData("scan-x", "http://x", fs, ""))
	if strings.Contains(html, "CONFIRMADO") {
		t.Fatal("detección marcada como confirmada")
	}
}

func TestSARIFStatus(t *testing.T) {
	fs := []findings.Finding{
		{RuleID: "traversal-confirmed", RuleName: "Traversal", Target: "http://x", Severity: "critical"},
		{RuleID: "open-port", RuleName: "Puerto", Target: "x:80", Severity: "info"},
	}
	b, err := BuildSARIF("scan-x", "http://x", fs)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "confirmed") || !strings.Contains(s, "detected") || !strings.Contains(s, "status") {
		t.Fatal("SARIF sin propiedad status confirmed/detected")
	}
}