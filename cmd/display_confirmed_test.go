package cmd

import (
	"strings"
	"testing"

	"auditek/internal/findings"
)

func TestDisplayConfirmedMarker(t *testing.T) {
	fs := []findings.Finding{
		{RuleID: "secrets-validated", RuleName: "Secretos confirmados", Target: "http://x/.env", Severity: "critical"},
	}
	out := captureStdout(func() { displayFindings(fs) })
	if !strings.Contains(out, "CONFIRMADO") {
		t.Fatal("marcador CONFIRMADO ausente en consola")
	}
}

func TestDisplayNoMarkerForDetection(t *testing.T) {
	fs := []findings.Finding{
		{RuleID: "exposed-env-file", RuleName: ".env expuesto", Target: "http://x/.env", Severity: "critical"},
	}
	out := captureStdout(func() { displayFindings(fs) })
	if strings.Contains(out, "CONFIRMADO") {
		t.Fatal("detección con marcador CONFIRMADO")
	}
}