package findings

import "testing"

func TestValidateAndConvert(t *testing.T) {
	cases := []struct {
		name       string
		ef         ExternalFinding
		wantReason bool
	}{
		{"válido mínimo", ExternalFinding{RuleID: "r", RuleName: "R", Target: "t", Severity: "high"}, false},
		{"válido completo", ExternalFinding{RuleID: "r", RuleName: "R", Target: "t", Severity: "critical", CVE: "CVE-2021-41773", Impact: "i", Evidence: "e"}, false},
		{"severity info", ExternalFinding{RuleID: "r", RuleName: "R", Target: "t", Severity: "info"}, false},
		{"sin rule_id", ExternalFinding{RuleName: "R", Target: "t", Severity: "high"}, true},
		{"sin rule_name", ExternalFinding{RuleID: "r", Target: "t", Severity: "high"}, true},
		{"sin target", ExternalFinding{RuleID: "r", RuleName: "R", Severity: "high"}, true},
		{"severity inválida", ExternalFinding{RuleID: "r", RuleName: "R", Target: "t", Severity: "urgent"}, true},
		{"severity vacía", ExternalFinding{RuleID: "r", RuleName: "R", Target: "t"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, reason := tc.ef.ValidateAndConvert("scan-test")
			if tc.wantReason {
				if reason == "" {
					t.Fatalf("se esperaba motivo de rechazo, got finding %+v", f)
				}
				return
			}
			if reason != "" {
				t.Fatalf("rechazo inesperado: %s", reason)
			}
			if f.ScanID != "scan-test" || f.RuleID != tc.ef.RuleID || f.Target != tc.ef.Target || f.Severity != tc.ef.Severity {
				t.Fatalf("conversión incorrecta: %+v", f)
			}
			if f.Timestamp.IsZero() {
				t.Fatal("timestamp vacío")
			}
		})
	}
}