package classify

import "testing"

func TestIsConfirmed(t *testing.T) {
	cases := []struct {
		ruleID string
		want   bool
	}{
		{"secrets-validated", true},
		{"traversal-confirmed", true},
		{"redis-write-demonstrated", true},
		{"SECRETS-VALIDATED", true},
		{"Traversal-Confirmed", true},
		{"exposed-env-file", false},
		{"CVE-2021-41773", false},
		{"open-port", false},
		{"path-secrets-to-admin", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsConfirmed(tc.ruleID); got != tc.want {
			t.Errorf("IsConfirmed(%q)=%v want %v", tc.ruleID, got, tc.want)
		}
	}
}

func TestTraversalClassify(t *testing.T) {
	domain, phase := Classify("traversal-confirmed")
	if domain != DomainWeb || phase != PhaseExploit {
		t.Fatalf("traversal-confirmed → (%s,%s), want (Web,Exploit)", domain, phase)
	}
}
