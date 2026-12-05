package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"auditek/internal/correlate"
	"auditek/internal/findings"
)

func vulnerableServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Server", "Apache/2.4.49")
		fmt.Fprint(w, "<html><body>sitio</body></html>")
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "DB_PASSWORD=secret123\nAPI_KEY=abc\n")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestWebRulesFindsEnvAndCVE(t *testing.T) {
	srv := vulnerableServer(t)
	r := NewRegistry(testEnv())
	res, err := r.Execute(context.Background(), "web_rules", json.RawMessage(`{"url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	hasEnv, hasCVE := false, false
	for _, f := range res.Findings {
		if f.RuleID == "exposed-env-file" {
			hasEnv = true
		}
		if f.CVE == "CVE-2021-41773" {
			hasCVE = true
		}
	}
	if !hasEnv || !hasCVE {
		t.Fatalf("env=%v cve=%v findings=%+v", hasEnv, hasCVE, res.Findings)
	}
}

// Los RuleIDs canónicos deben disparar las cadenas de correlate sin cambios.
func TestConvertCanonicalRuleIDsCorrelate(t *testing.T) {
	fs := []findings.Finding{
		{ScanID: "scan-test", RuleID: "exposed-env-file", RuleName: ".env", Target: "http://127.0.0.1/.env", Severity: "critical", Timestamp: time.Now()},
		{ScanID: "scan-test", RuleID: "exposed-admin-panel", RuleName: "Admin", Target: "http://127.0.0.1/admin", Severity: "medium", Timestamp: time.Now()},
	}
	derived := correlate.Correlate("scan-test", fs)
	found := false
	for _, f := range derived {
		if f.RuleID == "path-secrets-to-admin" {
			found = true
		}
	}
	if !found {
		t.Fatalf("correlate no derivó la cadena: %+v", derived)
	}
}
