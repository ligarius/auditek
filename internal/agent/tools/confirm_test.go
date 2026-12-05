package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"auditek/internal/findings"
)

func confirmEnv(fs []findings.Finding) Env {
	env := testEnv()
	env.CurrentFindings = func() []findings.Finding { return fs }
	return env
}

func secretsServer(t *testing.T, body string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestConfirmSecretsHappy(t *testing.T) {
	srv := secretsServer(t, "STRIPE=sk_live_51H8xQ2eZvKYlo2CabcdEfGhIjKl\nDB=postgres://user:pass@db/x\n", nil)
	det := findings.Finding{ID: 1, ScanID: "scan-test", RuleID: "exposed-env-file", Target: srv.URL + "/.env", Severity: "critical"}
	r := NewRegistry(confirmEnv([]findings.Finding{det}))
	res, err := r.Execute(context.Background(), "confirm_secrets", json.RawMessage(fmt.Sprintf(`{"finding_id":1,"target":%q}`, srv.URL+"/.env")))
	if err != nil {
		t.Fatal(err)
	}
	if res.Confirms != 1 || len(res.Findings) != 1 || res.Findings[0].RuleID != "secrets-validated" {
		t.Fatalf("res=%+v", res)
	}
	if res.Findings[0].CVE != "" && res.Findings[0].Severity != "critical" {
		t.Fatal("severity")
	}
}

func TestConfirmSecretsUnknownFindingZeroIO(t *testing.T) {
	var hits atomic.Int32
	srv := secretsServer(t, "x", &hits)
	r := NewRegistry(confirmEnv(nil))
	_, err := r.Execute(context.Background(), "confirm_secrets", json.RawMessage(fmt.Sprintf(`{"finding_id":99,"target":%q}`, srv.URL+"/.env")))
	if err == nil {
		t.Fatal("finding inexistente aceptado")
	}
	if hits.Load() != 0 {
		t.Fatalf("hubo I/O: %d", hits.Load())
	}
}

func TestConfirmSecretsOutOfScopeZeroIO(t *testing.T) {
	var hits atomic.Int32
	srv := secretsServer(t, "x", &hits)
	_ = srv
	det := findings.Finding{ID: 1, ScanID: "scan-test", RuleID: "exposed-env-file", Target: "http://evil.com/.env"}
	r := NewRegistry(confirmEnv([]findings.Finding{det}))
	_, err := r.Execute(context.Background(), "confirm_secrets", json.RawMessage(`{"finding_id":1,"target":"http://evil.com/.env"}`))
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("err=%v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("hubo I/O: %d", hits.Load())
	}
}

func TestConfirmSecretsHostMismatch(t *testing.T) {
	srv := secretsServer(t, "x", nil)
	det := findings.Finding{ID: 1, ScanID: "scan-test", RuleID: "exposed-env-file", Target: srv.URL + "/.env"}
	r := NewRegistry(confirmEnv([]findings.Finding{det}))
	_, err := r.Execute(context.Background(), "confirm_secrets", json.RawMessage(`{"finding_id":1,"target":"http://evil.com/.env"}`))
	if err == nil {
		t.Fatal("host distinto aceptado")
	}
}

func TestConfirmSecretsNotConfirmable(t *testing.T) {
	det := findings.Finding{ID: 1, ScanID: "scan-test", RuleID: "open-port", Target: "127.0.0.1:80"}
	r := NewRegistry(confirmEnv([]findings.Finding{det}))
	_, err := r.Execute(context.Background(), "confirm_secrets", json.RawMessage(`{"finding_id":1,"target":"http://127.0.0.1:80"}`))
	if err == nil {
		t.Fatal("open-port confirmable por secrets")
	}
}

func TestConfirmSecretsNegativeNoFinding(t *testing.T) {
	srv := secretsServer(t, "nothing secret here", nil)
	det := findings.Finding{ID: 1, ScanID: "scan-test", RuleID: "exposed-env-file", Target: srv.URL + "/.env"}
	r := NewRegistry(confirmEnv([]findings.Finding{det}))
	res, err := r.Execute(context.Background(), "confirm_secrets", json.RawMessage(fmt.Sprintf(`{"finding_id":1,"target":%q}`, srv.URL+"/.env")))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 || res.Confirms != 0 {
		t.Fatalf("proof negativo emitió finding: %+v", res)
	}
}

func TestConfirmTraversalInheritsCVE(t *testing.T) {
	fakeFS := map[string]string{"etc/passwd": "root:x:0:0:proof:/root:/bin/sh\n"}
	mux := http.NewServeMux()
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		body, ok := fakeFS[filepath.Join("var/www/html", r.URL.Query().Get("file"))]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	det := findings.Finding{ID: 2, ScanID: "scan-test", RuleID: "CVE-2021-41773", CVE: "CVE-2021-41773", Target: "127.0.0.1:80", Severity: "critical"}
	r := NewRegistry(confirmEnv([]findings.Finding{det}))
	res, err := r.Execute(context.Background(), "confirm_path_traversal", json.RawMessage(fmt.Sprintf(`{"finding_id":2,"target":%q}`, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	if res.Confirms != 2 || len(res.Findings) != 1 {
		t.Fatalf("res=%+v", res)
	}
	f := res.Findings[0]
	if f.RuleID != "traversal-confirmed" || f.CVE != "CVE-2021-41773" {
		t.Fatalf("finding no hereda CVE: %+v", f)
	}
}

func TestIsConfirmation(t *testing.T) {
	r := NewRegistry(testEnv())
	if !r.IsConfirmation("confirm_secrets") || !r.IsConfirmation("confirm_path_traversal") {
		t.Fatal("confirm tools no marcadas")
	}
	if r.IsConfirmation("http_request") || r.IsConfirmation("web_rules") {
		t.Fatal("recon marcado como confirmación")
	}
}