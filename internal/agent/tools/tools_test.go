package tools

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"auditek/internal/findings"
	"auditek/internal/scope"
)

func testScope() *scope.Scope {
	return &scope.Scope{
		AuthorizedBy: "test", DateSigned: "2026-01-01",
		Targets:  []scope.Target{{Domain: "example.com", Subdomains: true}, {IPRange: "127.0.0.0/8"}},
		Excluded: []string{"bad.example.com"},
	}
}

func testEnv() Env {
	return Env{Scope: testScope(), ScanID: "scan-test", RulesDir: "../../../rules", DelayMs: 0, MaxProbesPerCall: 4096}
}

func TestGuardTable(t *testing.T) {
	env := testEnv()
	cases := []struct {
		target string
		ok     bool
	}{
		{"example.com", true},
		{"sub.example.com", true},
		{"http://example.com:8080/x", true},
		{"127.0.0.1", true},
		{"127.0.0.1:8080", true},
		{"http://127.0.0.1:8080/.env", true},
		{"evil.com", false},
		{"http://evil.com/x", false},
		{"bad.example.com", false},
		{"sub.bad.example.com", false},
		{"10.0.0.1", false},
		{"192.168.1.1", false},
	}
	for _, tc := range cases {
		err := Guard(env, tc.target)
		if tc.ok && err != nil {
			t.Errorf("Guard(%q) rechazó: %v", tc.target, err)
		}
		if !tc.ok && !errors.Is(err, ErrOutOfScope) {
			t.Errorf("Guard(%q) = %v, se esperaba ErrOutOfScope", tc.target, err)
		}
	}
}

// El guard debe rechazar ANTES de cualquier I/O: el servidor cuenta requests.
func TestExecuteOutOfScopeZeroIO(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	env := testEnv()
	env.Scope = &scope.Scope{AuthorizedBy: "t", DateSigned: "2026-01-01", Targets: []scope.Target{{Domain: "example.com"}}}
	r := NewRegistry(env)
	_, err := r.Execute(context.Background(), "http_request", json.RawMessage(`{"url":"`+srv.URL+`"}`))
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("err=%v, se esperaba ErrOutOfScope", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("hubo I/O con target no autorizado: %d requests", hits.Load())
	}

	// con scope que sí autoriza 127.0.0.1, la request ocurre
	r2 := NewRegistry(testEnv())
	if _, err := r2.Execute(context.Background(), "http_request", json.RawMessage(`{"url":"`+srv.URL+`"}`)); err != nil {
		t.Fatalf("in-scope rechazado: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("requests=%d", hits.Load())
	}
}

func TestRegistryUnknownToolAndStrictArgs(t *testing.T) {
	r := NewRegistry(testEnv())
	if _, err := r.Execute(context.Background(), "shell", json.RawMessage("{}")); err == nil {
		t.Fatal("tool desconocida aceptada")
	}
	if _, err := r.Execute(context.Background(), "http_request", json.RawMessage(`{"url":"http://127.0.0.1","cmd":"rm"}`)); err == nil {
		t.Fatal("campo desconocido aceptado")
	}
	cat := r.Catalog()
	if len(cat) != 12 {
		t.Fatalf("catálogo: %d tools", len(cat))
	}
	for i := 1; i < len(cat); i++ {
		if cat[i-1].Name >= cat[i].Name {
			t.Fatal("catálogo no ordenado")
		}
	}
}

func TestRiskScore(t *testing.T) {
	env := testEnv()
	env.CurrentFindings = func() []findings.Finding {
		return []findings.Finding{{RuleID: "exposed-env-file", Severity: "critical"}}
	}
	r := NewRegistry(env)
	res, err := r.Execute(context.Background(), "risk_score", json.RawMessage("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Output == nil {
		t.Fatal("sin score")
	}
}
