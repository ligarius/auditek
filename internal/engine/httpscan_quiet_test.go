package engine

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func captureStdout(fn func()) string {
	orig := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = orig
	out, _ := io.ReadAll(r)
	return string(out)
}

func TestScanQuietSilencesStdout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "contenido de prueba")
	}))
	defer srv.Close()

	rules := []Rule{{
		ID:   "test-word",
		Info: Info{Name: "Palabra de prueba", Severity: "info"},
		Type: "http",
		HTTP: []HTTPRequest{{
			Method:   "GET",
			Path:     []string{"{{BaseURL}}/"},
			Matchers: []Matcher{{Type: "word", Part: "body", Words: []string{"contenido"}}},
		}},
	}}

	var loud, quiet []Finding
	loudOut := captureStdout(func() {
		loud = NewHTTPScanner(rules, 0, nil).Scan(srv.URL)
	})
	quietOut := captureStdout(func() {
		s := NewHTTPScanner(rules, 0, nil)
		s.Quiet = true
		quiet = s.Scan(srv.URL)
	})

	if quietOut != "" {
		t.Fatalf("Quiet=true imprimió: %q", quietOut)
	}
	for _, want := range []string{"Iniciando escaneo", "[2/3]", "Finalizando"} {
		if !strings.Contains(loudOut, want) {
			t.Errorf("Quiet=false perdió %q", want)
		}
	}
	if len(loud) == 0 || len(loud) != len(quiet) {
		t.Fatalf("findings difieren: loud=%d quiet=%d", len(loud), len(quiet))
	}
	for i := range loud {
		if loud[i].RuleID != quiet[i].RuleID {
			t.Errorf("RuleID distinto en %d: %s vs %s", i, loud[i].RuleID, quiet[i].RuleID)
		}
	}
}