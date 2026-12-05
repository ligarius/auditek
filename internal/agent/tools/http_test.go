package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHTTPRequestBasics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49")
		fmt.Fprint(w, "hola mundo")
	}))
	defer srv.Close()

	r := NewRegistry(testEnv())
	res, err := r.Execute(context.Background(), "http_request", json.RawMessage(`{"url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	out := res.Output.(httpOutput)
	if out.Status != 200 || out.Body != "hola mundo" {
		t.Fatalf("out=%+v", out)
	}
	foundApache := false
	for _, fp := range out.Fingerprints {
		if fp.Product == "apache" && fp.Version == "2.4.49" {
			foundApache = true
		}
	}
	if !foundApache {
		t.Fatalf("fingerprints: %+v", out.Fingerprints)
	}
	if len(res.Assets) == 0 {
		t.Fatal("sin assets")
	}
}

func TestHTTPRequestNoFollowRedirects(t *testing.T) {
	var okHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ok", http.StatusFound)
	})
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		okHits.Add(1)
		fmt.Fprint(w, "destino")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	r := NewRegistry(testEnv())
	res, err := r.Execute(context.Background(), "http_request", json.RawMessage(`{"url":"`+srv.URL+`/redir"}`))
	if err != nil {
		t.Fatal(err)
	}
	out := res.Output.(httpOutput)
	if out.Status != 302 || out.Location != "/ok" {
		t.Fatalf("out=%+v", out)
	}
	if okHits.Load() != 0 {
		t.Fatal("siguió el redirect")
	}
}

func TestHTTPRequestMethodWhitelist(t *testing.T) {
	r := NewRegistry(testEnv())
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		_, err := r.Execute(context.Background(), "http_request", json.RawMessage(fmt.Sprintf(`{"url":"http://127.0.0.1","method":%q}`, m)))
		if err == nil || !strings.Contains(err.Error(), "method no permitido") {
			t.Fatalf("method %s aceptado: %v", m, err)
		}
	}
}

func TestHTTPRequestTruncation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("A", 20<<10))
	}))
	defer srv.Close()

	r := NewRegistry(testEnv())
	res, err := r.Execute(context.Background(), "http_request", json.RawMessage(`{"url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("no marcó truncado")
	}
	if len(res.Output.(httpOutput).Body) != 8<<10 {
		t.Fatal("body no capeado a 8KB")
	}
}
