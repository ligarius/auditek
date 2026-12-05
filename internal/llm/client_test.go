package llm

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func okBody(content string, withUsage bool) string {
	usage := ""
	if withUsage {
		usage = `,"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}`
	}
	return fmt.Sprintf(`{"choices":[{"message":{"role":"assistant","content":%q}}]%s}`, content, usage)
}

func fastClient(url, key string) *Client {
	c := New(Config{BaseURL: url, APIKey: key, Model: "test-model", Timeout: 5 * time.Second, MaxRetries: 3})
	c.retryBase = time.Millisecond
	return c
}

func TestChatOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Errorf("path inesperado: %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer sk-test" {
			t.Errorf("auth header: %q", got)
		}
		fmt.Fprint(w, okBody("hola", true))
	}))
	defer srv.Close()

	content, usage, err := fastClient(srv.URL, "sk-test").Chat(context.Background(), []Message{{Role: "user", Content: "x"}})
	if err != nil {
		t.Fatal(err)
	}
	if content != "hola" || usage.TotalTokens != 15 || usage.Estimated {
		t.Fatalf("content=%q usage=%+v", content, usage)
	}
}

func TestChatRetry429ThenOK(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":{"message":"rate limited"}}`)
			return
		}
		fmt.Fprint(w, okBody("ok", true))
	}))
	defer srv.Close()

	content, _, err := fastClient(srv.URL, "k").Chat(context.Background(), nil)
	if err != nil || content != "ok" || n.Load() != 2 {
		t.Fatalf("content=%q err=%v requests=%d", content, err, n.Load())
	}
}

func TestChatRetry5xx(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) <= 2 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, okBody("ok", true))
	}))
	defer srv.Close()

	_, _, err := fastClient(srv.URL, "k").Chat(context.Background(), nil)
	if err != nil || n.Load() != 3 {
		t.Fatalf("err=%v requests=%d", err, n.Load())
	}
}

func TestChat401NoRetry(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":{"message":"invalid key"}}`)
	}))
	defer srv.Close()

	_, _, err := fastClient(srv.URL, "k").Chat(context.Background(), nil)
	if err == nil || n.Load() != 1 || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err=%v requests=%d", err, n.Load())
	}
}

func TestChatUsageEstimated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, okBody("respuesta sin usage", false))
	}))
	defer srv.Close()

	_, usage, err := fastClient(srv.URL, "k").Chat(context.Background(), []Message{{Role: "user", Content: "pregunta"}})
	if err != nil || !usage.Estimated || usage.TotalTokens == 0 {
		t.Fatalf("err=%v usage=%+v", err, usage)
	}
}

func TestChatContextCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		fmt.Fprint(w, okBody("tarde", true))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, _, err := fastClient(srv.URL, "k").Chat(ctx, nil)
	if err == nil {
		t.Fatal("se esperaba error de cancelación")
	}
}

func TestChatRedactsAPIKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":{"message":"key sk-secret-123 rejected"}}`)
	}))
	defer srv.Close()

	_, _, err := fastClient(srv.URL, "sk-secret-123").Chat(context.Background(), nil)
	if err == nil || strings.Contains(err.Error(), "sk-secret-123") || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("la key no fue redactada: %v", err)
	}
}

func TestChatMalformedJSONNoRetry(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		fmt.Fprint(w, "<html>proxy error</html>")
	}))
	defer srv.Close()

	_, _, err := fastClient(srv.URL, "k").Chat(context.Background(), nil)
	if err == nil || n.Load() != 1 {
		t.Fatalf("err=%v requests=%d", err, n.Load())
	}
}
