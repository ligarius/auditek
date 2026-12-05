package tools

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"auditek/internal/engine"
	"auditek/internal/scope"
)

type HTTPRequest struct{}

func (HTTPRequest) Name() string { return "http_request" }
func (HTTPRequest) Describe() string {
	return `Petición GET/HEAD/OPTIONS a una URL del objetivo: status, headers, snippet de body, TLS/cert y fingerprints. No sigue redirects (Location queda como asset candidato). Args: {"url":"http://host:puerto/path","method":"GET","headers":{"K":"V"}}`
}
func (HTTPRequest) ClassFor(json.RawMessage, Env) Class { return ClassRecon }

type httpRequestArgs struct {
	URL     string            `json:"url"`
	Method  string            `json:"method,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

func parseHTTPRequest(raw json.RawMessage) (httpRequestArgs, error) {
	var a httpRequestArgs
	if err := parseArgs(raw, &a); err != nil {
		return a, err
	}
	u, err := url.Parse(a.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return a, fmt.Errorf("url debe ser http(s) absoluta: %q", a.URL)
	}
	if a.Method == "" {
		a.Method = "GET"
	}
	switch a.Method {
	case "GET", "HEAD", "OPTIONS":
	default:
		return a, fmt.Errorf("method no permitido: %q (solo GET/HEAD/OPTIONS)", a.Method)
	}
	return a, nil
}

func (HTTPRequest) Validate(raw json.RawMessage, env Env) ([]string, error) {
	a, err := parseHTTPRequest(raw)
	if err != nil {
		return nil, err
	}
	return []string{a.URL}, nil
}

type httpOutput struct {
	URL          string               `json:"url"`
	Status       int                  `json:"status"`
	Headers      map[string]string    `json:"headers"`
	Body         string               `json:"body_snippet"`
	TLSVersion   string               `json:"tls_version,omitempty"`
	Cert         *engine.CertInfo     `json:"cert,omitempty"`
	Location     string               `json:"location,omitempty"`
	Fingerprints []engine.Fingerprint `json:"fingerprints,omitempty"`
}

func (HTTPRequest) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	a, err := parseHTTPRequest(raw)
	if err != nil {
		return Result{}, err
	}
	if err := Guard(env, a.URL); err != nil {
		return Result{}, err
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	req, err := http.NewRequestWithContext(ctx, a.Method, a.URL, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("User-Agent", "auditek-agent-recon")
	for k, v := range a.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("request falló: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Result{}, err
	}

	headers := map[string]string{}
	for k := range resp.Header {
		headers[k] = resp.Header.Get(k)
	}
	out := httpOutput{URL: a.URL, Status: resp.StatusCode, Headers: headers, Location: resp.Header.Get("Location")}
	truncated := false
	bodyStr := string(body)
	if len(bodyStr) > 8<<10 {
		bodyStr = bodyStr[:8<<10]
		truncated = true
	}
	out.Body = bodyStr
	if resp.TLS != nil {
		out.TLSVersion = tlsVersionName(resp.TLS.Version)
		if len(resp.TLS.PeerCertificates) > 0 {
			c := resp.TLS.PeerCertificates[0]
			out.Cert = &engine.CertInfo{
				Subject: c.Subject.String(), Issuer: c.Issuer.String(),
				NotAfter: c.NotAfter, SelfSigned: c.Subject.String() == c.Issuer.String(),
			}
		}
	}
	out.Fingerprints = engine.ExtractFingerprints(&engine.Response{
		StatusCode: resp.StatusCode, Body: string(body), Headers: headers,
		TLSVersion: out.TLSVersion, Cert: out.Cert, FinalPath: req.URL.Path,
	})

	assets := []AssetUpsert{{Kind: "url", Key: a.URL, ValueJSON: jsonOf(map[string]any{"status": resp.StatusCode}), InScope: true}}
	if out.Location != "" {
		loc := out.Location
		if strings.HasPrefix(loc, "/") {
			u, _ := url.Parse(a.URL)
			loc = u.Scheme + "://" + u.Host + loc
		}
		assets = append(assets, AssetUpsert{
			Kind: "url", Key: loc, ValueJSON: jsonOf(map[string]any{"source": "redirect"}),
			InScope: env.Scope.IsAuthorized(scope.HostOf(loc)),
		})
	}
	for _, fp := range out.Fingerprints {
		assets = append(assets, AssetUpsert{
			Kind: "tech", Key: fp.Product + "/" + fp.Version + "@" + a.URL,
			ValueJSON: jsonOf(fp), ParentKey: a.URL, InScope: true,
		})
	}
	return Result{Output: out, Assets: assets, Truncated: truncated}, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
