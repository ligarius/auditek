package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"auditek/internal/engine"
)

type WebRules struct{}

func (WebRules) Name() string { return "web_rules" }
func (WebRules) Describe() string {
	return `Sweep web completo del motor: TLS/cert, fingerprints→CVE, lockfiles/manifiestos expuestos, secretos y reglas HTTP. Args: {"url":"http://host:puerto","exclude_rules":["id"],"osv":false,"headers":{"K":"V"}}. osv consulta api.osv.dev (tercero, opt-in).`
}
func (WebRules) ClassFor(json.RawMessage, Env) Class { return ClassRecon }

type webRulesArgs struct {
	URL          string            `json:"url"`
	ExcludeRules []string          `json:"exclude_rules,omitempty"`
	OSV          bool              `json:"osv,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
}

func parseWebRules(raw json.RawMessage) (webRulesArgs, error) {
	var a webRulesArgs
	if err := parseArgs(raw, &a); err != nil {
		return a, err
	}
	u, err := url.Parse(a.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return a, fmt.Errorf("url debe ser http(s) absoluta: %q", a.URL)
	}
	return a, nil
}

func (WebRules) Validate(raw json.RawMessage, env Env) ([]string, error) {
	a, err := parseWebRules(raw)
	if err != nil {
		return nil, err
	}
	return []string{a.URL}, nil
}

func (WebRules) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	a, err := parseWebRules(raw)
	if err != nil {
		return Result{}, err
	}
	if err := Guard(env, a.URL); err != nil {
		return Result{}, err
	}
	rules, err := engine.LoadRules(env.RulesDir)
	if err != nil {
		return Result{}, fmt.Errorf("error cargando reglas: %w", err)
	}
	excluded := map[string]bool{}
	for _, id := range a.ExcludeRules {
		excluded[id] = true
	}
	rules = engine.FilterRules(rules, excluded)
	scanner := engine.NewHTTPScanner(rules, env.DelayMs, a.Headers)
	scanner.OSV = a.OSV
	scanner.Quiet = true
	fs := scanner.Scan(a.URL)
	return Result{
		Output:   map[string]any{"matches": len(fs), "rules_applied": len(rules)},
		Findings: engineFindings(env.ScanID, fs),
	}, nil
}
