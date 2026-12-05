package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"auditek/internal/findings"
	"auditek/internal/scope"
	"auditek/internal/subdomain"
)

type SubdomainEnum struct{}

func (SubdomainEnum) Name() string { return "subdomain_enum" }
func (SubdomainEnum) Describe() string {
	return `Enumeración DNS pasiva de subdominios (wordlist + opcional Certificate Transparency vía crt.sh, tercero). Args: {"domain":"example.com","depth":"fast|normal|deep","focus":["admin","dev"],"ct":false}. Solo se reportan FQDNs dentro de scope.`
}
func (SubdomainEnum) ClassFor(json.RawMessage, Env) Class { return ClassRecon }

type subdomainArgs struct {
	Domain string   `json:"domain"`
	Depth  string   `json:"depth,omitempty"`
	Focus  []string `json:"focus,omitempty"`
	CT     bool     `json:"ct,omitempty"`
}

func (SubdomainEnum) Validate(raw json.RawMessage, env Env) ([]string, error) {
	var a subdomainArgs
	if err := parseArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Domain == "" {
		return nil, fmt.Errorf("domain requerido")
	}
	return []string{a.Domain}, nil
}

func (SubdomainEnum) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	var a subdomainArgs
	if err := parseArgs(raw, &a); err != nil {
		return Result{}, err
	}
	if err := Guard(env, a.Domain); err != nil {
		return Result{}, err
	}
	if a.Depth == "" {
		a.Depth = "normal"
	}
	wordlist := subdomain.BuildWordlist(a.Depth, a.Focus)
	src := "dns"
	ctErr := ""
	if a.CT {
		labels, err := subdomain.FetchCTLogs(a.Domain, 20*time.Second)
		if err != nil {
			ctErr = err.Error()
		} else {
			wordlist = subdomain.MergeCandidates(wordlist, labels)
			src = "dns+ct"
		}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	results := subdomain.Enumerate(a.Domain, wordlist, 20, 3*time.Second)

	var fs []findings.Finding
	var assets []AssetUpsert
	var outOfScope []string
	for _, r := range results {
		inScope := env.Scope.IsAuthorized(scope.HostOf(r.FQDN))
		assets = append(assets, AssetUpsert{
			Kind: "domain", Key: r.FQDN, ParentKey: a.Domain, InScope: inScope,
			ValueJSON: jsonOf(map[string]any{"ips": r.IPs}),
		})
		if inScope {
			fs = append(fs, subdomainFinding(env.ScanID, r, src))
		} else {
			outOfScope = append(outOfScope, r.FQDN)
		}
	}
	return Result{
		Output:   map[string]any{"resolved": len(results), "out_of_scope": outOfScope, "ct_error": ctErr},
		Findings: fs,
		Assets:   assets,
	}, nil
}
