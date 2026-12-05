package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"auditek/internal/findings"
	"auditek/internal/osv"
)

type OSVLookup struct{}

func (OSVLookup) Name() string { return "osv_lookup" }
func (OSVLookup) Describe() string {
	return `Consulta dependencias contra api.osv.dev (tercero, con cache local 24h). No toca al objetivo. Args: {"ecosystem":"npm","deps":{"lodash":"4.17.4"},"target":"http://host/package.json"}.`
}
func (OSVLookup) ClassFor(json.RawMessage, Env) Class { return ClassPassive }

type osvArgs struct {
	Ecosystem string            `json:"ecosystem"`
	Deps      map[string]string `json:"deps"`
	Target    string            `json:"target,omitempty"`
}

func (OSVLookup) Validate(raw json.RawMessage, env Env) ([]string, error) {
	var a osvArgs
	if err := parseArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Ecosystem == "" || len(a.Deps) == 0 {
		return nil, fmt.Errorf("ecosystem y deps requeridos")
	}
	return []string{a.Target}, nil
}

func (OSVLookup) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	var a osvArgs
	if err := parseArgs(raw, &a); err != nil {
		return Result{}, err
	}
	if err := Guard(env, a.Target); err != nil {
		return Result{}, err
	}
	vulns, err := osv.ScanDependencies(a.Ecosystem, a.Deps, 25*time.Second)
	if err != nil {
		return Result{}, fmt.Errorf("osv: %w", err)
	}
	var fs []findings.Finding
	for _, v := range vulns {
		target := a.Target
		if target == "" {
			target = a.Ecosystem + ":" + v.Package + "@" + v.Version
		}
		sev := v.Severity
		if sev == "" {
			sev = "info"
		}
		ruleID := v.CVE
		if ruleID == "" {
			ruleID = v.ID
		}
		fs = append(fs, findings.Finding{
			ScanID: env.ScanID, RuleID: ruleID, RuleName: v.Summary,
			Target: target, Severity: sev, CVE: v.CVE,
			Evidence: "OSV: " + v.ID, Timestamp: time.Now(),
		})
	}
	return Result{Output: map[string]any{"vulns": vulns}, Findings: fs}, nil
}
