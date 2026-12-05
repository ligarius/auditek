package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"auditek/internal/exploit"
	"auditek/internal/findings"
)

type ConfirmTraversal struct{}

func (ConfirmTraversal) Name() string { return "confirm_path_traversal" }
func (ConfirmTraversal) Describe() string {
	return `Demuestra path traversal leyendo /etc/passwd fuera del docroot (read-only, payloads fijos, SIN escritura). Requiere aprobación humana. Args: {"finding_id":123,"target":"http://host:puerto"}.`
}
func (ConfirmTraversal) ClassFor(json.RawMessage, Env) Class { return ClassIntrusive }
func (ConfirmTraversal) Confirmation() bool                  { return true }
func (ConfirmTraversal) ProofOnly() bool                     { return true }

func (ConfirmTraversal) Validate(raw json.RawMessage, env Env) ([]string, error) {
	a, err := parseConfirmArgs(raw)
	if err != nil {
		return nil, err
	}
	f, err := lookupDetection(env, a.FindingID)
	if err != nil {
		return nil, err
	}
	if err := validateConfirm(env, a, f, "confirm_path_traversal"); err != nil {
		return nil, err
	}
	return []string{a.Target}, nil
}

func (ConfirmTraversal) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	a, err := parseConfirmArgs(raw)
	if err != nil {
		return Result{}, err
	}
	if err := Guard(env, a.Target); err != nil {
		return Result{}, err
	}
	f, err := lookupDetection(env, a.FindingID)
	if err != nil {
		return Result{}, err
	}
	if err := validateConfirm(env, a, f, "confirm_path_traversal"); err != nil {
		return Result{}, err
	}

	proof, err := exploit.ProveTraversal(ctx, a.Target)
	if err != nil {
		return Result{}, fmt.Errorf("proof traversal: %w", err)
	}
	out := map[string]any{
		"base": a.Target, "confirmed": proof.Confirmed, "probe": proof.Probe, "status": proof.Status,
	}
	if !proof.Confirmed {
		return Result{Output: out}, nil
	}
	finding := findings.Finding{
		ScanID: env.ScanID, RuleID: "traversal-confirmed",
		RuleName: "Path traversal demostrado: lectura fuera del docroot",
		Target:   proof.URL, Severity: "critical", CVE: f.CVE,
		Impact: "Lectura de archivos fuera del directorio web demostrada (no teórica). Un atacante puede " +
			"leer configuración, credenciales y código fuente del servidor — puerta a compromiso total.",
		Evidence:  fmt.Sprintf("GET %s → %d (probe %s); contenido fuera de docroot: %s", proof.URL, proof.Status, proof.Probe, proof.Snippet),
		Timestamp: time.Now(),
	}
	return Result{Output: out, Findings: []findings.Finding{finding}, Confirms: a.FindingID}, nil
}