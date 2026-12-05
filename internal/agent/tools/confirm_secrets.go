package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"auditek/internal/exploit"
	"auditek/internal/findings"
)

type ConfirmSecrets struct{}

func (ConfirmSecrets) Name() string { return "confirm_secrets" }
func (ConfirmSecrets) Describe() string {
	return `Demuestra que un archivo expuesto contiene secretos de alto valor (validación estática read-only, SIN autenticar contra servicios). Requiere aprobación humana. Args: {"finding_id":123,"target":"http://host/.env"}.`
}
func (ConfirmSecrets) ClassFor(json.RawMessage, Env) Class { return ClassIntrusive }
func (ConfirmSecrets) Confirmation() bool                  { return true }
func (ConfirmSecrets) ProofOnly() bool                     { return true }

func (ConfirmSecrets) Validate(raw json.RawMessage, env Env) ([]string, error) {
	a, err := parseConfirmArgs(raw)
	if err != nil {
		return nil, err
	}
	f, err := lookupDetection(env, a.FindingID)
	if err != nil {
		return nil, err
	}
	if err := validateConfirm(env, a, f, "confirm_secrets"); err != nil {
		return nil, err
	}
	return []string{a.Target}, nil
}

func (ConfirmSecrets) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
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
	if err := validateConfirm(env, a, f, "confirm_secrets"); err != nil {
		return Result{}, err
	}

	proof, err := exploit.ProveSecretsAt(ctx, a.Target)
	if err != nil {
		return Result{}, fmt.Errorf("proof secrets: %w", err)
	}
	out := map[string]any{
		"url": proof.URL, "status": proof.Status, "fetched": proof.Fetched,
		"hits": len(proof.Hits), "confirmed": len(proof.Hits) > 0,
	}
	if len(proof.Hits) == 0 {
		return Result{Output: out}, nil
	}
	var ev []string
	for _, h := range proof.Hits {
		ev = append(ev, fmt.Sprintf("%s (%s)", h.Label, h.Masked))
	}
	finding := findings.Finding{
		ScanID: env.ScanID, RuleID: "secrets-validated",
		RuleName: "Secretos: material de alto valor confirmado (validación estática)",
		Target:   a.Target, Severity: "critical",
		Impact: "Validación estática: el archivo expuesto contiene material accionable de alto valor " +
			"(claves live, llaves privadas o credenciales embebidas). No es exposición teórica — hay secretos " +
			"reales listos para abuso. Rotar de inmediato, retirar el archivo y revisar accesos.",
		Evidence:  fmt.Sprintf("GET %s → %d | %s", proof.URL, proof.Status, strings.Join(ev, " | ")),
		Timestamp: time.Now(),
	}
	return Result{Output: out, Findings: []findings.Finding{finding}, Confirms: a.FindingID}, nil
}