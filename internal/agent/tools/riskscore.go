package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"auditek/internal/correlate"
)

type RiskScore struct{}

func (RiskScore) Name() string { return "risk_score" }
func (RiskScore) Describe() string {
	return "Score de riesgo 0–100 del scan actual (hallazgos ya persistidos) con conteo por severidad y cadenas correlacionadas. Sin args: {}."
}
func (RiskScore) ClassFor(json.RawMessage, Env) Class { return ClassPassive }

func (RiskScore) Validate(raw json.RawMessage, env Env) ([]string, error) {
	var a struct{}
	if err := parseArgs(raw, &a); err != nil {
		return nil, err
	}
	return nil, nil
}

func (RiskScore) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	if env.CurrentFindings == nil {
		return Result{}, fmt.Errorf("risk_score: sin acceso a findings del scan")
	}
	score := correlate.RiskScore(env.CurrentFindings())
	return Result{Output: score}, nil
}
