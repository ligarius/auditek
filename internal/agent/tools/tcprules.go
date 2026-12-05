package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"auditek/internal/engine"
)

type TCPRules struct{}

func (TCPRules) Name() string { return "tcp_rules" }
func (TCPRules) Describe() string {
	return `Aplica las reglas TCP del motor (protocolos no HTTP: redis, ftp, etc.) contra un host. Args: {"host":"127.0.0.1","ports":[6379,21]}. ports vacío = todas las reglas TCP.`
}
func (TCPRules) ClassFor(json.RawMessage, Env) Class { return ClassRecon }

type tcpRulesArgs struct {
	Host  string `json:"host"`
	Ports []int  `json:"ports,omitempty"`
}

func (TCPRules) Validate(raw json.RawMessage, env Env) ([]string, error) {
	var a tcpRulesArgs
	if err := parseArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Host == "" {
		return nil, fmt.Errorf("host requerido")
	}
	return []string{a.Host}, nil
}

func (TCPRules) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	var a tcpRulesArgs
	if err := parseArgs(raw, &a); err != nil {
		return Result{}, err
	}
	if err := Guard(env, a.Host); err != nil {
		return Result{}, err
	}
	rules, err := engine.LoadRules(env.RulesDir)
	if err != nil {
		return Result{}, fmt.Errorf("error cargando reglas: %w", err)
	}
	var allowed map[int]bool
	if len(a.Ports) > 0 {
		allowed = map[int]bool{}
		for _, p := range a.Ports {
			allowed[p] = true
		}
	}
	fs := engine.NewTCPScanner(rules).Scan(a.Host, allowed)
	return Result{
		Output:   map[string]any{"matches": len(fs)},
		Findings: engineFindings(env.ScanID, fs),
	}, nil
}
