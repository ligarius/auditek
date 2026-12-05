package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"auditek/internal/adscan"
	"auditek/internal/netscan"
)

type ADRecon struct{}

func (ADRecon) Name() string { return "ad_recon" }
func (ADRecon) Describe() string {
	return `Reconocimiento de Active Directory sin autenticar: probable DC, superficie LDAP/Kerberos/GC, firma SMB. Args: {"host":"127.0.0.1","open_ports":[88,389,445]}. Intrusive si el host es de red privada.`
}
func (ADRecon) ClassFor(args json.RawMessage, env Env) Class {
	var a adArgs
	if err := parseArgs(args, &a); err == nil && netscan.IsPrivateTarget(a.Host) {
		return ClassIntrusive
	}
	return ClassRecon
}

type adArgs struct {
	Host      string `json:"host"`
	OpenPorts []int  `json:"open_ports"`
}

func (ADRecon) Validate(raw json.RawMessage, env Env) ([]string, error) {
	var a adArgs
	if err := parseArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Host == "" {
		return nil, fmt.Errorf("host requerido")
	}
	return []string{a.Host}, nil
}

func (ADRecon) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	var a adArgs
	if err := parseArgs(raw, &a); err != nil {
		return Result{}, err
	}
	if err := Guard(env, a.Host); err != nil {
		return Result{}, err
	}
	open := map[int]bool{}
	for _, p := range a.OpenPorts {
		open[p] = true
	}
	fs := adscan.Analyze(a.Host, open, 4*time.Second)
	return Result{
		Output:   map[string]any{"matches": len(fs)},
		Findings: adFindings(env.ScanID, fs),
	}, nil
}
