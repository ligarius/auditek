package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"auditek/internal/engine"
	"auditek/internal/findings"
	"auditek/internal/netscan"
	"auditek/internal/scope"
)

// estimateHostCount calcula cuántos hosts generaría ExpandHosts SIN expandir:
// un /8 son 16M entradas en memoria y no debe llegar a allocarse.
func estimateHostCount(target string) (int, error) {
	if strings.Contains(target, "/") {
		_, ipNet, err := net.ParseCIDR(target)
		if err != nil {
			return 0, err
		}
		ones, bits := ipNet.Mask.Size()
		if bits-ones >= 31 {
			return int(^uint(0) >> 1), nil
		}
		n := 1 << (bits - ones)
		if n > 2 {
			n -= 2
		}
		return n, nil
	}
	if strings.Contains(target, "-") {
		lastDot := strings.LastIndex(target, ".")
		if lastDot == -1 {
			return 0, fmt.Errorf("formato de rango inválido")
		}
		parts := strings.Split(target[lastDot+1:], "-")
		if len(parts) != 2 {
			return 0, fmt.Errorf("formato de rango inválido")
		}
		start, err1 := strconv.Atoi(parts[0])
		end, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || end < start {
			return 0, fmt.Errorf("formato de rango inválido")
		}
		return end - start + 1, nil
	}
	return 1, nil
}

func checkTargetSize(target string, env Env) error {
	count, err := estimateHostCount(target)
	if err != nil {
		return fmt.Errorf("target inválido: %w", err)
	}
	if count > env.MaxProbesPerCall {
		return fmt.Errorf("rango demasiado grande (%d hosts > cap %d): acota el CIDR/rango", count, env.MaxProbesPerCall)
	}
	return nil
}

type PortScan struct{}

func (PortScan) Name() string { return "port_scan" }
func (PortScan) Describe() string {
	return `Escaneo TCP connect + banner grab. Args: {"target":"host o CIDR","ports":"80,443,8000-8100","profile":"fast|normal|deep"}. Si se da ports, ignora profile. deep = 65535 puertos (intrusive). Hosts fuera de scope se omiten.`
}
func (PortScan) ClassFor(args json.RawMessage, env Env) Class {
	var a portScanArgs
	if err := parseArgs(args, &a); err == nil && a.Profile == "deep" {
		return ClassIntrusive
	}
	return ClassRecon
}

type portScanArgs struct {
	Target  string `json:"target"`
	Ports   string `json:"ports,omitempty"`
	Profile string `json:"profile,omitempty"`
}

func parsePortScan(raw json.RawMessage) (portScanArgs, []int, error) {
	var a portScanArgs
	if err := parseArgs(raw, &a); err != nil {
		return a, nil, err
	}
	if a.Target == "" {
		return a, nil, fmt.Errorf("target requerido")
	}
	var ports []int
	var err error
	if a.Ports != "" {
		ports, err = netscan.ParsePorts(a.Ports)
		if err != nil {
			return a, nil, fmt.Errorf("spec de puertos inválida: %w", err)
		}
	} else {
		prof := netscan.GetProfile(a.Profile)
		ports = prof.Ports
	}
	if len(ports) == 0 {
		return a, nil, fmt.Errorf("sin puertos que escanear")
	}
	return a, ports, nil
}

func (PortScan) Validate(raw json.RawMessage, env Env) ([]string, error) {
	a, ports, err := parsePortScan(raw)
	if err != nil {
		return nil, err
	}
	if err := checkTargetSize(a.Target, env); err != nil {
		return nil, err
	}
	hosts, err := netscan.ExpandHosts(a.Target)
	if err != nil {
		return nil, fmt.Errorf("target inválido: %w", err)
	}
	var authorized []string
	for _, h := range hosts {
		if env.Scope.IsAuthorized(scope.HostOf(h)) {
			authorized = append(authorized, h)
		}
	}
	if len(authorized) == 0 {
		return nil, fmt.Errorf("%w: ningún host de %q está autorizado", ErrOutOfScope, a.Target)
	}
	if len(authorized)*len(ports) > env.MaxProbesPerCall {
		return nil, fmt.Errorf("excede el cap de sondas (%d hosts × %d puertos > %d): acota el target o los puertos", len(authorized), len(ports), env.MaxProbesPerCall)
	}
	return authorized, nil
}

func (PortScan) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	a, ports, err := parsePortScan(raw)
	if err != nil {
		return Result{}, err
	}
	if err := checkTargetSize(a.Target, env); err != nil {
		return Result{}, err
	}
	hosts, err := netscan.ExpandHosts(a.Target)
	if err != nil {
		return Result{}, err
	}
	var authorized []string
	skipped := 0
	for _, h := range hosts {
		if env.Scope.IsAuthorized(scope.HostOf(h)) {
			authorized = append(authorized, h)
		} else {
			skipped++
		}
	}
	if err := Guard(env, authorized...); err != nil {
		return Result{}, err
	}
	if len(authorized) == 0 {
		return Result{}, fmt.Errorf("%w: ningún host de %q está autorizado", ErrOutOfScope, a.Target)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	prof := netscan.GetProfile(a.Profile)
	opts := netscan.ScanOptions{Timeout: prof.Timeout, Concurrency: prof.Concurrency}
	results := netscan.ScanMultipleHosts(authorized, ports, opts)
	internal := netscan.IsPrivateTarget(a.Target)

	var fs []findings.Finding
	var assets []AssetUpsert
	openByHost := map[string][]netscan.PortResult{}
	for _, h := range authorized {
		assets = append(assets, AssetUpsert{Kind: "host", Key: h, ValueJSON: jsonOf(map[string]any{"internal": internal}), InScope: true})
		ps := results[h]
		openByHost[h] = ps
		fs = append(fs, portFindings(env.ScanID, h, ps, internal)...)
		for _, p := range ps {
			key := fmt.Sprintf("%s:%d", h, p.Port)
			assets = append(assets, AssetUpsert{
				Kind: "port", Key: key, ParentKey: h, InScope: true,
				ValueJSON: jsonOf(map[string]any{"open": true, "service": p.Service, "banner": p.Banner}),
			})
			for _, fp := range engine.ExtractFingerprintFromBanner(p.Banner) {
				assets = append(assets, AssetUpsert{
					Kind: "service", Key: fp.Product + "/" + fp.Version + "@" + key,
					ValueJSON: jsonOf(fp), ParentKey: key, InScope: true,
				})
			}
		}
	}
	return Result{
		Output:   map[string]any{"open_ports": openByHost, "hosts_skipped_out_of_scope": skipped, "profile": prof.Name},
		Findings: fs,
		Assets:   assets,
	}, nil
}
