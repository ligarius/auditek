package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"auditek/internal/engine"
)

type BannerCVE struct{}

func (BannerCVE) Name() string { return "banner_cve" }
func (BannerCVE) Describe() string {
	return `Busca CVEs en la base local para un banner de servicio o un producto/versión ya conocido. Sin red. Args: {"target":"host:puerto","banner":"Apache/2.4.49"} o {"target":"host:puerto","product":"apache","version":"2.4.49"}.`
}
func (BannerCVE) ClassFor(json.RawMessage, Env) Class { return ClassPassive }

type bannerCVEArgs struct {
	Target  string `json:"target"`
	Banner  string `json:"banner,omitempty"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
}

func parseBannerCVE(raw json.RawMessage) (bannerCVEArgs, error) {
	var a bannerCVEArgs
	if err := parseArgs(raw, &a); err != nil {
		return a, err
	}
	if a.Target == "" {
		return a, fmt.Errorf("target requerido (host:puerto del servicio)")
	}
	if a.Banner == "" && a.Product == "" {
		return a, fmt.Errorf("banner o product requeridos")
	}
	return a, nil
}

func (BannerCVE) Validate(raw json.RawMessage, env Env) ([]string, error) {
	a, err := parseBannerCVE(raw)
	if err != nil {
		return nil, err
	}
	return []string{a.Target}, nil
}

func (BannerCVE) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	a, err := parseBannerCVE(raw)
	if err != nil {
		return Result{}, err
	}
	if err := Guard(env, a.Target); err != nil {
		return Result{}, err
	}
	var fps []engine.Fingerprint
	evidence := "Producto: " + a.Product + " " + a.Version
	if a.Banner != "" {
		fps = engine.ExtractFingerprintFromBanner(a.Banner)
		evidence = "Banner: " + a.Banner
	}
	if a.Product != "" {
		fps = append(fps, engine.Fingerprint{Product: a.Product, Version: a.Version})
	}
	fs := cveFindings(env.ScanID, a.Target, evidence, fps)
	return Result{
		Output:   map[string]any{"fingerprints": fps, "cve_matches": len(fs)},
		Findings: fs,
	}, nil
}
