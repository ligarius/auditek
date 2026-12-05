package tools

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"auditek/internal/classify"
	"auditek/internal/findings"
	"auditek/internal/scope"
)

// Confirmable es una detección con un método de proof disponible.
type Confirmable struct {
	FindingID int64
	RuleID    string
	Target    string
	Tool      string
}

// Confirmables mapea detecciones del scan a la tool de confirmación que las
// demuestra. Omite rule_ids ya confirmados (no se re-confirma un proof).
func Confirmables(fs []findings.Finding) []Confirmable {
	var out []Confirmable
	for _, f := range fs {
		if classify.IsConfirmed(f.RuleID) {
			continue
		}
		tool := confirmToolFor(f)
		if tool == "" {
			continue
		}
		out = append(out, Confirmable{FindingID: f.ID, RuleID: f.RuleID, Target: f.Target, Tool: tool})
	}
	return out
}

func confirmToolFor(f findings.Finding) string {
	switch strings.ToLower(f.RuleID) {
	case "exposed-env-file", "exposed-git-config", "exposed-wp-config-bak", "exposed-ssh-key", "exposed-backup-files":
		return "confirm_secrets"
	}
	for _, cve := range []string{f.RuleID, f.CVE} {
		u := strings.ToUpper(cve)
		if strings.Contains(u, "CVE-2021-41773") || strings.Contains(u, "CVE-2021-42013") {
			return "confirm_path_traversal"
		}
	}
	return ""
}

type confirmArgs struct {
	FindingID int64  `json:"finding_id"`
	Target    string `json:"target"`
}

func parseConfirmArgs(raw json.RawMessage) (confirmArgs, error) {
	var a confirmArgs
	if err := parseArgs(raw, &a); err != nil {
		return a, err
	}
	if a.FindingID <= 0 {
		return a, fmt.Errorf("finding_id requerido (>0)")
	}
	if a.Target == "" {
		return a, fmt.Errorf("target requerido")
	}
	if !strings.Contains(a.Target, "://") {
		a.Target = "http://" + a.Target
	}
	u, err := url.Parse(a.Target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return a, fmt.Errorf("target debe ser URL http(s) o host:puerto: %q", a.Target)
	}
	return a, nil
}

// lookupDetection valida el finding_id contra los findings del scan en memoria
// (no existe Store.GetFinding). Rechaza antes de cualquier I/O.
func lookupDetection(env Env, id int64) (findings.Finding, error) {
	if env.CurrentFindings == nil {
		return findings.Finding{}, fmt.Errorf("sin acceso a findings del scan")
	}
	for _, f := range env.CurrentFindings() {
		if f.ID == id {
			if f.ScanID != env.ScanID {
				return findings.Finding{}, fmt.Errorf("finding %d no es de este scan", id)
			}
			return f, nil
		}
	}
	return findings.Finding{}, fmt.Errorf("finding %d no existe en el scan", id)
}

func validateConfirm(env Env, a confirmArgs, f findings.Finding, toolName string) error {
	if confirmToolFor(f) != toolName {
		return fmt.Errorf("finding %d (%s) no es confirmable por %s", f.ID, f.RuleID, toolName)
	}
	if scope.HostOf(a.Target) != scope.HostOf(f.Target) {
		return fmt.Errorf("target %q no coincide con el host de la detección %q", a.Target, f.Target)
	}
	return nil
}