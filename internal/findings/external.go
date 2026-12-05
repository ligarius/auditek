package findings

import (
	"fmt"
	"time"
)

// ExternalFinding es el contrato de datos para integrar resultados de
// herramientas externas (ej. un scanner de pentesting desarrollado aparte)
// dentro de los reportes/correlación de Auditek. Cualquier herramienta que
// pueda emitir este JSON (un array de estos objetos) puede alimentar el
// mismo pipeline de reportes que usan los scans nativos — sin que Auditek
// necesite conocer ni ejecutar nada de esa herramienta.
//
// Campos obligatorios: rule_id, rule_name, target, severity.
// Severity debe ser uno de: info, low, medium, high, critical.
type ExternalFinding struct {
	RuleID   string `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Target   string `json:"target"`
	Severity string `json:"severity"`
	CVE      string `json:"cve,omitempty"`
	Impact   string `json:"impact,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

var validSeverities = map[string]bool{
	"info": true, "low": true, "medium": true, "high": true, "critical": true,
}

// ValidateAndConvert revisa un ExternalFinding y lo convierte a
// Finding si es válido. Devuelve (finding, motivo-de-rechazo).
// Compartida entre `import` (manual), `--exec-hook` (automático durante
// el scan) y las exec-tools del agente para que todos validen exactamente igual.
func (ef ExternalFinding) ValidateAndConvert(scanID string) (Finding, string) {
	if ef.RuleID == "" || ef.RuleName == "" || ef.Target == "" {
		return Finding{}, "faltan campos obligatorios (rule_id, rule_name, target)"
	}
	if !validSeverities[ef.Severity] {
		return Finding{}, fmt.Sprintf("severity inválida %q (debe ser info|low|medium|high|critical)", ef.Severity)
	}
	return Finding{
		ScanID: scanID, RuleID: ef.RuleID, RuleName: ef.RuleName,
		Target: ef.Target, Severity: ef.Severity,
		CVE: ef.CVE, Impact: ef.Impact, Evidence: ef.Evidence,
		Timestamp: time.Now(),
	}, ""
}
