package tools

import (
	"fmt"
	"strings"
	"time"

	"auditek/internal/adscan"
	"auditek/internal/cvedb"
	"auditek/internal/engine"
	"auditek/internal/findings"
	"auditek/internal/netscan"
	"auditek/internal/subdomain"
)

// Conversiones deterministas con los mismos RuleIDs canónicos que cmd/scan.go
// para que classify/correlate/report funcionen sin cambios.

func engineFindings(scanID string, fs []engine.Finding) []findings.Finding {
	out := make([]findings.Finding, 0, len(fs))
	for _, f := range fs {
		out = append(out, findings.Finding{
			ScanID: scanID, RuleID: f.RuleID, RuleName: f.RuleName,
			Target: f.Target, Severity: f.Severity,
			CVE: strings.Join(f.CVE, ","), Impact: f.Impact, Evidence: f.Evidence,
			Timestamp: f.Timestamp,
		})
	}
	return out
}

func adFindings(scanID string, fs []adscan.Finding) []findings.Finding {
	out := make([]findings.Finding, 0, len(fs))
	for _, f := range fs {
		out = append(out, findings.Finding{
			ScanID: scanID, RuleID: f.RuleID, RuleName: f.RuleName,
			Target: f.Target, Severity: f.Severity, Impact: f.Impact,
			Evidence: f.Evidence, Timestamp: time.Now(),
		})
	}
	return out
}

// lateralMovementRisks replica el mapa de cmd/scan.go: puertos de gestión
// remota accesibles en red interna = superficie de movimiento lateral.
var lateralMovementRisks = map[int]struct {
	name     string
	severity string
	impact   string
}{
	3389: {"RDP accesible dentro de la red interna", "high",
		"Si un atacante obtiene credenciales válidas (por phishing, reuso de contraseñas, o fuerza bruta), RDP es uno de los vectores más comunes de movimiento lateral entre estaciones y servidores Windows."},
	5985: {"WinRM (HTTP) accesible dentro de la red interna", "high",
		"WinRM permite ejecución remota de comandos PowerShell — con credenciales válidas o un hash robado (pass-the-hash), es un vector directo de movimiento lateral y ejecución remota."},
	5986: {"WinRM (HTTPS) accesible dentro de la red interna", "high",
		"Igual que WinRM sobre HTTP: permite ejecución remota de comandos con credenciales válidas — vector directo de movimiento lateral."},
	445: {"SMB accesible dentro de la red interna", "high",
		"SMB es el vector de propagación más común en incidentes de ransomware (ej. WannaCry, NotPetya) y permite movimiento lateral vía admin shares (C$, ADMIN$) con credenciales válidas o robadas."},
	22: {"SSH accesible dentro de la red interna", "medium",
		"Si las claves SSH se reutilizan entre servidores (patrón común), comprometer una máquina puede dar acceso directo a otras — revisar si hay reuso de claves privadas entre hosts."},
}

func portFindings(scanID, host string, ps []netscan.PortResult, internal bool) []findings.Finding {
	cdnProvider, behindCDN := netscan.ResolveCDNProvider(host)
	var out []findings.Finding
	for _, p := range ps {
		ruleName := fmt.Sprintf("Puerto abierto: %d (%s)", p.Port, p.Service)
		evidence := p.Banner
		if p.Banner == "" && behindCDN {
			ruleName = fmt.Sprintf("Puerto abierto sin servicio backend visible: %d (%s)", p.Port, p.Service)
			evidence = fmt.Sprintf("El handshake TCP fue aceptado por el borde de %s (CDN/proxy anycast), pero no se recibió respuesta de aplicación. No se pudo confirmar que exista un servicio real detrás de este puerto — es un patrón esperado en infraestructura de CDN sin passthrough L4 configurado para él.", cdnProvider)
		}
		target := fmt.Sprintf("%s:%d", host, p.Port)
		out = append(out, findings.Finding{
			ScanID: scanID, RuleID: "open-port", RuleName: ruleName,
			Target: target, Severity: "info", Evidence: evidence, Timestamp: time.Now(),
		})
		if internal {
			if risk, ok := lateralMovementRisks[p.Port]; ok {
				out = append(out, findings.Finding{
					ScanID: scanID, RuleID: "lateral-movement-surface", RuleName: risk.name,
					Target: target, Severity: risk.severity, Impact: risk.impact,
					Evidence:  "Puerto de gestión remota accesible desde dentro de la red — sin intento de conexión ni autenticación.",
					Timestamp: time.Now(),
				})
			}
		}
		for _, fp := range engine.ExtractFingerprintFromBanner(p.Banner) {
			for _, cve := range cvedb.Lookup(fp.Product, fp.Version) {
				out = append(out, findings.Finding{
					ScanID: scanID, RuleID: cve.CVE,
					RuleName: fmt.Sprintf("%s (%s %s)", cve.Description, fp.Product, fp.Version),
					Target:   target, Severity: cve.Severity, CVE: cve.CVE, Impact: cve.Impact,
					Evidence: fmt.Sprintf("Banner: %s", p.Banner), Timestamp: time.Now(),
				})
			}
		}
	}
	return out
}

func subdomainFinding(scanID string, r subdomain.Result, src string) findings.Finding {
	return findings.Finding{
		ScanID: scanID, RuleID: "subdomain-discovered",
		RuleName: fmt.Sprintf("Subdominio encontrado: %s", r.FQDN),
		Target:   r.FQDN, Severity: "info",
		Evidence: fmt.Sprintf("Resuelve a: %s [fuente: %s]", strings.Join(r.IPs, ", "), src),
		Timestamp: time.Now(),
	}
}

func cveFindings(scanID, target, evidence string, fps []engine.Fingerprint) []findings.Finding {
	var out []findings.Finding
	for _, fp := range fps {
		for _, cve := range cvedb.Lookup(fp.Product, fp.Version) {
			out = append(out, findings.Finding{
				ScanID: scanID, RuleID: cve.CVE,
				RuleName: fmt.Sprintf("%s (%s %s)", cve.Description, fp.Product, fp.Version),
				Target:   target, Severity: cve.Severity, CVE: cve.CVE, Impact: cve.Impact,
				Evidence: evidence, Timestamp: time.Now(),
			})
		}
	}
	return out
}
