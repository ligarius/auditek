// Package labscenario contiene los tours guionizados del dry-run y del
// mock-llm del laboratorio: planner/worker simulados sobre llm.Mock, con
// tools, scope y gates REALES. El escenario lab es una máquina de estados
// keyed por el contenido del contexto (no por número de llamada), así que
// funciona igual vía dry-run, vía HTTP (mock-llm) y en resume.
package labscenario

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"auditek/internal/llm"
)

var callIDRe = regexp.MustCompile(`call_id="([^"]+)"`)
var webConfirmRe = regexp.MustCompile(`confirm_secrets args=(\{[^\n]*\.env"\})`)
var labConfirmRe = regexp.MustCompile(`(confirm_secrets|confirm_path_traversal) args=(\{[^\n]*\})`)

const doneJSON = `{"reasoning":"goal cubierto","done":true,"intents":[]}`

// Worker observe-only: cita el call_id real del último output recibido.
// Los findings vienen de la evidencia de las tools, no del worker.
func Worker() llm.Chatter {
	return &llm.Mock{Fn: func(n int, msgs []llm.Message) string {
		last := msgs[len(msgs)-1].Content
		ids := callIDRe.FindAllStringSubmatch(last, -1)
		callID := ""
		if len(ids) > 0 {
			callID = ids[len(ids)-1][1]
		}
		return fmt.Sprintf(`{"status":"done","observations":[{"summary":"output recibido","tool_call_id":%q}],"finding_proposals":[],"next_hints":[],"tool_requests":[]}`, callID)
	}}
}

// Web es el tour clásico del dry-run: http_request → web_rules →
// confirm_secrets si hay .env confirmable → done.
func Web(seed string, resume, autonomous bool) (llm.Chatter, llm.Chatter) {
	url := seed
	if !strings.Contains(url, "://") {
		url = "http://" + url
	}
	plan := fmt.Sprintf(`{"reasoning":"dry-run: reconocimiento web","done":false,"intents":[{"tool":"http_request","args":{"url":%q},"target":%q,"why":"dry-run"},{"tool":"web_rules","args":{"url":%q},"target":%q,"why":"dry-run"}]}`, url, url, url, url)
	var planner llm.Chatter
	if resume {
		planner = &llm.Mock{Script: []string{doneJSON}}
	} else {
		planner = &llm.Mock{Fn: func(n int, msgs []llm.Message) string {
			if n == 1 {
				return plan
			}
			if n == 2 {
				last := msgs[len(msgs)-1].Content
				if m := webConfirmRe.FindStringSubmatch(last); m != nil {
					return confirmIntent("confirm_secrets", m[1], seed, autonomous)
				}
			}
			return doneJSON
		}}
	}
	return planner, Worker()
}

// Lab recorre el laboratorio multi-host (lab/docker-compose.yml):
// T1 port_scan por host (cada host nuevo ≠ seed consume un hop) →
// T2 web_rules + tcp_rules → T3+ confirmaciones proof-only (con declaración
// en autónomo) → ad_recon SOLO supervisado (intrusivo no-proof-only) → done.
// La topología es fija y está documentada en lab/README.md.
func Lab(seed string, autonomous bool) (llm.Chatter, llm.Chatter) {
	planner := &llm.Mock{Fn: func(n int, msgs []llm.Message) string {
		ctx := msgs[len(msgs)-1].Content
		// solo la sección de exploración: el CATÁLOGO lista todos los tools
		// y confundiría la detección de etapa.
		expl := exploration(ctx)
		switch {
		case !strings.Contains(expl, "port_scan"):
			return labPortScans()
		case !strings.Contains(expl, "web_rules") || !strings.Contains(expl, "tcp_rules"):
			return labWebTCP(expl, seed)
		default:
			if ms := labConfirmRe.FindAllStringSubmatch(ctx, 8); len(ms) > 0 {
				var b strings.Builder
				b.WriteString(`{"reasoning":"lab: demostrar confirmables pendientes","done":false,"intents":[`)
				for i, m := range ms {
					if i > 0 {
						b.WriteString(",")
					}
					b.WriteString(confirmIntentObj(m[1], m[2], seed, autonomous))
				}
				b.WriteString("]}")
				return b.String()
			}
			if !autonomous && !strings.Contains(expl, "ad_recon") {
				return `{"reasoning":"lab: superficie AD del DC (gate humano)","done":false,"intents":[{"tool":"ad_recon","args":{"host":"127.0.0.4","open_ports":[88,389,3268,445]},"target":"127.0.0.4","why":"lab: probable DC"}]}`
			}
			return doneJSON
		}
	}}
	return planner, Worker()
}

// exploration recorta la sección EXPLORACIÓN PREVIA del contexto del planner
// (las secciones se separan con línea en blanco).
func exploration(ctx string) string {
	i := strings.Index(ctx, "EXPLORACIÓN PREVIA:")
	if i < 0 {
		return ""
	}
	rest := ctx[i:]
	if j := strings.Index(rest, "\n\n"); j >= 0 {
		return rest[:j]
	}
	return rest
}

func labPortScans() string {
	scans := []struct{ target, ports, why string }{
		{"127.0.0.1", "3000,3001,6379,8080,8081,8082,11211,27017", "lab: apps del seed"},
		{"127.0.0.2", "22", "lab: SSH antiguo"},
		{"127.0.0.3", "445,3389,5985,6200", "lab: superficie Windows"},
		{"127.0.0.4", "88,389,3268,445", "lab: probable DC"},
		{"127.0.0.5", "21,25,110", "lab: servicios legacy"},
	}
	var b strings.Builder
	b.WriteString(`{"reasoning":"lab: mapear hosts y puertos (cada host nuevo consume un hop)","done":false,"intents":[`)
	for i, s := range scans {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"tool":"port_scan","args":{"target":%q,"ports":%q},"target":%q,"why":%q}`, s.target, s.ports, s.target, s.why)
	}
	b.WriteString("]}")
	return b.String()
}

func labWebTCP(ctx, seed string) string {
	var intents []string
	if !strings.Contains(ctx, "web_rules") {
		urls := []string{seed}
		for _, u := range []string{"http://127.0.0.1:8080", "http://127.0.0.1:8082", "http://127.0.0.1:3000"} {
			if u != seed {
				urls = append(urls, u)
			}
		}
		for _, u := range urls {
			if !strings.Contains(u, "://") {
				u = "http://" + u
			}
			intents = append(intents, fmt.Sprintf(`{"tool":"web_rules","args":{"url":%q},"target":%q,"why":"lab: sweep web"}`, u, u))
		}
	}
	if !strings.Contains(ctx, "tcp_rules") {
		intents = append(intents, `{"tool":"tcp_rules","args":{"host":"127.0.0.1","ports":[6379,11211]},"target":"127.0.0.1","why":"lab: redis/memcached sin auth"}`)
	}
	return `{"reasoning":"lab: sweep web y reglas TCP","done":false,"intents":[` + strings.Join(intents, ",") + "]}"
}

// confirmIntentObj arma UN intent de confirmación; en autónomo agrega la
// declaración tipada (destination = target exacto de los args).
func confirmIntentObj(tool, argsJSON, seed string, autonomous bool) string {
	decl := ""
	if autonomous {
		var a struct {
			Target string `json:"target"`
		}
		_ = json.Unmarshal([]byte(argsJSON), &a)
		method := "validación estática de secretos (proof-only, sin autenticación)"
		impact := "secretos de alto valor validados con evidencia enmascarada"
		if tool == "confirm_path_traversal" {
			method = "lectura read-only de /etc/passwd con payload fijo (proof-only)"
			impact = "lectura fuera del docroot demostrada"
		}
		decl = fmt.Sprintf(`,"declaration":{"origin":%q,"destination":%q,"reasoning":"lab: demostración proof-only sobre detección previa","method":%q,"expected_impact":%q}`, seed, a.Target, method, impact)
	}
	return fmt.Sprintf(`{"tool":%q,"args":%s,"target":"","why":"lab proof"%s}`, tool, argsJSON, decl)
}

func confirmIntent(tool, argsJSON, seed string, autonomous bool) string {
	return `{"reasoning":"lab: confirmar ` + tool + `","done":false,"intents":[` + confirmIntentObj(tool, argsJSON, seed, autonomous) + "]}"
}
