package labscenario

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"auditek/internal/llm"
)

type plan struct {
	Reasoning string `json:"reasoning"`
	Done      bool   `json:"done"`
	Intents   []struct {
		Tool        string          `json:"tool"`
		Args        json.RawMessage `json:"args"`
		Target      string          `json:"target"`
		Declaration *struct {
			Origin      string `json:"origin"`
			Destination string `json:"destination"`
			Reasoning   string `json:"reasoning"`
			Method      string `json:"method"`
		} `json:"declaration,omitempty"`
	} `json:"intents"`
}

func call(t *testing.T, ch llm.Chatter, ctx string) plan {
	t.Helper()
	raw, _, err := ch.Chat(context.Background(), []llm.Message{{Role: "user", Content: ctx}})
	if err != nil {
		t.Fatal(err)
	}
	var p plan
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("JSON inválido: %v\n%s", err, raw)
	}
	return p
}

const confirmableLine = `- finding_id=7 rule_id=exposed-env-file target=http://127.0.0.1:8080/.env → confirm_secrets args={"finding_id":7,"target":"http://127.0.0.1:8080/.env"}`
const traversalLine = `- finding_id=9 rule_id=CVE-2021-41773 target=http://127.0.0.1:8082 → confirm_path_traversal args={"finding_id":9,"target":"http://127.0.0.1:8082"}`

// Regresión: el CATÁLOGO DE TOOLS lista port_scan/web_rules/tcp_rules/ad_recon
// siempre; la máquina de estados debe mirar SOLO la exploración previa.
func TestLabIgnoresCatalog(t *testing.T) {
	p, _ := Lab("http://127.0.0.1:8080", false)
	ctx := "GOAL: tour\n\nEXPLORACIÓN PREVIA:\n(sin intents previos)\n\nCONFIRMABLES (detecciones con proof disponible):\n(sin detecciones confirmables por ahora)\n\nCATÁLOGO DE TOOLS:\n- port_scan [recon]: ...\n- web_rules [recon]: ...\n- tcp_rules [recon]: ...\n- ad_recon [recon]: ...\n- confirm_secrets [intrusive]: ...\n"
	got := call(t, p, ctx)
	if len(got.Intents) != 5 || got.Intents[0].Tool != "port_scan" {
		t.Fatalf("el catálogo confundió la etapa: %+v", got.Intents)
	}
}

func TestLabStagePortScans(t *testing.T) {
	p, _ := Lab("http://127.0.0.1:8080", false)
	got := call(t, p, "EXPLORACIÓN PREVIA:\n(sin intents previos)")
	if len(got.Intents) != 5 {
		t.Fatalf("intents=%d (esperaba 5 port_scan por host)", len(got.Intents))
	}
	hosts := map[string]bool{}
	for _, in := range got.Intents {
		if in.Tool != "port_scan" {
			t.Fatalf("tool=%s", in.Tool)
		}
		hosts[in.Target] = true
	}
	for _, h := range []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"} {
		if !hosts[h] {
			t.Errorf("falta port_scan a %s", h)
		}
	}
}

func TestLabStageWebTCP(t *testing.T) {
	p, _ := Lab("http://127.0.0.1:8080", false)
	got := call(t, p, "EXPLORACIÓN PREVIA:\nturno 1: port_scan 127.0.0.1 → done")
	tools := map[string]int{}
	for _, in := range got.Intents {
		tools[in.Tool]++
	}
	if tools["web_rules"] != 3 || tools["tcp_rules"] != 1 {
		t.Fatalf("tools=%v (esperaba 3 web_rules + 1 tcp_rules; seed dedup)", tools)
	}
}

func TestLabConfirmDeclaration(t *testing.T) {
	ctx := "EXPLORACIÓN PREVIA:\nturno 1: port_scan x → done\nturno 2: web_rules x → done\nturno 2: tcp_rules x → done\nCONFIRMABLES:\n" + confirmableLine + "\n" + traversalLine
	p, _ := Lab("http://127.0.0.1:8080", true)
	got := call(t, p, ctx)
	if len(got.Intents) != 2 || got.Intents[0].Tool != "confirm_secrets" || got.Intents[1].Tool != "confirm_path_traversal" {
		t.Fatalf("intents=%+v (esperaba drenar ambos confirmables en un turno)", got.Intents)
	}
	d := got.Intents[0].Declaration
	if d == nil || d.Destination != "http://127.0.0.1:8080/.env" || d.Origin == "" || d.Reasoning == "" || d.Method == "" {
		t.Fatalf("declaración inválida: %+v", d)
	}
	if got.Intents[1].Declaration == nil || got.Intents[1].Declaration.Destination != "http://127.0.0.1:8082" {
		t.Fatalf("declaración traversal: %+v", got.Intents[1].Declaration)
	}
	// supervisado: sin declaración obligatoria
	ps, _ := Lab("http://127.0.0.1:8080", false)
	gs := call(t, ps, ctx)
	if gs.Intents[0].Declaration != nil {
		t.Fatal("supervisado no requiere declaración")
	}
	// solo traversal pendiente → un intent
	ctx2 := strings.Replace(ctx, confirmableLine+"\n", "", 1)
	g2 := call(t, p, ctx2)
	if len(g2.Intents) != 1 || g2.Intents[0].Tool != "confirm_path_traversal" {
		t.Fatalf("traversal no drenado: %+v", g2.Intents)
	}
}

func TestLabADOnlySupervised(t *testing.T) {
	ctx := "EXPLORACIÓN PREVIA:\nturno 1: port_scan x → done\nturno 2: web_rules x → done\nturno 2: tcp_rules x → done\nCONFIRMABLES:\n(sin detecciones confirmables por ahora)"
	ps, _ := Lab("http://127.0.0.1:8080", false)
	gs := call(t, ps, ctx)
	if len(gs.Intents) != 1 || gs.Intents[0].Tool != "ad_recon" {
		t.Fatalf("supervisado: intents=%+v (esperaba ad_recon)", gs.Intents)
	}
	pa, _ := Lab("http://127.0.0.1:8080", true)
	ga := call(t, pa, ctx)
	if !ga.Done {
		t.Fatalf("autónomo debe terminar sin ad_recon (no proof-only): %+v", ga)
	}
	// con ad_recon ya explorado → done
	gd := call(t, ps, ctx+"\nturno 3: ad_recon 127.0.0.4 → done")
	if !gd.Done {
		t.Fatal("tour no terminó tras ad_recon")
	}
}

func TestWorkerCitesLastCallID(t *testing.T) {
	w := Worker()
	raw, _, err := w.Chat(context.Background(), []llm.Message{{Role: "user", Content: `<tool_output call_id="tc-aaa">x</tool_output> <tool_output call_id="tc-bbb">y</tool_output>`}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, `"tool_call_id":"tc-bbb"`) {
		t.Fatalf("worker no citó el último call_id: %s", raw)
	}
}

func TestWebTour(t *testing.T) {
	p, _ := Web("http://127.0.0.1:8080", false, true)
	g1 := call(t, p, "turno 1")
	if len(g1.Intents) != 2 || g1.Intents[0].Tool != "http_request" || g1.Intents[1].Tool != "web_rules" {
		t.Fatalf("recon: %+v", g1.Intents)
	}
	g2 := call(t, p, "CONFIRMABLES:\n"+confirmableLine)
	if len(g2.Intents) != 1 || g2.Intents[0].Tool != "confirm_secrets" || g2.Intents[0].Declaration == nil {
		t.Fatalf("confirm: %+v", g2.Intents)
	}
	g3 := call(t, p, "CONFIRMABLES:\n(sin detecciones confirmables por ahora)")
	if !g3.Done {
		t.Fatal("web tour no terminó")
	}
	pr, _ := Web("http://127.0.0.1:8080", true, false)
	if gr := call(t, pr, "resume"); !gr.Done {
		t.Fatal("resume web debe ir directo a done")
	}
}
