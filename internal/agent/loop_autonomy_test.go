package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"auditek/internal/agent/state"
	"auditek/internal/agent/tools"
	"auditek/internal/findings"
	"auditek/internal/llm"
	"auditek/internal/scope"
)

// declaredConfirmPlanner: turno 1 recon; turno 2 confirm_secrets con la
// declaración dada (vacía = sin declaration); turno 3+ done.
func declaredConfirmPlanner(srvURL, decl string) *llm.Mock {
	return &llm.Mock{Fn: func(n int, msgs []llm.Message) string {
		if n == 1 {
			return reconPlan(srvURL)
		}
		if n == 2 {
			last := msgs[len(msgs)-1].Content
			m := confirmArgsRe.FindStringSubmatch(last)
			if m == nil {
				return donePlan
			}
			return fmt.Sprintf(`{"reasoning":"demostrar secretos","done":false,"intents":[{"tool":"confirm_secrets","args":%s,"target":"","why":"proof"%s}]}`, m[1], decl)
		}
		return donePlan
	}}
}

func validDecl(srvURL string) string {
	return fmt.Sprintf(`,"declaration":{"origin":%q,"destination":%q,"reasoning":"secretos expuestos en el seed","method":"validación estática proof-only","expected_impact":"secretos validados"}`, srvURL, srvURL)
}

// En autónomo, una intrusive proof-only con declaración válida se auto-aprueba
// SIN approver interactivo; la declaración queda persistida, aceptada y ligada
// al tool call que la ejecutó.
func TestAutonomousDeclaredAutoApproved(t *testing.T) {
	srv := vulnTarget(t, secretEnvBody)
	opts := baseOpts(t, srv.URL, declaredConfirmPlanner(srv.URL, validDecl(srv.URL)), &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Policy.Autonomous = true
	opts.Approver = nil // sin TTY: el riel declarado debe auto-aprobar

	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findRule(res.Findings, "secrets-validated"); !ok {
		t.Fatal("proof-only declarado no se auto-aprobó/ejecutó")
	}
	if res.ToolCalls != 3 {
		t.Fatalf("calls=%d (esperaba http+web_rules+confirm)", res.ToolCalls)
	}
	st, err := state.Open(filepath.Join(opts.StateDir, res.SessionID+".db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	decls, err := st.Declarations(10)
	if err != nil || len(decls) != 1 {
		t.Fatalf("declaraciones=%d err=%v", len(decls), err)
	}
	if !decls[0].Accepted || decls[0].ToolCallID == "" {
		t.Fatalf("declaración no aceptada o sin tool call: %+v", decls[0])
	}
	if ok, _ := st.ToolCallExists(decls[0].ToolCallID); !ok {
		t.Fatal("declaración ligada a un tool call inexistente")
	}
	cs, _ := st.Confirmations(res.ScanID)
	if len(cs) != 1 {
		t.Fatalf("confirmaciones=%d", len(cs))
	}
}

func TestAutonomousNoDeclarationFailClosed(t *testing.T) {
	srv := vulnTarget(t, secretEnvBody)
	opts := baseOpts(t, srv.URL, declaredConfirmPlanner(srv.URL, ""), &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Policy.Autonomous = true
	opts.Approver = nil
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findRule(res.Findings, "secrets-validated"); ok {
		t.Fatal("intrusiva sin declaración se ejecutó en autónomo")
	}
	if res.ToolCalls != 2 {
		t.Fatalf("calls=%d", res.ToolCalls)
	}
	st, _ := state.Open(filepath.Join(opts.StateDir, res.SessionID+".db"))
	defer st.Close()
	intents, _ := st.Intents(10)
	blocked := false
	for _, i := range intents {
		if i.Tool == "confirm_secrets" && i.Status == "blocked" && strings.Contains(i.Rationale, "declaración") {
			blocked = true
		}
	}
	if !blocked {
		t.Fatal("confirm_secrets sin declaración no quedó blocked por declaración")
	}
}

func TestAutonomousDestinationMismatchFailClosed(t *testing.T) {
	srv := vulnTarget(t, secretEnvBody)
	badDecl := fmt.Sprintf(`,"declaration":{"origin":%q,"destination":"http://127.0.0.9:9","reasoning":"r","method":"m","expected_impact":"i"}`, srv.URL)
	opts := baseOpts(t, srv.URL, declaredConfirmPlanner(srv.URL, badDecl), &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Policy.Autonomous = true
	opts.Approver = nil
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findRule(res.Findings, "secrets-validated"); ok {
		t.Fatal("declaración con destination distinto al target se auto-aprobó")
	}
	st, _ := state.Open(filepath.Join(opts.StateDir, res.SessionID+".db"))
	defer st.Close()
	decls, _ := st.Declarations(10)
	if len(decls) != 1 || decls[0].Accepted {
		t.Fatalf("declaración inválida no registrada como rechazada: %+v", decls)
	}
}

// exec_tool no es proof-only: en autónomo sigue requiriendo humano (fail-closed
// sin approver), aunque traiga declaración.
func TestAutonomousExecToolStillGated(t *testing.T) {
	srv := vulnTarget(t, "x")
	planner := &llm.Mock{Script: []string{
		fmt.Sprintf(`{"reasoning":"r","done":false,"intents":[{"tool":"exec_tool","args":{"name":"t","target":"127.0.0.1"},"target":"127.0.0.1","why":"w"%s}]}`, validDecl("http://127.0.0.1")),
		donePlan,
	}}
	opts := baseOpts(t, srv.URL, planner, &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Policy.Autonomous = true
	opts.ToolsEnv.ExecTools = []tools.ExecToolSpec{{Name: "t", Path: "/bin/true", Args: []string{"{{target}}"}}}
	opts.Approver = nil
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ToolCalls != 0 {
		t.Fatalf("exec_tool se auto-aprobó en autónomo: calls=%d", res.ToolCalls)
	}
	st, _ := state.Open(filepath.Join(opts.StateDir, res.SessionID+".db"))
	defer st.Close()
	intents, _ := st.Intents(10)
	if len(intents) != 1 || intents[0].Status != "blocked" {
		t.Fatalf("intents=%+v", intents)
	}
}

// En autónomo el worker no puede pedir intrusivas directamente: el planner
// debe emitir el intent con declaración.
func TestAutonomousWorkerIntrusiveRejected(t *testing.T) {
	srv := vulnTarget(t, secretEnvBody)
	opts := baseOpts(t, srv.URL, &llm.Mock{Script: []string{donePlan}}, &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Policy.Autonomous = true
	s, err := newSession(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer s.state.Close()
	s.reg = tools.NewRegistry(tools.Env{
		Scope: s.scope, ScanID: s.scanID, RulesDir: "../../rules",
		CurrentFindings: func() []findings.Finding { return s.findings },
	})
	det := findings.Finding{ScanID: s.scanID, RuleID: "exposed-env-file", RuleName: ".env expuesto", Target: srv.URL + "/.env", Severity: "high", Evidence: "DB_PASSWORD=secret123", Timestamp: time.Now()}
	saved := s.persistFindings([]findings.Finding{det}, "", "")
	if len(saved) != 1 {
		t.Fatal("detección no persistida")
	}
	args := fmt.Sprintf(`{"finding_id":%d,"target":%q}`, saved[0].ID, srv.URL+"/.env")
	rec, ok := s.workerToolCall(context.Background(), "int-test", workerToolRequest{Tool: "confirm_secrets", Args: json.RawMessage(args), Why: "w"})
	if ok || rec.id != "" {
		t.Fatal("worker ejecutó una intrusiva en modo autónomo")
	}
	if s.toolCalls != 0 {
		t.Fatalf("toolCalls=%d", s.toolCalls)
	}
}

func TestHopBudgetBlocksNewHosts(t *testing.T) {
	srv := vulnTarget(t, "x")
	plan := fmt.Sprintf(`{"reasoning":"r","done":false,"intents":[{"tool":"http_request","args":{"url":%q},"target":%q,"why":"seed"},{"tool":"http_request","args":{"url":"http://127.0.0.2:80/"},"target":"127.0.0.2","why":"hop1"},{"tool":"http_request","args":{"url":"http://127.0.0.3:80/"},"target":"127.0.0.3","why":"hop2"}]}`, srv.URL, srv.URL)
	planner := &llm.Mock{Script: []string{plan, donePlan}}
	opts := baseOpts(t, srv.URL, planner, &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Budgets.MaxHops = 1
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := state.Open(filepath.Join(opts.StateDir, res.SessionID+".db"))
	defer st.Close()
	intents, _ := st.Intents(10)
	byTarget := map[string]state.Intent{}
	for _, i := range intents {
		byTarget[i.Target] = i
	}
	if i := byTarget[srv.URL]; i.Status != "done" {
		t.Fatalf("seed status=%s (el seed no consume hop)", i.Status)
	}
	if i := byTarget["127.0.0.2"]; i.Status != "failed" && i.Status != "done" {
		t.Fatalf("hop1 status=%s (debió ejecutarse y consumir el hop)", i.Status)
	}
	if i := byTarget["127.0.0.3"]; i.Status != "blocked" || !strings.Contains(i.Rationale, "saltos") {
		t.Fatalf("hop2 status=%s rationale=%s (debió bloquearse por presupuesto)", i.Status, i.Rationale)
	}
	hs, _ := st.HopHosts()
	if len(hs) != 1 || hs[0] != "127.0.0.2" {
		t.Fatalf("hops=%v", hs)
	}
}

func TestHopBudgetResumeTotal(t *testing.T) {
	srv := vulnTarget(t, "x")
	plan1 := fmt.Sprintf(`{"reasoning":"r","done":false,"intents":[{"tool":"http_request","args":{"url":%q},"target":%q,"why":"seed"},{"tool":"http_request","args":{"url":"http://127.0.0.2:80/"},"target":"127.0.0.2","why":"hop1"}]}`, srv.URL, srv.URL)
	opts := baseOpts(t, srv.URL, &llm.Mock{Script: []string{plan1}}, &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Budgets.MaxTurns = 1
	opts.Budgets.MaxHops = 1
	res1, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}

	plan2 := `{"reasoning":"r","done":false,"intents":[{"tool":"http_request","args":{"url":"http://127.0.0.3:80/"},"target":"127.0.0.3","why":"hop2"}]}`
	opts2 := opts
	opts2.ResumeSessionID = res1.SessionID
	opts2.Goal = ""
	opts2.Target = ""
	opts2.Budgets = Budgets{MaxTurns: 2} // MaxHops hereda el total persistido (1)
	opts2.Planner = &llm.Mock{Script: []string{plan2, donePlan}}
	opts2.Worker = &llm.Mock{Fn: workerFn(srv.URL)}
	if _, err := Run(context.Background(), opts2); err != nil {
		t.Fatal(err)
	}
	st, _ := state.Open(filepath.Join(opts.StateDir, res1.SessionID+".db"))
	defer st.Close()
	intents, _ := st.Intents(10)
	blocked := false
	for _, i := range intents {
		if i.Target == "127.0.0.3" {
			if i.Status != "blocked" || !strings.Contains(i.Rationale, "saltos") {
				t.Fatalf("hop en resume status=%s rationale=%s (el budget es total de sesión)", i.Status, i.Rationale)
			}
			blocked = true
		}
	}
	if !blocked {
		t.Fatal("intent de hop en resume no registrado")
	}
	hs, _ := st.HopHosts()
	if len(hs) != 1 {
		t.Fatalf("hops tras resume=%v", hs)
	}
}

func TestPolicyPersistedAndPeeked(t *testing.T) {
	srv := vulnTarget(t, "x")
	opts := baseOpts(t, srv.URL, &llm.Mock{Script: []string{reconPlan(srv.URL)}}, &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Policy.Autonomous = true
	opts.Budgets.MaxTurns = 1
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	info, err := PeekSession(opts.StateDir, res.SessionID, opts.Store)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Autonomous {
		t.Fatal("PeekSession no refleja la política autónoma persistida")
	}
	st, _ := state.Open(filepath.Join(opts.StateDir, res.SessionID+".db"))
	defer st.Close()
	sess, _, _ := st.GetSession(res.SessionID)
	if !strings.Contains(sess.ConfigJSON, `"autonomous":true`) {
		t.Fatalf("config_json=%q", sess.ConfigJSON)
	}

	// sesión supervisada: política false persistida
	opts2 := baseOpts(t, srv.URL, &llm.Mock{Script: []string{reconPlan(srv.URL)}}, &llm.Mock{Fn: workerFn(srv.URL)})
	opts2.Budgets.MaxTurns = 1
	res2, err := Run(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	info2, err := PeekSession(opts2.StateDir, res2.SessionID, opts2.Store)
	if err != nil {
		t.Fatal(err)
	}
	if info2.Autonomous {
		t.Fatal("sesión supervisada peeked como autónoma")
	}
}

func TestLateralSurfaceText(t *testing.T) {
	st, err := state.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sc, err := scope.Load(writeScope(t))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	st.UpsertAsset(state.Asset{Kind: "port", Key: "127.0.0.1:445", ValueJSON: `{"open":true,"service":"microsoft-ds"}`, InScope: true}, now)
	st.UpsertAsset(state.Asset{Kind: "port", Key: "127.0.0.1:8080", ValueJSON: `{"open":true,"service":"http"}`, InScope: true}, now)
	st.UpsertAsset(state.Asset{Kind: "domain", Key: "sub.example.com", ValueJSON: `{"ips":["127.0.0.5"]}`, InScope: true}, now)
	st.UpsertAsset(state.Asset{Kind: "host", Key: "127.0.0.9", ValueJSON: `{"internal":true}`, InScope: true}, now)
	s := &session{
		opts:  Options{Budgets: DefaultBudgets()},
		scope: sc, state: st, scanID: "scan-x", seed: "http://127.0.0.1",
		hops: map[string]bool{},
		findings: []findings.Finding{
			{RuleID: "lateral-movement-surface", RuleName: "RDP accesible", Target: "127.0.0.1:3389", Severity: "high"},
			{RuleID: "exposed-env-file", Target: "http://127.0.0.1/.env", Evidence: "DB_HOST=10.0.0.9\nAPP=foo"},
		},
	}
	txt := s.lateralSurfaceText(15)
	for _, want := range []string{
		"[dentro] 127.0.0.1:445",
		"[dentro] 127.0.0.1:3389",
		"[dentro] 127.0.0.9",
		"[FUERA DE SCOPE — bloqueado] 10.0.0.9",
		"[FUERA DE SCOPE — bloqueado] sub.example.com",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("falta %q en superficie:\n%s", want, txt)
		}
	}
	if strings.Contains(txt, "8080") {
		t.Error("puerto no gestión listado como candidato lateral")
	}

	s.reg = tools.NewRegistry(tools.Env{Scope: sc, RulesDir: "../../rules"})
	ctx := s.plannerContext()
	if !strings.Contains(ctx, "SUPERFICIE LATERAL") || !strings.Contains(ctx, "saltos 0/3") {
		t.Errorf("plannerContext sin superficie o presupuesto de saltos:\n%s", ctx)
	}
}
