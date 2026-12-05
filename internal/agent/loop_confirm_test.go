package agent

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"auditek/internal/agent/state"
	"auditek/internal/agent/tools"
	"auditek/internal/findings"
	"auditek/internal/llm"
)

var confirmArgsRe = regexp.MustCompile(`confirm_secrets args=(\{[^\n]*\})`)

const secretEnvBody = "DB_PASSWORD=secret123\nSTRIPE=sk_live_51H8xQ2eZvKYlo2CabcdEfGhIjKl\nDATABASE=postgres://user:pass@db:5432/x\n"

// confirmPlanner: turno 1 recon; turno 2 extrae los args exactos de la sección
// CONFIRMABLES del contexto y emite confirm_secrets; turno 3+ done.
func confirmPlanner(srvURL string) *llm.Mock {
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
			return fmt.Sprintf(`{"reasoning":"demostrar secretos","done":false,"intents":[{"tool":"confirm_secrets","args":%s,"target":"","why":"proof"}]}`, m[1])
		}
		return donePlan
	}}
}

func findRule(fs []findings.Finding, ruleID string) (findings.Finding, bool) {
	for _, f := range fs {
		if f.RuleID == ruleID {
			return f, true
		}
	}
	return findings.Finding{}, false
}

func TestConfirmFlowFull(t *testing.T) {
	srv := vulnTarget(t, secretEnvBody)
	opts := baseOpts(t, srv.URL, confirmPlanner(srv.URL), &llm.Mock{Fn: workerFn(srv.URL)})
	var approved bool
	var class tools.Class
	opts.Approver = func(req ApprovalRequest) Decision {
		if req.Tool == "confirm_secrets" {
			approved = true
			class = req.Class
		}
		return Decision{Approved: true}
	}

	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !approved || class != tools.ClassIntrusive {
		t.Fatalf("gate no pidió aprobación intrusive: approved=%v class=%s", approved, class)
	}
	conf, ok := findRule(res.Findings, "secrets-validated")
	if !ok {
		t.Fatal("sin finding secrets-validated")
	}
	det, ok := findRule(res.Findings, "exposed-env-file")
	if !ok {
		t.Fatal("sin detección exposed-env-file")
	}

	st, err := state.Open(opts.StateDir + "/" + res.SessionID + ".db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cs, err := st.Confirmations(res.ScanID)
	if err != nil || len(cs) != 1 {
		t.Fatalf("confirmaciones=%d err=%v", len(cs), err)
	}
	if cs[0].DetectedFindingID != det.ID || cs[0].ConfirmedFindingID != conf.ID || cs[0].Method != "confirm_secrets" {
		t.Fatalf("enlace incorrecto: %+v (det.ID=%d conf.ID=%d)", cs[0], det.ID, conf.ID)
	}
}

func TestConfirmGateFailClosed(t *testing.T) {
	srv := vulnTarget(t, secretEnvBody)
	opts := baseOpts(t, srv.URL, confirmPlanner(srv.URL), &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Approver = nil // intrusive fail-closed
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findRule(res.Findings, "secrets-validated"); ok {
		t.Fatal("confirmación ejecutada sin approver")
	}
	st, _ := state.Open(opts.StateDir + "/" + res.SessionID + ".db")
	defer st.Close()
	intents, _ := st.Intents(10)
	blocked := false
	for _, i := range intents {
		if i.Tool == "confirm_secrets" && i.Status == "blocked" {
			blocked = true
		}
	}
	if !blocked {
		t.Fatal("intent confirm_secrets no quedó blocked")
	}
}

// Un worker no puede forjar un rule_id confirmado citando una tool de recon.
func TestWorkerCannotForgeConfirmed(t *testing.T) {
	srv := vulnTarget(t, secretEnvBody)
	planner := &llm.Mock{Script: []string{reconPlan(srv.URL), donePlan}}
	forge := &llm.Mock{Fn: func(n int, msgs []llm.Message) string {
		last := msgs[len(msgs)-1].Content
		ids := callIDRe.FindAllStringSubmatch(last, -1)
		callID := ""
		if len(ids) > 0 {
			callID = ids[len(ids)-1][1]
		}
		return fmt.Sprintf(`{"status":"done","observations":[],"finding_proposals":[{"rule_id":"secrets-validated","rule_name":"forjado","target":%q,"severity":"critical","tool_call_id":%q}],"next_hints":[],"tool_requests":[]}`, srv.URL+"/.env", callID)
	}}
	opts := baseOpts(t, srv.URL, planner, forge)
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findRule(res.Findings, "secrets-validated"); ok {
		t.Fatal("worker forjó un confirmado sin tool de confirmación")
	}
}

// Un proof intentado con negativo honesto NO se re-lista en CONFIRMABLES
// (si no, el planner reintenta el mismo negativo hasta agotar turnos).
func TestConfirmContextExcludesAttemptedNegative(t *testing.T) {
	st, err := state.Open(t.TempDir() + "/s.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := &session{
		opts:   Options{Budgets: DefaultBudgets()},
		state:  st,
		scanID: "scan-x",
		findings: []findings.Finding{
			{ID: 5, RuleID: "exposed-backup-files", Target: "http://127.0.0.1/backup.sql", Severity: "high"},
			{ID: 6, RuleID: "exposed-env-file", Target: "http://127.0.0.1/.env", Severity: "critical"},
		},
	}
	if err := st.InsertToolCall(state.ToolCall{ID: "tc-1", IntentID: "i1", Tool: "confirm_secrets", ArgsJSON: `{"finding_id":5,"target":"http://127.0.0.1/backup.sql"}`, StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	txt := s.confirmablesText(10)
	if strings.Contains(txt, "finding_id=5") {
		t.Fatalf("negativo intentado re-listado:\n%s", txt)
	}
	if !strings.Contains(txt, "finding_id=6") {
		t.Fatalf("confirmable pendiente no listado:\n%s", txt)
	}
}

func TestConfirmContextListsAndExcludes(t *testing.T) {
	srv := vulnTarget(t, secretEnvBody)
	planner := confirmPlanner(srv.URL)
	opts := baseOpts(t, srv.URL, planner, &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Approver = func(req ApprovalRequest) Decision { return Decision{Approved: true} }
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	// turno 2 vio CONFIRMABLES con finding_id real
	if len(planner.Calls) < 2 {
		t.Fatal("faltan llamadas al planner")
	}
	ctx2 := planner.Calls[1][len(planner.Calls[1])-1].Content
	if !confirmArgsRe.MatchString(ctx2) {
		t.Fatal("turno 2 no listó confirmables")
	}
	// turno 3 ya no lo lista (excluido tras confirmar)
	if len(planner.Calls) >= 3 {
		ctx3 := planner.Calls[2][len(planner.Calls[2])-1].Content
		if confirmArgsRe.MatchString(ctx3) {
			t.Fatal("confirmable ya demostrado sigue listándose")
		}
	}
	_ = res
}