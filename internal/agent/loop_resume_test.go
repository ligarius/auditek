package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"auditek/internal/agent/state"
	"auditek/internal/agent/tools"
	"auditek/internal/findings"
	"auditek/internal/llm"
)

func singleIntentPlan(srvURL string) string {
	return fmt.Sprintf(`{"reasoning":"r","done":false,"intents":[{"tool":"http_request","args":{"url":%q},"target":%q,"why":"w"}]}`, srvURL, srvURL)
}

func countRule(fs []findings.Finding, ruleID string) int {
	n := 0
	for _, f := range fs {
		if f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestResumeAfterBudgetExhausted(t *testing.T) {
	srv := vulnTarget(t, "DB_PASSWORD=secret123\nAPI_KEY=abc\n")
	opts := baseOpts(t, srv.URL, &llm.Mock{Script: []string{reconPlan(srv.URL)}}, &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Budgets.MaxTurns = 1

	res1, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res1.Status != "budget_exhausted" || res1.Turns != 1 || res1.ToolCalls != 2 || len(res1.Findings) == 0 {
		t.Fatalf("run1: status=%s turns=%d calls=%d findings=%d", res1.Status, res1.Turns, res1.ToolCalls, len(res1.Findings))
	}
	n := len(res1.Findings)

	planner2 := &llm.Mock{Script: []string{donePlan}}
	opts2 := opts
	opts2.ResumeSessionID = res1.SessionID
	opts2.Goal = ""
	opts2.Target = ""
	opts2.Budgets = Budgets{MaxTurns: 2}
	opts2.Planner = planner2
	opts2.Worker = &llm.Mock{Fn: workerFn(srv.URL)}

	res2, err := Run(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	if res2.ScanID != res1.ScanID || res2.SessionID != res1.SessionID {
		t.Fatalf("IDs distintos: %s/%s vs %s/%s", res2.ScanID, res2.SessionID, res1.ScanID, res1.SessionID)
	}
	if res2.Status != "done" || res2.Turns != 2 || res2.ToolCalls != 2 {
		t.Fatalf("run2: status=%s turns=%d calls=%d", res2.Status, res2.Turns, res2.ToolCalls)
	}
	if res2.TokensUsed <= res1.TokensUsed {
		t.Fatalf("tokens no continuados: %d → %d", res1.TokensUsed, res2.TokensUsed)
	}
	if len(res2.Findings) != n {
		t.Fatalf("findings cambiaron: %d → %d", n, len(res2.Findings))
	}
	if countRule(res2.Findings, "exposed-env-file") != 1 || countRule(res2.Findings, "path-secrets-to-admin") != 1 {
		t.Fatal("duplicados tras resume (dedup/correlate)")
	}
	if len(planner2.Calls) != 1 {
		t.Fatalf("planner2 llamadas=%d", len(planner2.Calls))
	}
	st, err := state.Open(filepath.Join(opts.StateDir, res1.SessionID+".db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sess, _, _ := st.GetSession(res1.SessionID)
	if sess.Status != "done" {
		t.Fatalf("sesión status=%s", sess.Status)
	}
}

func TestResumeBudgetStillExhausted(t *testing.T) {
	srv := vulnTarget(t, "DB_PASSWORD=secret123\nAPI_KEY=abc\n")
	opts := baseOpts(t, srv.URL, &llm.Mock{Script: []string{reconPlan(srv.URL)}}, &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Budgets.MaxTurns = 1
	res1, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}

	planner2 := &llm.Mock{Script: []string{donePlan}}
	opts2 := opts
	opts2.ResumeSessionID = res1.SessionID
	opts2.Goal = ""
	opts2.Target = ""
	opts2.Budgets = Budgets{MaxToolCalls: 2} // ya consumidos en run1
	opts2.Planner = planner2
	res2, err := Run(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Status != "budget_exhausted" || len(planner2.Calls) != 0 {
		t.Fatalf("status=%s planner2_calls=%d", res2.Status, len(planner2.Calls))
	}
	if len(res2.Findings) != len(res1.Findings) {
		t.Fatal("findings perdidos")
	}
}

func TestResumeErrors(t *testing.T) {
	srv := vulnTarget(t, "DB_PASSWORD=x\n")
	opts := baseOpts(t, srv.URL, &llm.Mock{Script: []string{reconPlan(srv.URL)}}, &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Budgets.MaxTurns = 1
	res1, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("id inexistente", func(t *testing.T) {
		o := opts
		o.ResumeSessionID = "agent-noexiste"
		o.Planner = &llm.Mock{Script: []string{donePlan}}
		_, err := Run(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), "no existe") {
			t.Fatalf("err=%v", err)
		}
	})

	t.Run("id inválido", func(t *testing.T) {
		o := opts
		o.ResumeSessionID = "../evil"
		o.Planner = &llm.Mock{Script: []string{donePlan}}
		_, err := Run(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), "inválido") {
			t.Fatalf("err=%v", err)
		}
	})

	t.Run("scan borrado del store", func(t *testing.T) {
		emptyStore, err := findings.OpenAt(filepath.Join(t.TempDir(), "empty.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer emptyStore.Close()
		o := opts
		o.ResumeSessionID = res1.SessionID
		o.Store = emptyStore
		o.Planner = &llm.Mock{Script: []string{donePlan}}
		_, err = Run(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), "ya no existe") {
			t.Fatalf("err=%v", err)
		}
	})

	t.Run("scope revocado", func(t *testing.T) {
		if err := os.WriteFile(opts.ScopePath, []byte("authorized_by: test\ndate_signed: 2026-01-01\ntargets:\n  - ip_range: 10.0.0.0/8\n"), 0600); err != nil {
			t.Fatal(err)
		}
		o := opts
		o.ResumeSessionID = res1.SessionID
		o.Goal = ""
		o.Target = ""
		o.Planner = &llm.Mock{Script: []string{donePlan}}
		_, err := Run(context.Background(), o)
		if !errors.Is(err, tools.ErrOutOfScope) {
			t.Fatalf("err=%v, se esperaba ErrOutOfScope", err)
		}
	})
}

func TestResumeGoalOverride(t *testing.T) {
	srv := vulnTarget(t, "DB_PASSWORD=x\n")
	opts := baseOpts(t, srv.URL, &llm.Mock{Script: []string{reconPlan(srv.URL)}}, &llm.Mock{Fn: workerFn(srv.URL)})
	opts.Budgets.MaxTurns = 1
	res1, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}

	planner2 := &llm.Mock{Script: []string{donePlan}}
	opts2 := opts
	opts2.ResumeSessionID = res1.SessionID
	opts2.Goal = "nuevo goal"
	opts2.Target = ""
	opts2.Budgets = Budgets{MaxTurns: 2}
	opts2.Planner = planner2
	if _, err := Run(context.Background(), opts2); err != nil {
		t.Fatal(err)
	}

	st, err := state.Open(filepath.Join(opts.StateDir, res1.SessionID+".db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sess, _, _ := st.GetSession(res1.SessionID)
	if sess.Goal != "nuevo goal" {
		t.Fatalf("goal en DB=%q", sess.Goal)
	}
	last := planner2.Calls[0][len(planner2.Calls[0])-1].Content
	if !strings.Contains(last, "GOAL: nuevo goal") {
		t.Fatal("el planner no recibió el goal override")
	}
}

func TestResumeAlwaysNotPersisted(t *testing.T) {
	srv := vulnTarget(t, "DB_PASSWORD=x\n")
	opts := baseOpts(t, srv.URL,
		&llm.Mock{Script: []string{singleIntentPlan(srv.URL), donePlan}},
		&llm.Mock{Fn: workerFn(srv.URL)})
	opts.Policy.GateRecon = true
	opts.Approver = func(req ApprovalRequest) Decision { return Decision{Approved: true, Always: true} }
	res1, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res1.ToolCalls != 1 {
		t.Fatalf("run1 calls=%d", res1.ToolCalls)
	}

	opts2 := opts
	opts2.ResumeSessionID = res1.SessionID
	opts2.Goal = ""
	opts2.Target = ""
	opts2.Budgets = Budgets{MaxTurns: 4}
	opts2.Approver = nil // fail-closed: el mapa always no se persiste
	opts2.Planner = &llm.Mock{Script: []string{singleIntentPlan(srv.URL), donePlan}}
	res2, err := Run(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	if res2.ToolCalls != 1 {
		t.Fatalf("gate no repreguntó: calls=%d", res2.ToolCalls)
	}
	st, err := state.Open(filepath.Join(opts.StateDir, res1.SessionID+".db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	intents, _ := st.Intents(10)
	blocked := false
	for _, i := range intents {
		if i.Status == "blocked" {
			blocked = true
		}
	}
	if !blocked {
		t.Fatal("intent del resume no quedó blocked")
	}
}