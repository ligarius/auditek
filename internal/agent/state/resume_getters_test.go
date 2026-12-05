package state

import (
	"testing"
	"time"
)

func TestGetSessionReopen(t *testing.T) {
	d := openTemp(t)
	now := time.Now()
	s := Session{ID: "agent-x", Goal: "goal", ScopePath: "s.yaml", ScanID: "scan-x", StartedAt: now, Status: "running", BudgetsJSON: `{"MaxTurns":12}`}
	if err := d.CreateSession(s); err != nil {
		t.Fatal(err)
	}
	if err := d.EndSession(s.ID, "budget_exhausted", now); err != nil {
		t.Fatal(err)
	}
	got, ok, err := d.GetSession(s.ID)
	if err != nil || !ok {
		t.Fatalf("GetSession: ok=%v err=%v", ok, err)
	}
	if got.Goal != "goal" || got.ScanID != "scan-x" || got.Status != "budget_exhausted" || got.BudgetsJSON != s.BudgetsJSON {
		t.Fatalf("campos: %+v", got)
	}
	if _, ok, _ := d.GetSession("agent-nope"); ok {
		t.Fatal("sesión inexistente reportada como existente")
	}
	if err := d.ReopenSession(s.ID, "nuevo goal", "otro.yaml", `{"MaxTurns":20}`, `{"autonomous":true}`); err != nil {
		t.Fatal(err)
	}
	got, _, _ = d.GetSession(s.ID)
	if got.Status != "running" || got.Goal != "nuevo goal" || got.ScopePath != "otro.yaml" || got.BudgetsJSON != `{"MaxTurns":20}` || got.ConfigJSON != `{"autonomous":true}` {
		t.Fatalf("reopen: %+v", got)
	}
	var ended any
	d.db.QueryRow(`SELECT ended_at FROM session WHERE id = ?`, s.ID).Scan(&ended)
	if ended != nil {
		t.Fatalf("ended_at no limpiado: %v", ended)
	}
}

func TestResumeCounters(t *testing.T) {
	d := openTemp(t)
	now := time.Now()
	if n, _ := d.LastTurn(); n != 0 {
		t.Fatalf("LastTurn vacía=%d", n)
	}
	if n, _ := d.TokenUsage(); n != 0 {
		t.Fatalf("TokenUsage vacía=%d", n)
	}
	if n, _ := d.ToolCallCount(); n != 0 {
		t.Fatalf("ToolCallCount vacía=%d", n)
	}

	d.InsertIntent(Intent{ID: "i1", Turn: 1, Tool: "t", ArgsJSON: "{}", Target: "x", Class: "recon", Status: "done", CreatedAt: now})
	d.InsertIntent(Intent{ID: "i3", Turn: 3, Tool: "t", ArgsJSON: "{}", Target: "x", Class: "recon", Status: "done", CreatedAt: now})
	d.InsertMessage(Message{Role: "planner", Turn: 2, RequestJSON: "[]", PromptTokens: 10, CompletionTokens: 5, CreatedAt: now})
	d.InsertMessage(Message{Role: "worker", Turn: 4, RequestJSON: "[]", PromptTokens: 7, CompletionTokens: 3, CreatedAt: now})
	d.InsertToolCall(ToolCall{ID: "tc1", IntentID: "i1", Tool: "t", ArgsJSON: "{}", StartedAt: now})
	d.InsertToolCall(ToolCall{ID: "tc2", IntentID: "i3", Tool: "t", ArgsJSON: "{}", StartedAt: now})

	if n, _ := d.LastTurn(); n != 4 {
		t.Fatalf("LastTurn=%d, want 4 (messages)", n)
	}
	if n, _ := d.TokenUsage(); n != 25 {
		t.Fatalf("TokenUsage=%d, want 25", n)
	}
	if n, _ := d.ToolCallCount(); n != 2 {
		t.Fatalf("ToolCallCount=%d", n)
	}
}

func TestHops(t *testing.T) {
	d := openTemp(t)
	now := time.Now()
	if hs, err := d.HopHosts(); err != nil || len(hs) != 0 {
		t.Fatalf("hops vacía: %v %v", hs, err)
	}
	if err := d.InsertHop("10.0.0.2", "i1", now); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertHop("10.0.0.2", "i2", now); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertHop("10.0.0.3", "i3", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	hs, err := d.HopHosts()
	if err != nil || len(hs) != 2 || hs[0] != "10.0.0.2" || hs[1] != "10.0.0.3" {
		t.Fatalf("hops=%v err=%v (dedup por host, orden first_seen)", hs, err)
	}
}

func TestAbandonStaleIntents(t *testing.T) {
	d := openTemp(t)
	now := time.Now()
	d.InsertIntent(Intent{ID: "p", Turn: 1, Tool: "t", ArgsJSON: "{}", Target: "x", Class: "recon", Status: "pending", CreatedAt: now})
	d.InsertIntent(Intent{ID: "r", Turn: 1, Tool: "t", ArgsJSON: "{}", Target: "x", Class: "recon", Status: "running", CreatedAt: now})
	d.InsertIntent(Intent{ID: "d", Turn: 1, Tool: "t", ArgsJSON: "{}", Target: "x", Class: "recon", Status: "done", CreatedAt: now})
	n, err := d.AbandonStaleIntents()
	if err != nil || n != 2 {
		t.Fatalf("abandonados=%d err=%v", n, err)
	}
	intents, _ := d.Intents(10)
	for _, i := range intents {
		if i.ID == "d" && i.Status != "done" {
			t.Fatal("intent done modificado")
		}
		if (i.ID == "p" || i.ID == "r") && i.Status != "aborted" {
			t.Fatalf("intent %s status=%s", i.ID, i.Status)
		}
	}
}
