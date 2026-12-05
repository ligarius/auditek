package state

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTemp(t *testing.T) *DB {
	t.Helper()
	d, err := Open(filepath.Join(t.TempDir(), "agent-test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestSessionLifecycle(t *testing.T) {
	d := openTemp(t)
	now := time.Now()
	s := Session{ID: NewID("agent"), Goal: "goal", ScopePath: "s.yaml", ScanID: "scan-x", StartedAt: now, Status: "running"}
	if err := d.CreateSession(s); err != nil {
		t.Fatal(err)
	}
	if err := d.EndSession(s.ID, "done", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var status string
	var ended time.Time
	if err := d.db.QueryRow(`SELECT status, ended_at FROM session WHERE id = ?`, s.ID).Scan(&status, &ended); err != nil {
		t.Fatal(err)
	}
	if status != "done" || ended.IsZero() {
		t.Fatalf("status=%q ended=%v", status, ended)
	}
}

func TestAssetUpsert(t *testing.T) {
	d := openTemp(t)
	now := time.Now()
	a := Asset{Kind: "host", Key: "127.0.0.1", ValueJSON: `{"ip":"127.0.0.1"}`, InScope: true, SourceToolCallID: "tc-1"}
	if err := d.UpsertAsset(a, now); err != nil {
		t.Fatal(err)
	}
	a.ValueJSON = `{"ip":"127.0.0.1","seen":2}`
	if err := d.UpsertAsset(a, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	assets, err := d.Assets(false, 10)
	if err != nil || len(assets) != 1 {
		t.Fatalf("upsert duplicó: %d err=%v", len(assets), err)
	}
	if assets[0].ValueJSON != a.ValueJSON {
		t.Fatalf("value no actualizado: %s", assets[0].ValueJSON)
	}

	out := Asset{Kind: "url", Key: "http://evil.example/x", InScope: false}
	if err := d.UpsertAsset(out, now); err != nil {
		t.Fatal(err)
	}
	inScope, _ := d.Assets(true, 10)
	if len(inScope) != 1 || inScope[0].Key != "127.0.0.1" {
		t.Fatalf("filtro in_scope incorrecto: %+v", inScope)
	}
}

func TestIntentsAndToolCalls(t *testing.T) {
	d := openTemp(t)
	now := time.Now()
	i := Intent{ID: NewID("int"), Turn: 1, Tool: "http_request", ArgsJSON: `{"url":"http://127.0.0.1:8080"}`, Target: "http://127.0.0.1:8080", Class: "recon", Status: "pending", CreatedAt: now}
	if err := d.InsertIntent(i); err != nil {
		t.Fatal(err)
	}
	if err := d.SetIntentStatus(i.ID, "running", ""); err != nil {
		t.Fatal(err)
	}
	if err := d.SetIntentStatus(i.ID, "done", "completado"); err != nil {
		t.Fatal(err)
	}
	intents, err := d.Intents(10)
	if err != nil || len(intents) != 1 || intents[0].Status != "done" || intents[0].Rationale != "completado" {
		t.Fatalf("intents: %+v err=%v", intents, err)
	}

	tc := ToolCall{ID: NewID("tc"), IntentID: i.ID, Tool: "http_request", ArgsJSON: i.ArgsJSON, OutputJSON: `{"status":200}`, StartedAt: now, DurationMS: 12}
	if err := d.InsertToolCall(tc); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.ToolCallExists(tc.ID); err != nil || !ok {
		t.Fatalf("ToolCallExists: %v %v", ok, err)
	}
	if ok, _ := d.ToolCallExists("tc-inexistente"); ok {
		t.Fatal("cita inválida aceptada")
	}
	calls, err := d.ToolCallsByIntent(i.ID)
	if err != nil || len(calls) != 1 || calls[0].OutputJSON != `{"status":200}` {
		t.Fatalf("calls: %+v err=%v", calls, err)
	}
}

func TestObservationsMessagesApprovalsLinks(t *testing.T) {
	d := openTemp(t)
	now := time.Now()
	if err := d.InsertObservation(Observation{IntentID: "int-1", ToolCallID: "tc-1", Summary: "servidor Apache", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertMessage(Message{Role: "planner", Turn: 1, RequestJSON: "[]", ResponseRaw: "{}", PromptTokens: 10, CompletionTokens: 5, Estimated: true, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertApproval(Approval{IntentID: "int-1", Class: "intrusive", Decision: "approved", Reason: "operador", DecidedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := d.LinkFinding("scan-x", 42, "tc-1", "int-1"); err != nil {
		t.Fatal(err)
	}
	links, err := d.FindingLinks("scan-x")
	if err != nil || len(links) != 1 || links[0].FindingID != 42 || links[0].ToolCallID != "tc-1" {
		t.Fatalf("links: %+v err=%v", links, err)
	}
}

func TestDigests(t *testing.T) {
	d := openTemp(t)
	now := time.Now()
	if got := d.AssetDigest(10); !strings.Contains(got, "sin assets") {
		t.Fatalf("digest vacío: %q", got)
	}
	if got := d.ExplorationDigest(10); !strings.Contains(got, "sin intents") {
		t.Fatalf("digest vacío: %q", got)
	}

	d.UpsertAsset(Asset{Kind: "host", Key: "127.0.0.1", InScope: true}, now)
	d.UpsertAsset(Asset{Kind: "url", Key: "http://evil.example", InScope: false}, now)
	d.InsertIntent(Intent{ID: "int-1", Turn: 1, Tool: "port_scan", ArgsJSON: "{}", Target: "127.0.0.1", Class: "recon", Status: "done", Rationale: strings.Repeat("x", 300), CreatedAt: now})

	ad := d.AssetDigest(10)
	if !strings.Contains(ad, "[host] 127.0.0.1") || !strings.Contains(ad, "FUERA DE SCOPE") {
		t.Fatalf("asset digest: %q", ad)
	}
	ed := d.ExplorationDigest(10)
	if !strings.Contains(ed, "turno 1: port_scan") || !strings.Contains(ed, "→ done") {
		t.Fatalf("exploration digest: %q", ed)
	}
	if strings.Contains(ed, strings.Repeat("x", 200)) {
		t.Fatal("rationale no truncado")
	}
}

func TestWAL(t *testing.T) {
	d := openTemp(t)
	var mode string
	if err := d.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode=%q", mode)
	}
}