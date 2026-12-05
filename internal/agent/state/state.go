package state

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type DB struct {
	db *sql.DB
}

func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;"); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &DB{db: db}, nil
}

func (d *DB) Close() error { return d.db.Close() }

func NewID(prefix string) string {
	b := make([]byte, 6)
	rand.Read(b)
	return fmt.Sprintf("%s-%x", prefix, b)
}

type Session struct {
	ID          string
	Goal        string
	ScopePath   string
	ScanID      string
	StartedAt   time.Time
	Status      string
	BudgetsJSON string
	ConfigJSON  string
}

func (d *DB) CreateSession(s Session) error {
	_, err := d.db.Exec(
		`INSERT INTO session (id, goal, scope_path, scan_id, started_at, status, budgets_json, config_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.Goal, s.ScopePath, s.ScanID, s.StartedAt, s.Status, s.BudgetsJSON, s.ConfigJSON,
	)
	return err
}

func (d *DB) EndSession(id, status string, endedAt time.Time) error {
	_, err := d.db.Exec(`UPDATE session SET status = ?, ended_at = ? WHERE id = ?`, status, endedAt, id)
	return err
}

func (d *DB) GetSession(id string) (Session, bool, error) {
	var s Session
	var ended sql.NullTime
	var budgets, config sql.NullString
	err := d.db.QueryRow(
		`SELECT id, goal, scope_path, scan_id, started_at, ended_at, status, budgets_json, config_json
		 FROM session WHERE id = ?`, id).
		Scan(&s.ID, &s.Goal, &s.ScopePath, &s.ScanID, &s.StartedAt, &ended, &s.Status, &budgets, &config)
	if err == sql.ErrNoRows {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, err
	}
	s.BudgetsJSON, s.ConfigJSON = budgets.String, config.String
	return s, true, nil
}

// ReopenSession marca la sesión como running de nuevo con los valores
// efectivos del resume (goal/scope/budgets pudieron recibir overrides).
func (d *DB) ReopenSession(id, goal, scopePath, budgetsJSON, configJSON string) error {
	_, err := d.db.Exec(
		`UPDATE session SET status = 'running', ended_at = NULL, goal = ?, scope_path = ?, budgets_json = ?, config_json = ? WHERE id = ?`,
		goal, scopePath, budgetsJSON, configJSON, id)
	return err
}

// LastTurn cubre también turnos que murieron en error de planner sin intents.
func (d *DB) LastTurn() (int, error) {
	var n int
	err := d.db.QueryRow(
		`SELECT MAX(t) FROM (
		   SELECT COALESCE(MAX(turn), 0) t FROM intents
		   UNION ALL
		   SELECT COALESCE(MAX(turn), 0) t FROM messages)`).Scan(&n)
	return n, err
}

func (d *DB) TokenUsage() (int, error) {
	var n sql.NullInt64
	err := d.db.QueryRow(`SELECT SUM(COALESCE(prompt_tokens, 0) + COALESCE(completion_tokens, 0)) FROM messages`).Scan(&n)
	return int(n.Int64), err
}

func (d *DB) ToolCallCount() (int, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM tool_calls`).Scan(&n)
	return n, err
}

// AbandonStaleIntents cierra intents pending/running de una sesión interrumpida
// para que el exploration digest no muestre trabajo fantasma como activo.
func (d *DB) AbandonStaleIntents() (int64, error) {
	res, err := d.db.Exec(
		`UPDATE intents SET status = 'aborted', rationale = 'sesión interrumpida', finished_at = ?
		 WHERE status IN ('pending', 'running')`, time.Now())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

type Asset struct {
	Kind             string // host|port|service|url|domain|tech
	Key              string
	ValueJSON        string
	ParentKey        string
	SourceToolCallID string
	InScope          bool
}

func (d *DB) UpsertAsset(a Asset, now time.Time) error {
	inScope := 0
	if a.InScope {
		inScope = 1
	}
	_, err := d.db.Exec(
		`INSERT INTO assets (kind, key, value_json, parent_key, first_seen, last_seen, source_tool_call_id, in_scope)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET
		   last_seen = excluded.last_seen,
		   value_json = excluded.value_json,
		   in_scope = excluded.in_scope`,
		a.Kind, a.Key, a.ValueJSON, a.ParentKey, now, now, a.SourceToolCallID, inScope,
	)
	return err
}

func (d *DB) Assets(inScopeOnly bool, limit int) ([]Asset, error) {
	q := `SELECT kind, key, value_json, parent_key, source_tool_call_id, in_scope FROM assets`
	if inScopeOnly {
		q += ` WHERE in_scope = 1`
	}
	q += ` ORDER BY kind, key LIMIT ?`
	rows, err := d.db.Query(q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Asset
	for rows.Next() {
		var a Asset
		var inScope int
		var value, parent, source sql.NullString
		if err := rows.Scan(&a.Kind, &a.Key, &value, &parent, &source, &inScope); err != nil {
			return nil, err
		}
		a.ValueJSON, a.ParentKey, a.SourceToolCallID = value.String, parent.String, source.String
		a.InScope = inScope == 1
		out = append(out, a)
	}
	return out, rows.Err()
}

type Intent struct {
	ID        string
	Turn      int
	Tool      string
	ArgsJSON  string
	Target    string
	Class     string
	Status    string // pending|approved|rejected|running|done|failed|blocked|aborted
	Rationale string
	CreatedAt time.Time
}

func (d *DB) InsertIntent(i Intent) error {
	_, err := d.db.Exec(
		`INSERT INTO intents (id, turn, tool, args_json, target, class, status, rationale, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		i.ID, i.Turn, i.Tool, i.ArgsJSON, i.Target, i.Class, i.Status, i.Rationale, i.CreatedAt,
	)
	return err
}

func (d *DB) SetIntentStatus(id, status, rationale string) error {
	var finished any
	if status == "done" || status == "failed" || status == "rejected" || status == "blocked" {
		finished = time.Now()
	}
	_, err := d.db.Exec(`UPDATE intents SET status = ?, rationale = ?, finished_at = ? WHERE id = ?`, status, rationale, finished, id)
	return err
}

func (d *DB) Intents(limit int) ([]Intent, error) {
	rows, err := d.db.Query(
		`SELECT id, turn, tool, args_json, target, class, status, rationale, created_at
		 FROM intents ORDER BY turn DESC, created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Intent
	for rows.Next() {
		var i Intent
		var rationale sql.NullString
		if err := rows.Scan(&i.ID, &i.Turn, &i.Tool, &i.ArgsJSON, &i.Target, &i.Class, &i.Status, &rationale, &i.CreatedAt); err != nil {
			return nil, err
		}
		i.Rationale = rationale.String
		out = append(out, i)
	}
	return out, rows.Err()
}

type ToolCall struct {
	ID         string
	IntentID   string
	Tool       string
	ArgsJSON   string
	OutputJSON string
	Error      string
	StartedAt  time.Time
	DurationMS int64
	Truncated  bool
}

func (d *DB) InsertToolCall(tc ToolCall) error {
	trunc := 0
	if tc.Truncated {
		trunc = 1
	}
	_, err := d.db.Exec(
		`INSERT INTO tool_calls (id, intent_id, tool, args_json, output_json, error, started_at, duration_ms, truncated)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tc.ID, tc.IntentID, tc.Tool, tc.ArgsJSON, tc.OutputJSON, tc.Error, tc.StartedAt, tc.DurationMS, trunc,
	)
	return err
}

func (d *DB) ToolCallExists(id string) (bool, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM tool_calls WHERE id = ?`, id).Scan(&n)
	return n > 0, err
}

func (d *DB) GetToolCall(id string) (ToolCall, bool, error) {
	var tc ToolCall
	var output, errStr sql.NullString
	var trunc int
	err := d.db.QueryRow(
		`SELECT id, intent_id, tool, args_json, output_json, error, started_at, duration_ms, truncated
		 FROM tool_calls WHERE id = ?`, id).
		Scan(&tc.ID, &tc.IntentID, &tc.Tool, &tc.ArgsJSON, &output, &errStr, &tc.StartedAt, &tc.DurationMS, &trunc)
	if err == sql.ErrNoRows {
		return ToolCall{}, false, nil
	}
	if err != nil {
		return ToolCall{}, false, err
	}
	tc.OutputJSON, tc.Error, tc.Truncated = output.String, errStr.String, trunc == 1
	return tc, true, nil
}

func (d *DB) ToolCallsByIntent(intentID string) ([]ToolCall, error) {
	rows, err := d.db.Query(
		`SELECT id, intent_id, tool, args_json, output_json, error, started_at, duration_ms, truncated
		 FROM tool_calls WHERE intent_id = ? ORDER BY started_at`, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolCall
	for rows.Next() {
		var tc ToolCall
		var output, errStr sql.NullString
		var trunc int
		if err := rows.Scan(&tc.ID, &tc.IntentID, &tc.Tool, &tc.ArgsJSON, &output, &errStr, &tc.StartedAt, &tc.DurationMS, &trunc); err != nil {
			return nil, err
		}
		tc.OutputJSON, tc.Error, tc.Truncated = output.String, errStr.String, trunc == 1
		out = append(out, tc)
	}
	return out, rows.Err()
}

type Observation struct {
	IntentID   string
	ToolCallID string
	Summary    string
	DataJSON   string
	CreatedAt  time.Time
}

func (d *DB) InsertObservation(o Observation) error {
	_, err := d.db.Exec(
		`INSERT INTO observations (intent_id, tool_call_id, summary, data_json, created_at) VALUES (?, ?, ?, ?, ?)`,
		o.IntentID, o.ToolCallID, o.Summary, o.DataJSON, o.CreatedAt,
	)
	return err
}

type Message struct {
	Role             string // planner|worker
	Turn             int
	RequestJSON      string
	ResponseRaw      string
	PromptTokens     int
	CompletionTokens int
	Estimated        bool
	CreatedAt        time.Time
}

func (d *DB) InsertMessage(m Message) error {
	est := 0
	if m.Estimated {
		est = 1
	}
	_, err := d.db.Exec(
		`INSERT INTO messages (role, turn, request_json, response_raw, prompt_tokens, completion_tokens, estimated, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		m.Role, m.Turn, m.RequestJSON, m.ResponseRaw, m.PromptTokens, m.CompletionTokens, est, m.CreatedAt,
	)
	return err
}

type Approval struct {
	IntentID  string
	Class     string
	Decision  string // approved|rejected|auto
	Reason    string
	DecidedAt time.Time
}

func (d *DB) InsertApproval(a Approval) error {
	_, err := d.db.Exec(
		`INSERT INTO approvals (intent_id, class, decision, reason, decided_at) VALUES (?, ?, ?, ?, ?)`,
		a.IntentID, a.Class, a.Decision, a.Reason, a.DecidedAt,
	)
	return err
}

type FindingLink struct {
	ScanID     string
	FindingID  int64
	ToolCallID string
	IntentID   string
}

func (d *DB) LinkFinding(scanID string, findingID int64, toolCallID, intentID string) error {
	_, err := d.db.Exec(
		`INSERT INTO finding_links (scan_id, finding_id, tool_call_id, intent_id) VALUES (?, ?, ?, ?)`,
		scanID, findingID, toolCallID, intentID,
	)
	return err
}

func (d *DB) FindingLinks(scanID string) ([]FindingLink, error) {
	rows, err := d.db.Query(`SELECT scan_id, finding_id, tool_call_id, intent_id FROM finding_links WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingLink
	for rows.Next() {
		var l FindingLink
		if err := rows.Scan(&l.ScanID, &l.FindingID, &l.ToolCallID, &l.IntentID); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// Confirmation enlaza un finding confirmado (proof) con la detección que
// demuestra. Auditoría/contexto del planner; el badge no depende de esto.
type Confirmation struct {
	ScanID             string
	ConfirmedFindingID int64
	DetectedFindingID  int64
	Method             string
	ToolCallID         string
	CreatedAt          time.Time
}

func (d *DB) LinkConfirmation(c Confirmation) error {
	_, err := d.db.Exec(
		`INSERT OR IGNORE INTO confirmations (scan_id, confirmed_finding_id, detected_finding_id, method, tool_call_id, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		c.ScanID, c.ConfirmedFindingID, c.DetectedFindingID, c.Method, c.ToolCallID, c.CreatedAt,
	)
	return err
}

func (d *DB) Confirmations(scanID string) ([]Confirmation, error) {
	rows, err := d.db.Query(
		`SELECT scan_id, confirmed_finding_id, detected_finding_id, method, tool_call_id, created_at
		 FROM confirmations WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Confirmation
	for rows.Next() {
		var c Confirmation
		if err := rows.Scan(&c.ScanID, &c.ConfirmedFindingID, &c.DetectedFindingID, &c.Method, &c.ToolCallID, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Declaration registra la reflexión declarada de un intent intrusivo (auditoría
// de saltos intentados, aceptados o no). accepted refleja el resultado del gate.
type Declaration struct {
	IntentID       string
	Origin         string
	Destination    string
	Reasoning      string
	Method         string
	ExpectedImpact string
	Accepted       bool
	ToolCallID     string
	CreatedAt      time.Time
}

func (d *DB) InsertDeclaration(decl Declaration) error {
	accepted := 0
	if decl.Accepted {
		accepted = 1
	}
	_, err := d.db.Exec(
		`INSERT INTO declarations (intent_id, origin, destination, reasoning, method, expected_impact, accepted, tool_call_id, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		decl.IntentID, decl.Origin, decl.Destination, decl.Reasoning, decl.Method, decl.ExpectedImpact, accepted, decl.ToolCallID, decl.CreatedAt,
	)
	return err
}

func (d *DB) SetDeclarationToolCall(intentID, toolCallID string) error {
	_, err := d.db.Exec(`UPDATE declarations SET tool_call_id = ? WHERE intent_id = ?`, toolCallID, intentID)
	return err
}

// ConfirmAttempts devuelve los finding_ids cuyo proof ya se intentó (con o sin
// éxito). CONFIRMABLES no debe re-listarlos: un negativo honesto no se reintenta
// y un positivo ya quedó excluido vía confirmations.
func (d *DB) ConfirmAttempts() (map[int64]bool, error) {
	rows, err := d.db.Query(`SELECT args_json FROM tool_calls WHERE tool LIKE 'confirm_%'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var args string
		if err := rows.Scan(&args); err != nil {
			return nil, err
		}
		var a struct {
			FindingID int64 `json:"finding_id"`
		}
		if json.Unmarshal([]byte(args), &a) == nil && a.FindingID != 0 {
			out[a.FindingID] = true
		}
	}
	return out, rows.Err()
}

// InsertHop registra un host nuevo contactado (≠ seed). El presupuesto de
// saltos es un total de sesión: en resume se restaura desde esta tabla.
func (d *DB) InsertHop(host, intentID string, now time.Time) error {
	_, err := d.db.Exec(
		`INSERT OR IGNORE INTO hops (host, intent_id, first_seen) VALUES (?, ?, ?)`,
		host, intentID, now)
	return err
}

func (d *DB) HopHosts() ([]string, error) {
	rows, err := d.db.Query(`SELECT host FROM hops ORDER BY first_seen`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (d *DB) Declarations(limit int) ([]Declaration, error) {
	rows, err := d.db.Query(
		`SELECT intent_id, origin, destination, reasoning, method, expected_impact, accepted, tool_call_id, created_at
		 FROM declarations ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Declaration
	for rows.Next() {
		var decl Declaration
		var accepted int
		var impact, callID sql.NullString
		if err := rows.Scan(&decl.IntentID, &decl.Origin, &decl.Destination, &decl.Reasoning, &decl.Method, &impact, &accepted, &callID, &decl.CreatedAt); err != nil {
			return nil, err
		}
		decl.ExpectedImpact, decl.ToolCallID, decl.Accepted = impact.String, callID.String, accepted == 1
		out = append(out, decl)
	}
	return out, rows.Err()
}
