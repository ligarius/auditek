package state

// DB de sesión separada de ~/.auditek/auditek.db: churn alto durante el loop,
// archivable por sesión, y los findings siguen yendo al store compartido para
// que auditek report funcione sin cambios.
const schema = `
CREATE TABLE IF NOT EXISTS session (
	id TEXT PRIMARY KEY,
	goal TEXT NOT NULL,
	scope_path TEXT NOT NULL,
	scan_id TEXT NOT NULL,
	started_at DATETIME NOT NULL,
	ended_at DATETIME,
	status TEXT NOT NULL DEFAULT 'running',
	budgets_json TEXT,
	config_json TEXT
);

CREATE TABLE IF NOT EXISTS assets (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL,
	key TEXT NOT NULL UNIQUE,
	value_json TEXT,
	parent_key TEXT,
	first_seen DATETIME NOT NULL,
	last_seen DATETIME NOT NULL,
	source_tool_call_id TEXT,
	in_scope INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS intents (
	id TEXT PRIMARY KEY,
	turn INTEGER NOT NULL,
	tool TEXT NOT NULL,
	args_json TEXT NOT NULL,
	target TEXT NOT NULL,
	class TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	rationale TEXT,
	created_at DATETIME NOT NULL,
	finished_at DATETIME
);

CREATE TABLE IF NOT EXISTS tool_calls (
	id TEXT PRIMARY KEY,
	intent_id TEXT NOT NULL,
	tool TEXT NOT NULL,
	args_json TEXT NOT NULL,
	output_json TEXT,
	error TEXT,
	started_at DATETIME NOT NULL,
	duration_ms INTEGER,
	truncated INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS observations (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	intent_id TEXT,
	tool_call_id TEXT,
	summary TEXT NOT NULL,
	data_json TEXT,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	role TEXT NOT NULL,
	turn INTEGER NOT NULL,
	request_json TEXT NOT NULL,
	response_raw TEXT,
	prompt_tokens INTEGER,
	completion_tokens INTEGER,
	estimated INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	intent_id TEXT NOT NULL,
	class TEXT NOT NULL,
	decision TEXT NOT NULL,
	reason TEXT,
	decided_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_links (
	scan_id TEXT NOT NULL,
	finding_id INTEGER NOT NULL,
	tool_call_id TEXT NOT NULL,
	intent_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS confirmations (
	scan_id TEXT NOT NULL,
	confirmed_finding_id INTEGER NOT NULL,
	detected_finding_id INTEGER NOT NULL,
	method TEXT NOT NULL,
	tool_call_id TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	UNIQUE(confirmed_finding_id, detected_finding_id)
);

CREATE INDEX IF NOT EXISTS idx_intents_turn ON intents(turn);
CREATE INDEX IF NOT EXISTS idx_tool_calls_intent ON tool_calls(intent_id);
CREATE INDEX IF NOT EXISTS idx_assets_kind ON assets(kind);
CREATE INDEX IF NOT EXISTS idx_confirmations_scan ON confirmations(scan_id);

CREATE TABLE IF NOT EXISTS hops (
	host TEXT PRIMARY KEY,
	intent_id TEXT NOT NULL,
	first_seen DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS declarations (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	intent_id TEXT NOT NULL,
	origin TEXT NOT NULL,
	destination TEXT NOT NULL,
	reasoning TEXT NOT NULL,
	method TEXT NOT NULL,
	expected_impact TEXT,
	accepted INTEGER NOT NULL DEFAULT 0,
	tool_call_id TEXT,
	created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_declarations_intent ON declarations(intent_id);
`
