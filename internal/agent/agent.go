package agent

import (
	"time"

	"auditek/internal/agent/tools"
	"auditek/internal/findings"
	"auditek/internal/llm"
)

type Budgets struct {
	MaxTurns       int
	MaxWorkerSteps int
	MaxTokens      int
	MaxWallTime    time.Duration
	MaxToolCalls   int
	MaxHops        int // hosts nuevos (≠ seed) contactables por sesión; total en resume
}

func DefaultBudgets() Budgets {
	return Budgets{MaxTurns: 12, MaxWorkerSteps: 4, MaxTokens: 200000, MaxWallTime: 30 * time.Minute, MaxToolCalls: 60, MaxHops: 3}
}

// sessionConfig es la política persistida en session.config_json: en resume se
// hereda salvo flag explícito (lo resuelve la CLI con PeekSession).
type sessionConfig struct {
	Autonomous bool `json:"autonomous"`
}

type GatePolicy struct {
	GateRecon  bool // passive siempre auto; intrusive siempre gate; recon auto salvo esto
	Autonomous bool // default false=supervisado; true=intrusive proof-only se auto-aprueba con declaración
}

type ApprovalRequest struct {
	IntentID    string
	Tool        string
	Target      string
	ArgsJSON    string
	Class       tools.Class
	Why         string
	Declaration *Declaration // nil si el planner no declaró
}

type Decision struct {
	Approved bool
	Always   bool // aprobar siempre este tool+target en la sesión
	Abort    bool // abortar la sesión completa
	Reason   string
}

type Options struct {
	Goal         string
	Target       string // seed; vacío = primer target del scope
	ScopePath    string
	Planner      llm.Chatter
	Worker       llm.Chatter
	Store        *findings.Store
	StateDir     string // default ~/.auditek
	ResumeSessionID string // reanuda esta sesión persistida en vez de crear una nueva
	Budgets      Budgets
	Policy       GatePolicy
	Approver     func(ApprovalRequest) Decision // nil = fail-closed para gates
	ToolsEnv     tools.Env
	HideEvidence bool // true: al LLM solo metadatos; evidencia completa queda local
}

type Result struct {
	ScanID     string
	SessionID  string
	Findings   []findings.Finding
	Turns      int
	ToolCalls  int
	TokensUsed int
	Status     string // done|budget_exhausted|aborted|error
}
