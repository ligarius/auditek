package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"auditek/internal/agent/state"
	"auditek/internal/agent/tools"
	"auditek/internal/findings"
	"auditek/internal/scope"
	"auditek/internal/ui"
)

type SessionInfo struct {
	ID         string
	Goal       string
	ScopePath  string
	ScanID     string
	Seed       string
	Status     string
	Autonomous bool // política persistida; la CLI la hereda salvo --autonomy explícito
}

func validateSessionID(id string) error {
	if !strings.HasPrefix(id, "agent-") || filepath.Base(id) != id {
		return fmt.Errorf("session id inválido: %q", id)
	}
	return nil
}

// openExistingState exige que la DB exista: state.Open la crearía vacía.
func openExistingState(stateDir, id string) (*state.DB, error) {
	dir, err := resolveStateDir(stateDir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, id+".db")
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("sesión %s no existe en %s", id, dir)
	}
	return state.Open(path)
}

// PeekSession lee los metadatos de una sesión sin modificar nada (para la CLI).
func PeekSession(stateDir, sessionID string, store *findings.Store) (SessionInfo, error) {
	if err := validateSessionID(sessionID); err != nil {
		return SessionInfo{}, err
	}
	st, err := openExistingState(stateDir, sessionID)
	if err != nil {
		return SessionInfo{}, err
	}
	defer st.Close()
	sess, ok, err := st.GetSession(sessionID)
	if err != nil {
		return SessionInfo{}, err
	}
	if !ok {
		return SessionInfo{}, fmt.Errorf("sesión %s sin registro en su DB", sessionID)
	}
	scan, ok, err := store.GetScan(sess.ScanID)
	if err != nil {
		return SessionInfo{}, err
	}
	if !ok {
		return SessionInfo{}, fmt.Errorf("el scan %s ya no existe en auditek.db", sess.ScanID)
	}
	var cfg sessionConfig
	if sess.ConfigJSON != "" {
		if err := json.Unmarshal([]byte(sess.ConfigJSON), &cfg); err != nil {
			return SessionInfo{}, fmt.Errorf("config_json corrupto en sesión %s: %w", sess.ID, err)
		}
	}
	return SessionInfo{
		ID: sess.ID, Goal: sess.Goal, ScopePath: sess.ScopePath,
		ScanID: sess.ScanID, Seed: scan.Target, Status: sess.Status, Autonomous: cfg.Autonomous,
	}, nil
}

func loadResumedSession(opts Options) (*session, error) {
	if err := validateSessionID(opts.ResumeSessionID); err != nil {
		return nil, err
	}
	st, err := openExistingState(opts.StateDir, opts.ResumeSessionID)
	if err != nil {
		return nil, err
	}
	s, err := resumeFrom(opts, st)
	if err != nil {
		st.Close()
		return nil, err
	}
	return s, nil
}

func resumeFrom(opts Options, st *state.DB) (*session, error) {
	sess, ok, err := st.GetSession(opts.ResumeSessionID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("sesión %s sin registro en su DB", opts.ResumeSessionID)
	}
	if sess.Status == "running" {
		ui.Warn("la sesión %s figura running (¿crash previo?); se asume un único proceso por sesión", sess.ID)
	}

	scan, ok, err := opts.Store.GetScan(sess.ScanID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("el scan %s ya no existe en auditek.db", sess.ScanID)
	}
	seed := scan.Target

	scopePath := sess.ScopePath
	if opts.ScopePath != "" {
		scopePath = opts.ScopePath
	}
	sc, err := scope.Load(scopePath)
	if err != nil {
		return nil, err
	}
	// el scope pudo cambiar o revocarse desde la sesión original: revalidar
	if !sc.IsAuthorized(scope.HostOf(seed)) {
		return nil, fmt.Errorf("%w: seed %q ya no está autorizado por %s", tools.ErrOutOfScope, seed, scopePath)
	}

	goal := sess.Goal
	if opts.Goal != "" {
		goal = opts.Goal
	}

	var persisted Budgets
	if sess.BudgetsJSON != "" {
		if err := json.Unmarshal([]byte(sess.BudgetsJSON), &persisted); err != nil {
			return nil, fmt.Errorf("budgets_json corrupto en sesión %s: %w", sess.ID, err)
		}
	}
	// los persistidos son el TOTAL de sesión; lo consumido se restaura abajo
	// y el remanente es total−consumido. Flags explícitos reemplazan el total.
	budgets := withDefaultBudgets(mergeBudgets(persisted, opts.Budgets))

	fs, err := opts.Store.GetFindingsByScan(sess.ScanID)
	if err != nil {
		return nil, err
	}
	dedup := map[string]bool{}
	for _, f := range fs {
		dedup[f.RuleID+"|"+f.Target] = true
	}

	lastTurn, err := st.LastTurn()
	if err != nil {
		return nil, err
	}
	tokens, err := st.TokenUsage()
	if err != nil {
		return nil, err
	}
	calls, err := st.ToolCallCount()
	if err != nil {
		return nil, err
	}

	hopHosts, err := st.HopHosts()
	if err != nil {
		return nil, err
	}
	hops := map[string]bool{}
	for _, h := range hopHosts {
		hops[h] = true
	}

	st.AbandonStaleIntents()
	budgetsJSON, _ := json.Marshal(budgets)
	configJSON, _ := json.Marshal(sessionConfig{Autonomous: opts.Policy.Autonomous})
	if err := st.ReopenSession(sess.ID, goal, scopePath, string(budgetsJSON), string(configJSON)); err != nil {
		return nil, err
	}

	opts.Goal = goal
	opts.ScopePath = scopePath
	opts.Budgets = budgets

	ui.Info("Reanudando sesión %s (scan %s) · turno %d · %d findings previos · %d/%d saltos · gates vuelven a preguntar", sess.ID, sess.ScanID, lastTurn+1, len(fs), len(hops), budgets.MaxHops)

	return &session{
		opts: opts, scope: sc, state: st, scanID: sess.ScanID, sessionID: sess.ID,
		seed: seed, startTurn: lastTurn + 1,
		tokens: tokens, toolCalls: calls,
		findings: fs, dedup: dedup, always: map[string]bool{}, hops: hops, status: "running",
	}, nil
}

func mergeBudgets(persisted, explicit Budgets) Budgets {
	if explicit.MaxTurns > 0 {
		persisted.MaxTurns = explicit.MaxTurns
	}
	if explicit.MaxWorkerSteps > 0 {
		persisted.MaxWorkerSteps = explicit.MaxWorkerSteps
	}
	if explicit.MaxTokens > 0 {
		persisted.MaxTokens = explicit.MaxTokens
	}
	if explicit.MaxWallTime > 0 {
		persisted.MaxWallTime = explicit.MaxWallTime
	}
	if explicit.MaxToolCalls > 0 {
		persisted.MaxToolCalls = explicit.MaxToolCalls
	}
	if explicit.MaxHops > 0 {
		persisted.MaxHops = explicit.MaxHops
	}
	return persisted
}