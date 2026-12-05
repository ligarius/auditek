package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"auditek/internal/agent/state"
	"auditek/internal/agent/tools"
	"auditek/internal/classify"
	"auditek/internal/correlate"
	"auditek/internal/findings"
	"auditek/internal/scope"
	"auditek/internal/ui"
)

type session struct {
	opts      Options
	scope     *scope.Scope
	reg       *tools.Registry
	state     *state.DB
	scanID    string
	sessionID string
	seed      string
	startTurn int
	turn      int
	tokens    int
	toolCalls int
	findings  []findings.Finding
	dedup     map[string]bool
	always    map[string]bool
	hops      map[string]bool // hosts nuevos (≠ seed) ya contactados
	status    string
}

func Run(ctx context.Context, opts Options) (*Result, error) {
	if opts.Planner == nil || opts.Worker == nil {
		return nil, fmt.Errorf("planner y worker requeridos")
	}
	if opts.Store == nil {
		return nil, fmt.Errorf("store de findings requerido")
	}
	var s *session
	var err error
	if opts.ResumeSessionID != "" {
		s, err = loadResumedSession(opts)
	} else {
		s, err = newSession(opts)
	}
	if err != nil {
		return nil, err
	}
	defer s.state.Close()
	return s.execute(ctx)
}

func newSession(opts Options) (*session, error) {
	if opts.Goal == "" {
		return nil, fmt.Errorf("goal requerido (--goal)")
	}
	opts.Budgets = withDefaultBudgets(opts.Budgets)

	sc, err := scope.Load(opts.ScopePath)
	if err != nil {
		return nil, err
	}
	seed := opts.Target
	if seed == "" {
		seed = firstScopeTarget(sc)
	}
	if seed == "" {
		return nil, fmt.Errorf("sin target seed: usa --target o declara targets en el scope")
	}
	if !sc.IsAuthorized(scope.HostOf(seed)) {
		return nil, fmt.Errorf("%w: seed %q no está en el scope", tools.ErrOutOfScope, seed)
	}

	scanID := findings.NewScanID()
	if err := opts.Store.SaveScan(findings.Scan{ID: scanID, Type: "agent", Target: seed, StartedAt: time.Now()}); err != nil {
		return nil, err
	}

	stateDir, err := resolveStateDir(opts.StateDir)
	if err != nil {
		return nil, err
	}
	sessionID := state.NewID("agent")
	st, err := state.Open(filepath.Join(stateDir, sessionID+".db"))
	if err != nil {
		return nil, err
	}

	budgetsJSON, _ := json.Marshal(opts.Budgets)
	configJSON, _ := json.Marshal(sessionConfig{Autonomous: opts.Policy.Autonomous})
	if err := st.CreateSession(state.Session{
		ID: sessionID, Goal: opts.Goal, ScopePath: opts.ScopePath, ScanID: scanID,
		StartedAt: time.Now(), Status: "running", BudgetsJSON: string(budgetsJSON), ConfigJSON: string(configJSON),
	}); err != nil {
		st.Close()
		return nil, err
	}

	return &session{
		opts: opts, scope: sc, state: st, scanID: scanID, sessionID: sessionID,
		seed: seed, startTurn: 1,
		dedup: map[string]bool{}, always: map[string]bool{}, hops: map[string]bool{}, status: "running",
	}, nil
}

// execute es el tail común de sesión nueva y reanudada: wiring de tools,
// loop, correlación final y resultado.
func (s *session) execute(ctx context.Context) (*Result, error) {
	env := s.opts.ToolsEnv
	env.Scope = s.scope
	env.ScanID = s.scanID
	env.CurrentFindings = func() []findings.Finding { return s.findings }
	s.reg = tools.NewRegistry(env)

	kind := "host"
	if strings.Contains(s.seed, "://") {
		kind = "url"
	}
	s.state.UpsertAsset(state.Asset{Kind: kind, Key: s.seed, ValueJSON: "{}", InScope: true}, time.Now())

	runCtx, cancel := context.WithTimeout(ctx, s.opts.Budgets.MaxWallTime)
	defer cancel()
	s.run(runCtx)

	// correlación una sola vez al final, sobre todo lo persistido
	all, err := s.opts.Store.GetFindingsByScan(s.scanID)
	if err == nil {
		var derived []findings.Finding
		for _, f := range correlate.Correlate(s.scanID, all) {
			key := f.RuleID + "|" + f.Target
			if !s.dedup[key] {
				s.dedup[key] = true
				derived = append(derived, f)
			}
		}
		if len(derived) > 0 {
			s.opts.Store.SaveFindings(s.scanID, derived)
		}
	}
	s.state.EndSession(s.sessionID, s.status, time.Now())

	final, err := s.opts.Store.GetFindingsByScan(s.scanID)
	if err != nil {
		return nil, err
	}
	return &Result{
		ScanID: s.scanID, SessionID: s.sessionID, Findings: final,
		Turns: s.turn, ToolCalls: s.toolCalls, TokensUsed: s.tokens, Status: s.status,
	}, nil
}

func resolveStateDir(dir string) (string, error) {
	if dir != "" {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".auditek"), nil
}

func (s *session) run(ctx context.Context) {
	for s.turn = s.startTurn; s.turn <= s.opts.Budgets.MaxTurns; s.turn++ {
		if ctx.Err() != nil {
			s.status = "aborted"
			return
		}
		if s.budgetExhausted() {
			s.status = "budget_exhausted"
			return
		}
		ui.Step("Turno %d/%d · planner", s.turn, s.opts.Budgets.MaxTurns)
		plan, err := s.runPlanner(ctx)
		if err != nil {
			if ctx.Err() != nil {
				s.status = "aborted"
				return
			}
			s.observe("", "", "planner error: "+err.Error())
			s.status = "error"
			return
		}
		if plan.Done || len(plan.Intents) == 0 {
			s.status = "done"
			return
		}
		for _, in := range plan.Intents {
			if ctx.Err() != nil {
				s.status = "aborted"
				return
			}
			if s.budgetExhausted() {
				s.status = "budget_exhausted"
				return
			}
			s.dispatch(ctx, in)
			if s.status == "aborted" {
				return
			}
		}
	}
	// el loop salió por agotamiento de turnos: s.turn quedó una posición
	// por delante del último turno realmente ejecutado
	if s.turn > s.opts.Budgets.MaxTurns {
		s.turn = s.opts.Budgets.MaxTurns
	}
	s.status = "budget_exhausted"
}

func (s *session) dispatch(ctx context.Context, in planIntent) {
	intentID := state.NewID("int")
	args := in.Args
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	t, ok := s.reg.Get(in.Tool)
	if !ok {
		s.state.InsertIntent(state.Intent{
			ID: intentID, Turn: s.turn, Tool: in.Tool, ArgsJSON: string(args), Target: in.Target,
			Class: "unknown", Status: "rejected", Rationale: "tool desconocida", CreatedAt: time.Now(),
		})
		return
	}
	class := t.ClassFor(args, s.reg.Env())
	s.state.InsertIntent(state.Intent{
		ID: intentID, Turn: s.turn, Tool: in.Tool, ArgsJSON: string(args), Target: in.Target,
		Class: string(class), Status: "pending", Rationale: in.Why, CreatedAt: time.Now(),
	})

	// args + scope ANTES del gate: no se pide aprobación por intents inválidos
	if err := s.reg.Validate(in.Tool, args); err != nil {
		s.state.SetIntentStatus(intentID, "rejected", err.Error())
		ui.Detail(1, "intent rechazado (%s): %v", in.Tool, err)
		return
	}
	effTarget := targetOfArgs(args)
	if effTarget == "" {
		effTarget = in.Target
	}
	dec := s.gate(ApprovalRequest{IntentID: intentID, Tool: in.Tool, Target: effTarget, ArgsJSON: string(args), Class: class, Why: in.Why, Declaration: in.Declaration})
	if in.Declaration != nil {
		s.state.InsertDeclaration(state.Declaration{
			IntentID: intentID, Origin: in.Declaration.Origin, Destination: in.Declaration.Destination,
			Reasoning: in.Declaration.Reasoning, Method: in.Declaration.Method, ExpectedImpact: in.Declaration.ExpectedImpact,
			Accepted: dec.Approved, CreatedAt: time.Now(),
		})
	}
	if dec.Abort {
		s.state.SetIntentStatus(intentID, "blocked", "sesión abortada por el operador")
		s.status = "aborted"
		return
	}
	if !dec.Approved {
		s.state.SetIntentStatus(intentID, "blocked", dec.Reason)
		ui.Detail(1, "intent bloqueado por gate (%s): %s", in.Tool, dec.Reason)
		return
	}
	if ok, reason := s.hopCheck(intentID, effTarget); !ok {
		s.state.SetIntentStatus(intentID, "blocked", reason)
		ui.Detail(1, "intent bloqueado por presupuesto de saltos (%s): %s", in.Tool, reason)
		return
	}
	s.state.SetIntentStatus(intentID, "running", in.Why)

	if in.Declaration != nil {
		ui.Warn("SALTO DECLARADO [%s]: %s → %s", in.Tool, in.Declaration.Origin, in.Declaration.Destination)
		ui.Info("  método: %s | impacto esperado: %s", in.Declaration.Method, in.Declaration.ExpectedImpact)
		ui.Detail(1, "  razonamiento: %s", in.Declaration.Reasoning)
	}
	ui.Detail(1, "ejecutando %s → %s", in.Tool, effTarget)
	callID, res, err := s.execTool(ctx, intentID, in.Tool, args)
	if err != nil {
		s.state.SetIntentStatus(intentID, "failed", err.Error())
		s.observe(intentID, callID, "tool falló: "+err.Error())
		return
	}
	if in.Declaration != nil {
		s.state.SetDeclarationToolCall(intentID, callID)
	}
	s.runWorker(ctx, intentID, in, callRecord{id: callID, tool: in.Tool, output: res.Output, findingsCount: len(res.Findings)})
	if s.status != "aborted" {
		s.state.SetIntentStatus(intentID, "done", in.Why)
	}
}

func (s *session) execTool(ctx context.Context, intentID, name string, args json.RawMessage) (string, tools.Result, error) {
	callID := state.NewID("tc")
	start := time.Now()
	res, err := s.reg.Execute(ctx, name, args)
	s.toolCalls++

	outJSON := jsonOf(res.Output)
	truncated := res.Truncated
	if len(outJSON) > 64<<10 {
		outJSON = outJSON[:64<<10]
		truncated = true
	}
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	s.state.InsertToolCall(state.ToolCall{
		ID: callID, IntentID: intentID, Tool: name, ArgsJSON: string(args),
		OutputJSON: outJSON, Error: errStr, StartedAt: start,
		DurationMS: time.Since(start).Milliseconds(), Truncated: truncated,
	})
	if err != nil {
		return callID, res, err
	}
	saved := s.persistFindings(res.Findings, callID, intentID)
	s.recordConfirmation(res, saved, name, callID)
	for _, a := range res.Assets {
		s.state.UpsertAsset(state.Asset{
			Kind: a.Kind, Key: a.Key, ValueJSON: a.ValueJSON, ParentKey: a.ParentKey,
			SourceToolCallID: callID, InScope: a.InScope,
		}, time.Now())
	}
	return callID, res, nil
}

func (s *session) persistFindings(fs []findings.Finding, toolCallID, intentID string) []findings.Finding {
	var toSave []findings.Finding
	for _, f := range fs {
		key := f.RuleID + "|" + f.Target
		if s.dedup[key] {
			continue
		}
		s.dedup[key] = true
		toSave = append(toSave, f)
	}
	if len(toSave) == 0 {
		return nil
	}
	ids, err := s.opts.Store.SaveFindingsWithIDs(s.scanID, toSave)
	if err != nil {
		ui.Warn("error persistiendo findings: %v", err)
		return nil
	}
	var saved []findings.Finding
	for i, f := range toSave {
		f.ID = ids[i]
		s.findings = append(s.findings, f)
		saved = append(saved, f)
		if toolCallID != "" {
			s.state.LinkFinding(s.scanID, ids[i], toolCallID, intentID)
		}
	}
	ui.Detail(2, "%d finding(s) persistidos con evidencia", len(toSave))
	return saved
}

// recordConfirmation enlaza el finding confirmado con la detección que
// demuestra (res.Confirms). No fatal: el badge CONFIRMADO no depende del enlace.
func (s *session) recordConfirmation(res tools.Result, saved []findings.Finding, tool, callID string) {
	if res.Confirms == 0 {
		return
	}
	var id int64
	for _, f := range saved {
		if classify.IsConfirmed(f.RuleID) {
			id = f.ID
			break
		}
	}
	if id == 0 {
		// dedup: el finding confirmado ya existía → recuperar su ID por RuleID|Target
		for _, f := range res.Findings {
			if !classify.IsConfirmed(f.RuleID) {
				continue
			}
			for _, e := range s.findings {
				if e.RuleID == f.RuleID && e.Target == f.Target {
					id = e.ID
					break
				}
			}
		}
	}
	if id == 0 {
		ui.Warn("confirmación sin finding persistido (tool %s)", tool)
		return
	}
	if err := s.state.LinkConfirmation(state.Confirmation{
		ScanID: s.scanID, ConfirmedFindingID: id, DetectedFindingID: res.Confirms,
		Method: tool, ToolCallID: callID, CreatedAt: time.Now(),
	}); err != nil {
		ui.Warn("enlace confirmación no registrado: %v", err)
	}
}

func (s *session) budgetExhausted() bool {
	return s.tokens >= s.opts.Budgets.MaxTokens || s.toolCalls >= s.opts.Budgets.MaxToolCalls
}

// hopCheck consume el presupuesto de saltos: cada host nuevo (≠ seed) que se
// va a contactar cuenta un hop, aunque el tool luego falle. Agotado el budget,
// fail-closed. El seed y los hosts ya visitados no consumen.
func (s *session) hopCheck(intentID, target string) (bool, string) {
	host := scope.HostOf(target)
	if host == "" || host == scope.HostOf(s.seed) || s.hops[host] {
		return true, ""
	}
	if len(s.hops) >= s.opts.Budgets.MaxHops {
		return false, fmt.Sprintf("presupuesto de saltos agotado (%d/%d hosts nuevos)", len(s.hops), s.opts.Budgets.MaxHops)
	}
	if err := s.state.InsertHop(host, intentID, time.Now()); err != nil {
		return false, "no se pudo registrar el hop: " + err.Error()
	}
	s.hops[host] = true
	return true, ""
}

func withDefaultBudgets(b Budgets) Budgets {
	d := DefaultBudgets()
	if b.MaxTurns <= 0 {
		b.MaxTurns = d.MaxTurns
	}
	if b.MaxWorkerSteps <= 0 {
		b.MaxWorkerSteps = d.MaxWorkerSteps
	}
	if b.MaxTokens <= 0 {
		b.MaxTokens = d.MaxTokens
	}
	if b.MaxWallTime <= 0 {
		b.MaxWallTime = d.MaxWallTime
	}
	if b.MaxToolCalls <= 0 {
		b.MaxToolCalls = d.MaxToolCalls
	}
	if b.MaxHops <= 0 {
		b.MaxHops = d.MaxHops
	}
	return b
}

func firstScopeTarget(sc *scope.Scope) string {
	for _, t := range sc.Targets {
		if t.Domain != "" {
			return t.Domain
		}
		if t.IPRange != "" {
			return t.IPRange
		}
	}
	return ""
}
