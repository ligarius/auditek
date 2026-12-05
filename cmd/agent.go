package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"auditek/internal/agent"
	"auditek/internal/agent/state"
	"auditek/internal/agent/tools"
	"auditek/internal/findings"
	"auditek/internal/labscenario"
	"auditek/internal/llm"
	"auditek/internal/netscan"
	"auditek/internal/scope"
	"auditek/internal/ui"
)

func runAgentCmd(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	goal := fs.String("goal", "", "objetivo en lenguaje natural (obligatorio)")
	target := fs.String("target", "", "target seed (URL/host/CIDR); default: primer target del scope")
	scopePath := fs.String("scope", "", "scope.yaml firmado (obligatorio siempre)")
	baseURL := fs.String("base-url", "", "endpoint OpenAI-compatible (o env AUDITEK_LLM_BASE_URL / agent.json)")
	apiKey := fs.String("api-key", "", "API key (mejor env AUDITEK_LLM_API_KEY o agent.json; nunca se loguea)")
	model := fs.String("model", "", "modelo del planner")
	workerModel := fs.String("worker-model", "", "modelo del worker (default: el del planner)")
	maxTurns := fs.Int("max-turns", 12, "máximo de turnos del planner")
	workerSteps := fs.Int("worker-steps", 4, "máximo de tool calls por intent (worker)")
	maxTokens := fs.Int("max-tokens", 200000, "presupuesto de tokens de la sesión")
	maxToolCalls := fs.Int("max-tool-calls", 60, "máximo de tool calls de la sesión")
	timeout := fs.Duration("timeout", 30*time.Minute, "tiempo máximo de la sesión")
	delay := fs.Int("delay", 150, "pausa entre requests HTTP del motor, en ms")
	rulesDir := fs.String("rules", "rules", "directorio de reglas")
	gateRecon := fs.Bool("gate-recon", false, "pedir aprobación también para recon (passive siempre auto; intrusive siempre gate)")
	autonomy := fs.String("autonomy", "supervised", "modo de gates: supervised | autonomous (intrusive proof-only se auto-aprueba SOLO con declaración válida; el scope sigue siendo el muro duro)")
	maxHops := fs.Int("max-hops", 3, "máximo de hosts nuevos (≠ seed) contactables por sesión; en resume es el total de sesión")
	dryRun := fs.Bool("dry-run", false, "LLM simulado (mock); tools, scope y gates reales — demo sin API key")
	dryScenario := fs.String("dry-run-scenario", "web", "escenario del dry-run: web (testtarget) | lab (tour multi-host del laboratorio; implica --dry-run)")
	resume := fs.String("resume", "", "reanuda una sesión persistida (agent-...); goal/scope/target se derivan de ella")
	listSessions := fs.Bool("list-sessions", false, "lista las sesiones persistidas en ~/.auditek y sale")
	yes := fs.Bool("yes", false, "omite la confirmación inicial de autorización (nunca los gates intrusive)")
	internalYes := fs.Bool("internal-yes", false, "omite la confirmación reforzada para redes privadas (usar con cuidado)")
	exportFmt := fs.String("export", "", "exporta el reporte sin preguntar: html | sarif | none")
	vLvl1 := fs.Bool("v", false, "verbose: intents, gates y evidencia")
	vLvl2 := fs.Bool("vv", false, "más verbose: findings persistidos y assets")
	vLvl3 := fs.Bool("vvv", false, "aún más verbose: traza de depuración")
	fs.Parse(reorderArgs(args))

	if *autonomy != "supervised" && *autonomy != "autonomous" {
		return fmt.Errorf("--autonomy inválido: %q (usa supervised|autonomous)", *autonomy)
	}
	if *dryScenario != "web" && *dryScenario != "lab" {
		return fmt.Errorf("--dry-run-scenario inválido: %q (usa web|lab)", *dryScenario)
	}
	if *dryScenario == "lab" {
		*dryRun = true
	}
	// solo los flags explícitos cuentan: en sesión nueva los defaults se
	// completan igual; en resume, lo no explícito hereda lo persistido
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	if *vLvl3 {
		ui.SetVerbosity(3)
	} else if *vLvl2 {
		ui.SetVerbosity(2)
	} else if *vLvl1 {
		ui.SetVerbosity(1)
	}

	if *listSessions {
		return runListSessions()
	}

	store, err := findings.Open()
	if err != nil {
		return fmt.Errorf("error abriendo base de datos local: %w", err)
	}
	defer store.Close()

	resuming := *resume != ""
	var info agent.SessionInfo
	if resuming {
		if *target != "" {
			return fmt.Errorf("--target no aplica con --resume: el seed se deriva de la sesión")
		}
		info, err = agent.PeekSession("", *resume, store)
		if err != nil {
			return err
		}
		if *goal == "" {
			*goal = info.Goal
		}
		if *scopePath == "" {
			*scopePath = info.ScopePath
		}
	}

	if *goal == "" || *scopePath == "" {
		return fmt.Errorf("uso: auditek agent --goal \"...\" --scope scope.yaml [--target <url>] (ver docs/AGENT.md)")
	}

	cfgPath, err := llm.DefaultConfigPath()
	if err != nil {
		return err
	}
	fc, err := llm.LoadFileConfig(cfgPath)
	if err != nil {
		return err
	}
	plannerCfg, workerCfg := llm.Resolve(llm.Overrides{
		BaseURL: *baseURL, APIKey: *apiKey, Model: *model, WorkerModel: *workerModel,
	}, fc)

	sc, err := scope.Load(*scopePath)
	if err != nil {
		return err
	}
	seed := *target
	if resuming {
		seed = info.Seed
	} else if seed == "" {
		for _, t := range sc.Targets {
			if t.Domain != "" {
				seed = t.Domain
				break
			}
			if t.IPRange != "" {
				seed = t.IPRange
				break
			}
		}
	}
	if seed == "" {
		return fmt.Errorf("sin target seed: usa --target o declara targets en el scope")
	}
	if !sc.IsAuthorized(scope.HostOf(seed)) {
		return fmt.Errorf("el target %q no está autorizado por %s", seed, *scopePath)
	}

	autonomous := *autonomy == "autonomous"
	if resuming && !explicit["autonomy"] {
		autonomous = info.Autonomous
	}

	var planner, worker llm.Chatter
	if *dryRun {
		if *dryScenario == "lab" {
			planner, worker = labscenario.Lab(seed, autonomous)
			ui.Info("dry-run lab: tour multi-host guionizado; tools, scope y gates reales")
		} else {
			planner, worker = labscenario.Web(seed, resuming, autonomous)
		}
		ui.Info("dry-run: LLM simulado; tools, scope y gates reales")
	} else {
		if plannerCfg.APIKey == "" {
			return fmt.Errorf("falta API key: --api-key, env AUDITEK_LLM_API_KEY o ~/.auditek/agent.json (o usa --dry-run)")
		}
		planner = llm.New(plannerCfg)
		worker = llm.New(workerCfg)
		ui.Warn("Privacidad: los outputs de herramientas se enviarán al endpoint LLM %s (planner: %s, worker: %s)", plannerCfg.BaseURL, plannerCfg.Model, workerCfg.Model)
		ui.Info("Para enviar solo metadatos al LLM: send_evidence=false en agent.json")
	}

	if netscan.IsPrivateTarget(seed) {
		logInternalScanAttempt(seed)
		if !*internalYes && !confirmInternalAuthorization(seed) {
			return nil
		}
	}
	if !*yes && !confirmAuthorization(seed) {
		return nil
	}

	var execTools []tools.ExecToolSpec
	if len(fc.ExecTools) > 0 {
		if err := json.Unmarshal(fc.ExecTools, &execTools); err != nil {
			return fmt.Errorf("exec_tools inválido en agent.json: %w", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	budgets := agent.Budgets{}
	if explicit["max-turns"] {
		budgets.MaxTurns = *maxTurns
	}
	if explicit["worker-steps"] {
		budgets.MaxWorkerSteps = *workerSteps
	}
	if explicit["max-tokens"] {
		budgets.MaxTokens = *maxTokens
	}
	if explicit["max-tool-calls"] {
		budgets.MaxToolCalls = *maxToolCalls
	}
	if explicit["timeout"] {
		budgets.MaxWallTime = *timeout
	}
	if explicit["max-hops"] {
		budgets.MaxHops = *maxHops
	}

	opts := agent.Options{
		Goal:            *goal,
		Target:          seed,
		ScopePath:       *scopePath,
		Planner:         planner,
		Worker:          worker,
		Store:           store,
		ResumeSessionID: *resume,
		Budgets:         budgets,
		Policy:   agent.GatePolicy{GateRecon: *gateRecon, Autonomous: autonomous},
		Approver: interactiveApprover(),
		ToolsEnv: tools.Env{RulesDir: *rulesDir, DelayMs: *delay, ExecTools: execTools},
	}
	if fc.SendEvidence != nil {
		opts.HideEvidence = !*fc.SendEvidence
	}

	if resuming {
		ui.Title("Agente autónomo (resume)", seed)
	} else {
		ui.Title("Agente autónomo", seed)
	}
	if autonomous {
		ui.Warn("Modo AUTÓNOMO declarado: intrusive proof-only se auto-aprueba con declaración válida; exec_tool y barridos profundos siguen gateados; el scope firmado es el muro duro")
	}
	res, err := agent.Run(ctx, opts)
	if err != nil {
		return err
	}

	displayFindings(res.Findings)
	maybeExport(*exportFmt, res.ScanID, res.Findings, seed)
	fmt.Println()
	ui.OK("Sesión %s · %s · %d turno(s) · %d tool call(s) · ~%d tokens",
		ui.Gray("("+res.SessionID+")"), res.Status, res.Turns, res.ToolCalls, res.TokensUsed)
	ui.Info("Genera el reporte con: auditek report %s", res.ScanID)
	ui.Info("Evidencia y transcripción LLM: ~/.auditek/%s.db", res.SessionID)
	return nil
}

// interactiveApprover pide confirmación en terminal. Sin TTY rechaza
// fail-closed: intrusive nunca se auto-aprueba.
func interactiveApprover() func(agent.ApprovalRequest) agent.Decision {
	reader := bufio.NewReader(os.Stdin)
	return func(req agent.ApprovalRequest) agent.Decision {
		fi, err := os.Stdin.Stat()
		if err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
			return agent.Decision{Approved: false, Reason: "stdin no es TTY (fail-closed)"}
		}
		ui.Warn("Aprobación requerida [%s]: %s → %s", req.Class, req.Tool, req.Target)
		fmt.Printf("   args: %s\n", req.ArgsJSON)
		if req.Why != "" {
			fmt.Printf("   why: %s\n", req.Why)
		}
		fmt.Print("   ¿Ejecutar? (s/n/a=siempre este tool+target/q=abortar sesión): ")
		line, _ := reader.ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "s", "si", "sí", "y", "yes":
			return agent.Decision{Approved: true, Reason: "operador aprobó"}
		case "a":
			return agent.Decision{Approved: true, Always: true, Reason: "operador aprobó (siempre)"}
		case "q":
			return agent.Decision{Abort: true, Reason: "operador abortó"}
		default:
			return agent.Decision{Approved: false, Reason: "operador rechazó"}
		}
	}
}

func runListSessions() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".auditek")
	matches, err := filepath.Glob(filepath.Join(dir, "agent-*.db"))
	if err != nil {
		return err
	}
	if len(matches) == 0 {
		ui.Info("no hay sesiones persistidas en %s", dir)
		return nil
	}
	type row struct {
		id, status, scanID, goal string
		started                  time.Time
	}
	var rows []row
	for _, m := range matches {
		id := strings.TrimSuffix(filepath.Base(m), ".db")
		st, err := state.Open(m)
		if err != nil {
			ui.Warn("no se pudo abrir %s: %v", id, err)
			continue
		}
		sess, ok, err := st.GetSession(id)
		st.Close()
		if err != nil || !ok {
			ui.Warn("sesión %s sin registro en su DB", id)
			continue
		}
		rows = append(rows, row{sess.ID, sess.Status, sess.ScanID, sess.Goal, sess.StartedAt})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].started.After(rows[j].started) })
	for _, r := range rows {
		goal := r.goal
		if len(goal) > 60 {
			goal = goal[:60] + "…"
		}
		fmt.Printf("%s  %-16s %s  %s  %s\n", r.id, r.status, r.started.Format("2006-01-02 15:04"), r.scanID, goal)
	}
	ui.Info("Reanuda con: auditek agent --resume <session-id> [--dry-run]")
	return nil
}