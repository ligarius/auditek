package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"auditek/internal/findings"
	"auditek/internal/scope"
)

type ExecTool struct{}

func (ExecTool) Name() string { return "exec_tool" }
func (ExecTool) Describe() string {
	return `Ejecuta una herramienta externa de la allowlist del operador (argv fijo, nunca generado por el LLM). Siempre requiere aprobación humana. Args: {"name":"redis-unauth","target":"127.0.0.1:6379"}. La salida JSON (contrato ExternalFinding) se integra como findings con evidencia.`
}
func (ExecTool) ClassFor(json.RawMessage, Env) Class { return ClassIntrusive }

type execArgs struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

func (e ExecTool) findSpec(env Env, name string) (ExecToolSpec, bool) {
	for _, s := range env.ExecTools {
		if s.Name == name {
			return s, true
		}
	}
	return ExecToolSpec{}, false
}

func (e ExecTool) Validate(raw json.RawMessage, env Env) ([]string, error) {
	var a execArgs
	if err := parseArgs(raw, &a); err != nil {
		return nil, err
	}
	if _, ok := e.findSpec(env, a.Name); !ok {
		return nil, fmt.Errorf("exec-tool %q no está en la allowlist del operador", a.Name)
	}
	if a.Target == "" {
		return nil, fmt.Errorf("target requerido")
	}
	return []string{a.Target}, nil
}

func (e ExecTool) Run(ctx context.Context, raw json.RawMessage, env Env) (Result, error) {
	var a execArgs
	if err := parseArgs(raw, &a); err != nil {
		return Result{}, err
	}
	spec, ok := e.findSpec(env, a.Name)
	if !ok {
		return Result{}, fmt.Errorf("exec-tool %q no está en la allowlist del operador", a.Name)
	}
	if err := Guard(env, a.Target); err != nil {
		return Result{}, err
	}

	argv := make([]string, 0, len(spec.Args))
	for _, arg := range spec.Args {
		argv = append(argv, strings.ReplaceAll(arg, "{{target}}", a.Target))
	}
	timeout := time.Duration(spec.TimeoutS) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, spec.Path, argv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return Result{}, fmt.Errorf("exec-tool %q falló: %w (stderr: %s)", a.Name, err, snippetStr(stderr.String(), 500))
	}

	rawOut := stdout.String()
	truncated := false
	if len(rawOut) > 64<<10 {
		rawOut = rawOut[:64<<10]
		truncated = true
	}
	var external []findings.ExternalFinding
	if err := json.Unmarshal(stdout.Bytes(), &external); err != nil {
		return Result{Output: map[string]any{"stdout": rawOut}, Truncated: truncated},
			fmt.Errorf("exec-tool %q devolvió JSON inválido (se espera array ExternalFinding): %w", a.Name, err)
	}

	var fs []findings.Finding
	var skipped []string
	for i, ef := range external {
		f, reason := ef.ValidateAndConvert(env.ScanID)
		if reason != "" {
			skipped = append(skipped, fmt.Sprintf("#%d: %s", i, reason))
			continue
		}
		// defensa en profundidad: el binario externo tampoco puede ampliar scope
		if !env.Scope.IsAuthorized(scope.HostOf(f.Target)) {
			skipped = append(skipped, fmt.Sprintf("#%d: target %q fuera de scope", i, f.Target))
			continue
		}
		fs = append(fs, f)
	}
	return Result{
		Output:    map[string]any{"stdout": rawOut, "accepted": len(fs), "skipped": skipped},
		Findings:  fs,
		Truncated: truncated,
	}, nil
}

func snippetStr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
