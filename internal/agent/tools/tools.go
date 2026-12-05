package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"auditek/internal/findings"
	"auditek/internal/llm"
	"auditek/internal/scope"
)

type Class string

const (
	ClassPassive   Class = "passive"
	ClassRecon     Class = "recon"
	ClassIntrusive Class = "intrusive"
)

var ErrOutOfScope = errors.New("out_of_scope")

// ExecToolSpec es una herramienta externa declarada por el operador en
// ~/.auditek/agent.json. El LLM solo elige name+target; el argv es fijo.
type ExecToolSpec struct {
	Name     string   `json:"name"`
	Path     string   `json:"path"`
	Args     []string `json:"args"`
	TimeoutS int      `json:"timeout_s"`
}

type Env struct {
	Scope            *scope.Scope
	ScanID           string
	RulesDir         string
	DelayMs          int
	MaxProbesPerCall int
	ExecTools        []ExecToolSpec
	CurrentFindings  func() []findings.Finding
}

type AssetUpsert struct {
	Kind      string // host|port|service|url|domain|tech
	Key       string
	ValueJSON string
	ParentKey string
	InScope   bool
}

type Result struct {
	Output    any
	Findings  []findings.Finding
	Assets    []AssetUpsert
	Truncated bool
	// Confirms es el finding_id de la detección que este resultado demuestra
	// (solo tools de confirmación; 0 en el resto). Si != 0, Findings contiene
	// un finding con rule_id confirmado.
	Confirms int64
}

type Tool interface {
	Name() string
	Describe() string
	ClassFor(args json.RawMessage, env Env) Class
	// Validate parsea args estrictamente y devuelve los targets que el
	// registry debe autorizar contra scope ANTES de cualquier I/O.
	Validate(args json.RawMessage, env Env) ([]string, error)
	Run(ctx context.Context, args json.RawMessage, env Env) (Result, error)
}

type CatalogEntry struct {
	Name     string
	Class    Class
	Describe string
}

type Registry struct {
	tools map[string]Tool
	env   Env
}

func NewRegistry(env Env) *Registry {
	if env.MaxProbesPerCall <= 0 {
		env.MaxProbesPerCall = 4096
	}
	if env.RulesDir == "" {
		env.RulesDir = "rules"
	}
	r := &Registry{tools: map[string]Tool{}, env: env}
	for _, t := range []Tool{
		SubdomainEnum{}, PortScan{}, TCPRules{}, HTTPRequest{}, WebRules{},
		BannerCVE{}, OSVLookup{}, ADRecon{}, ExecTool{}, RiskScore{},
		ConfirmSecrets{}, ConfirmTraversal{},
	} {
		r.tools[t.Name()] = t
	}
	return r
}

func (r *Registry) Env() Env { return r.env }

func (r *Registry) Get(name string) (Tool, bool) {
	t, ok := r.tools[name]
	return t, ok
}

// confirmationTool marca las tools que emiten impacto confirmado (proof).
type confirmationTool interface{ Confirmation() bool }

// IsConfirmation informa si una tool es de confirmación: solo estas pueden
// emitir rule_ids confirmados (integridad del badge CONFIRMADO).
func (r *Registry) IsConfirmation(name string) bool {
	t, ok := r.tools[name]
	if !ok {
		return false
	}
	c, ok := t.(confirmationTool)
	return ok && c.Confirmation()
}

// proofOnlyTool marca tools nativas cuya acción es proof-only (read-only o
// marcador reversible). Solo estas se auto-aprueban en modo autónomo.
type proofOnlyTool interface{ ProofOnly() bool }

func (r *Registry) IsProofOnly(name string) bool {
	t, ok := r.tools[name]
	if !ok {
		return false
	}
	p, ok := t.(proofOnlyTool)
	return ok && p.ProofOnly()
}

func (r *Registry) Catalog() []CatalogEntry {
	out := make([]CatalogEntry, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, CatalogEntry{Name: t.Name(), Class: t.ClassFor(nil, r.env), Describe: t.Describe()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (r *Registry) ClassFor(name string, args json.RawMessage) (Class, error) {
	t, ok := r.tools[name]
	if !ok {
		return "", fmt.Errorf("tool desconocida: %q", name)
	}
	return t.ClassFor(args, r.env), nil
}

// Validate comprueba args y scope sin ejecutar nada: el orquestador lo usa
// para rechazar intents inválidos ANTES de pedir aprobación al operador.
func (r *Registry) Validate(name string, args json.RawMessage) error {
	t, ok := r.tools[name]
	if !ok {
		return fmt.Errorf("tool desconocida: %q", name)
	}
	targets, err := t.Validate(args, r.env)
	if err != nil {
		return err
	}
	return Guard(r.env, targets...)
}

// Execute es el único camino de ejecución: args tipados → guard de scope →
// Run. Ningún target no autorizado llega a producir I/O.
func (r *Registry) Execute(ctx context.Context, name string, args json.RawMessage) (Result, error) {
	t, ok := r.tools[name]
	if !ok {
		return Result{}, fmt.Errorf("tool desconocida: %q", name)
	}
	targets, err := t.Validate(args, r.env)
	if err != nil {
		return Result{}, err
	}
	if err := Guard(r.env, targets...); err != nil {
		return Result{}, err
	}
	return t.Run(ctx, args, r.env)
}

func Guard(env Env, targets ...string) error {
	if env.Scope == nil {
		return fmt.Errorf("scope no configurado")
	}
	for _, t := range targets {
		if t == "" {
			continue
		}
		if !env.Scope.IsAuthorized(scope.HostOf(t)) {
			return fmt.Errorf("%w: %q no está en el scope autorizado", ErrOutOfScope, t)
		}
	}
	return nil
}

func parseArgs[T any](raw json.RawMessage, v *T) error {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	if err := llm.UnmarshalStrict(raw, v); err != nil {
		return fmt.Errorf("args inválidos: %w", err)
	}
	return nil
}

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
