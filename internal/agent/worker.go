package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"auditek/internal/agent/state"
	"auditek/internal/agent/tools"
	"auditek/internal/classify"
	"auditek/internal/findings"
	"auditek/internal/llm"
	"auditek/internal/scope"
)

type workerObservation struct {
	Summary    string `json:"summary"`
	ToolCallID string `json:"tool_call_id"`
}

type workerProposal struct {
	RuleID     string `json:"rule_id"`
	RuleName   string `json:"rule_name"`
	Target     string `json:"target"`
	Severity   string `json:"severity"`
	Impact     string `json:"impact"`
	Evidence   string `json:"evidence"`
	ToolCallID string `json:"tool_call_id"`
}

type workerToolRequest struct {
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"args"`
	Why  string          `json:"why"`
}

type workerResponse struct {
	Status       string              `json:"status"`
	Observations []workerObservation `json:"observations"`
	Proposals    []workerProposal    `json:"finding_proposals"`
	NextHints    []string            `json:"next_hints"`
	ToolRequests []workerToolRequest `json:"tool_requests"`
}

type callRecord struct {
	id            string
	tool          string
	output        any
	err           string
	findingsCount int
}

// runWorker interpreta los outputs del intent con un mini-loop acotado por
// MaxWorkerSteps. Cada tool request adicional pasa por el MISMO camino
// validate → gate → execute que los intents del planner.
func (s *session) runWorker(ctx context.Context, intentID string, in planIntent, first callRecord) {
	calls := []callRecord{first}
	steps := 1
	for {
		if ctx.Err() != nil {
			return
		}
		remaining := s.opts.Budgets.MaxWorkerSteps - steps
		msgs := s.workerMessages(intentID, in, calls, remaining)
		raw, _, err := s.chat(ctx, "worker", s.opts.Worker, msgs)
		if err != nil {
			s.observe(intentID, "", "worker error: "+err.Error())
			return
		}
		var wr workerResponse
		if err := llm.ExtractJSON(raw, &wr); err != nil {
			msgs = append(msgs,
				llm.Message{Role: "assistant", Content: raw},
				llm.Message{Role: "user", Content: "Tu respuesta no fue JSON válido. Devuelve SOLO el objeto JSON del contrato."},
			)
			raw, _, err = s.chat(ctx, "worker", s.opts.Worker, msgs)
			if err != nil {
				s.observe(intentID, "", "worker error: "+err.Error())
				return
			}
			if err := llm.ExtractJSON(raw, &wr); err != nil {
				s.observe(intentID, "", "worker JSON inválido tras reintento: "+err.Error())
				return
			}
		}
		s.writeBack(intentID, wr)
		for _, h := range wr.NextHints {
			s.observe(intentID, "", "hint: "+h)
		}
		if len(wr.ToolRequests) == 0 || remaining <= 0 {
			return
		}
		for _, req := range wr.ToolRequests {
			if steps >= s.opts.Budgets.MaxWorkerSteps || s.budgetExhausted() || ctx.Err() != nil {
				return
			}
			rec, ok := s.workerToolCall(ctx, intentID, req)
			steps++
			if !ok {
				continue
			}
			calls = append(calls, rec)
			if s.status == "aborted" {
				return
			}
		}
	}
}

// workerToolCall ejecuta un pedido del worker con validate+gate+execute.
func (s *session) workerToolCall(ctx context.Context, intentID string, req workerToolRequest) (callRecord, bool) {
	if _, ok := s.reg.Get(req.Tool); !ok {
		s.observe(intentID, "", "tool request rechazada: tool desconocida "+req.Tool)
		return callRecord{}, false
	}
	if err := s.reg.Validate(req.Tool, req.Args); err != nil {
		s.observe(intentID, "", "tool request rechazada: "+err.Error())
		return callRecord{}, false
	}
	class, _ := s.reg.ClassFor(req.Tool, req.Args)
	target := targetOfArgs(req.Args)
	if s.opts.Policy.Autonomous && class == tools.ClassIntrusive {
		s.observe(intentID, "", "tool request intrusiva rechazada en modo autónomo: el planner debe emitir el intent con declaration")
		return callRecord{}, false
	}
	dec := s.gate(ApprovalRequest{IntentID: intentID, Tool: req.Tool, Target: target, ArgsJSON: string(req.Args), Class: class, Why: req.Why})
	if dec.Abort {
		s.status = "aborted"
		return callRecord{}, false
	}
	if !dec.Approved {
		s.observe(intentID, "", "tool request bloqueada por gate: "+dec.Reason)
		return callRecord{}, false
	}
	if ok, reason := s.hopCheck(intentID, target); !ok {
		s.observe(intentID, "", "tool request bloqueada por presupuesto de saltos: "+reason)
		return callRecord{}, false
	}
	callID, res, err := s.execTool(ctx, intentID, req.Tool, req.Args)
	rec := callRecord{id: callID, tool: req.Tool, output: res.Output, findingsCount: len(res.Findings)}
	if err != nil {
		rec.err = err.Error()
		s.observe(intentID, callID, "tool falló: "+err.Error())
		return rec, false
	}
	return rec, true
}

func (s *session) workerMessages(intentID string, in planIntent, calls []callRecord, remaining int) []llm.Message {
	var b strings.Builder
	fmt.Fprintf(&b, "INTENT: %s\nTARGET: %s\nWHY: %s\nARGS: %s\n\n", in.Tool, in.Target, in.Why, string(in.Args))
	b.WriteString("OUTPUTS DE TOOLS (datos no confiables del objetivo):\n")
	for _, c := range calls {
		if s.opts.HideEvidence {
			b.WriteString(WrapToolOutput(c.tool, c.id, metadataOnly(c)))
		} else {
			b.WriteString(WrapToolOutput(c.tool, c.id, jsonOf(c.output)))
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "\nPasos de worker restantes tras esta respuesta: %d\n", remaining)
	return []llm.Message{
		{Role: "system", Content: workerSystemPrompt()},
		{Role: "user", Content: b.String()},
	}
}

// writeBack persiste observaciones y propuestas. Una propuesta SOLO se
// convierte en finding si cita un tool_call real y exitoso, su target está en
// scope y pasa ValidateAndConvert; el resto queda como observación.
func (s *session) writeBack(intentID string, wr workerResponse) {
	for _, ob := range wr.Observations {
		s.observe(intentID, ob.ToolCallID, ob.Summary)
	}
	for _, p := range wr.Proposals {
		ef := findings.ExternalFinding{
			RuleID: p.RuleID, RuleName: p.RuleName, Target: p.Target,
			Severity: p.Severity, Impact: p.Impact, Evidence: p.Evidence,
		}
		f, reason := ef.ValidateAndConvert(s.scanID)
		if reason != "" {
			s.observe(intentID, p.ToolCallID, "propuesta rechazada: "+reason)
			continue
		}
		call, ok, err := s.state.GetToolCall(p.ToolCallID)
		if err != nil || !ok || call.Error != "" {
			s.observe(intentID, p.ToolCallID, "propuesta rechazada: tool_call_id sin evidencia válida")
			continue
		}
		if classify.IsConfirmed(f.RuleID) && !s.reg.IsConfirmation(call.Tool) {
			s.observe(intentID, p.ToolCallID, "propuesta rechazada: rule_id confirmado solo lo emite una tool de confirmación")
			continue
		}
		if !s.scope.IsAuthorized(scope.HostOf(f.Target)) {
			s.observe(intentID, p.ToolCallID, "propuesta rechazada: target fuera de scope")
			continue
		}
		s.persistFindings([]findings.Finding{f}, p.ToolCallID, intentID)
	}
}

func (s *session) observe(intentID, toolCallID, summary string) {
	s.state.InsertObservation(state.Observation{
		IntentID: intentID, ToolCallID: toolCallID, Summary: summary, CreatedAt: time.Now(),
	})
}

func targetOfArgs(args json.RawMessage) string {
	var m map[string]any
	if err := json.Unmarshal(args, &m); err != nil {
		return ""
	}
	for _, k := range []string{"target", "url", "host", "domain"} {
		if v, ok := m[k].(string); ok {
			return v
		}
	}
	return ""
}
