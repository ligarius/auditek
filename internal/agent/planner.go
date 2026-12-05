package agent

import (
	"context"
	"encoding/json"
	"time"

	"auditek/internal/agent/state"
	"auditek/internal/llm"
)

type planIntent struct {
	Tool        string          `json:"tool"`
	Args        json.RawMessage `json:"args"`
	Target      string          `json:"target"`
	Why         string          `json:"why"`
	Priority    int             `json:"priority,omitempty"`
	Declaration *Declaration    `json:"declaration,omitempty"`
}

type planResponse struct {
	Reasoning string       `json:"reasoning"`
	Done      bool         `json:"done"`
	Intents   []planIntent `json:"intents"`
}

func (s *session) runPlanner(ctx context.Context) (planResponse, error) {
	msgs := []llm.Message{
		{Role: "system", Content: plannerSystemPrompt(s.opts.Policy.Autonomous)},
		{Role: "user", Content: s.plannerContext()},
	}
	raw, usage, err := s.chat(ctx, "planner", s.opts.Planner, msgs)
	if err != nil {
		return planResponse{}, err
	}
	var p planResponse
	if err := llm.ExtractJSON(raw, &p); err != nil {
		// un reintento de formato por turno
		msgs = append(msgs,
			llm.Message{Role: "assistant", Content: raw},
			llm.Message{Role: "user", Content: "Tu respuesta no fue JSON válido (" + err.Error() + "). Devuelve SOLO el objeto JSON del contrato."},
		)
		raw, usage, err = s.chat(ctx, "planner", s.opts.Planner, msgs)
		if err != nil {
			return planResponse{}, err
		}
		if err := llm.ExtractJSON(raw, &p); err != nil {
			return planResponse{}, err
		}
	}
	_ = usage
	return p, nil
}

// chat invoca al LLM, registra la transcripción completa y acumula tokens.
func (s *session) chat(ctx context.Context, role string, ch llm.Chatter, msgs []llm.Message) (string, llm.Usage, error) {
	raw, usage, err := ch.Chat(ctx, msgs)
	s.tokens += usage.TotalTokens
	reqJSON, _ := json.Marshal(msgs)
	s.state.InsertMessage(state.Message{
		Role: role, Turn: s.turn, RequestJSON: string(reqJSON), ResponseRaw: raw,
		PromptTokens: usage.PromptTokens, CompletionTokens: usage.CompletionTokens,
		Estimated: usage.Estimated, CreatedAt: time.Now(),
	})
	return raw, usage, err
}
