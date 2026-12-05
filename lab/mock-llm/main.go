// mock-llm: endpoint OpenAI-compatible del laboratorio. Sirve el tour
// guionizado de internal/labscenario por HTTP para ejercitar el cliente LLM
// REAL del agent sin API key:
//
//	auditek agent --base-url http://127.0.0.1:8000/v1 --api-key lab ...
//
// Rutea planner/worker por el system prompt. El escenario lab es stateless
// (keyed por contexto); el web reinicia su contador al ver un turno 1.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"strings"
	"sync"

	"auditek/internal/labscenario"
	"auditek/internal/llm"
)

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []llm.Message `json:"messages"`
}

func main() {
	addr := flag.String("addr", ":8000", "dirección de escucha (loopback)")
	seed := flag.String("seed", "http://127.0.0.1:8080", "target seed del tour")
	autonomous := flag.Bool("autonomous", false, "el planner emite declaraciones (modo autónomo)")
	scenario := flag.String("scenario", "lab", "lab|web")
	flag.Parse()

	var mu sync.Mutex
	var planner, worker llm.Chatter
	newPlanner := func() {
		if *scenario == "web" {
			planner, worker = labscenario.Web(*seed, false, *autonomous)
		} else {
			planner, worker = labscenario.Lab(*seed, *autonomous)
		}
	}
	newPlanner()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"object": "list", "data": []map[string]any{{"id": "lab-mock", "object": "model"}}})
	})
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "solo POST")
			return
		}
		var req chatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Messages) == 0 {
			writeErr(w, http.StatusBadRequest, "request inválida")
			return
		}
		isWorker := strings.Contains(req.Messages[0].Content, "WORKER")
		lastUser := req.Messages[len(req.Messages)-1].Content

		mu.Lock()
		defer mu.Unlock()
		if !isWorker && *scenario == "web" && strings.Contains(lastUser, "(sin intents previos)") {
			newPlanner() // nueva sesión web: reiniciar el guion n-based
		}
		ch := planner
		if isWorker {
			ch = worker
		}
		raw, usage, err := ch.Chat(r.Context(), req.Messages)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]any{
			"id":      "chatcmpl-lab",
			"object":  "chat.completion",
			"choices": []map[string]any{{"index": 0, "message": map[string]string{"role": "assistant", "content": raw}, "finish_reason": "stop"}},
			"usage": map[string]int{
				"prompt_tokens":     usage.PromptTokens,
				"completion_tokens": usage.CompletionTokens,
				"total_tokens":      usage.TotalTokens,
			},
		})
	})

	log.Printf("mock-llm (%s, autonomous=%v) en %s/v1 — seed %s", *scenario, *autonomous, *addr, *seed)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": msg}})
}
