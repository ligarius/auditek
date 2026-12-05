package llm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type Config struct {
	BaseURL     string
	APIKey      string
	Model       string
	Temperature float64
	MaxTokens   int
	Timeout     time.Duration
	MaxRetries  int
}

// FileConfig es ~/.auditek/agent.json. ExecTools se deja en crudo: lo valida
// la capa de tools del agente, no el cliente LLM.
type FileConfig struct {
	BaseURL      string          `json:"base_url"`
	APIKey       string          `json:"api_key"`
	PlannerModel string          `json:"planner_model"`
	WorkerModel  string          `json:"worker_model"`
	SendEvidence *bool           `json:"send_evidence"`
	ExecTools    json.RawMessage `json:"exec_tools"`
}

func DefaultConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".auditek", "agent.json"), nil
}

func LoadFileConfig(path string) (FileConfig, error) {
	var fc FileConfig
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return fc, nil
	}
	if err != nil {
		return fc, err
	}
	if err := json.Unmarshal(data, &fc); err != nil {
		return fc, fmt.Errorf("agent.json inválido: %w", err)
	}
	return fc, nil
}

// Overrides son los valores dados por flags (vacío = no dado).
type Overrides struct {
	BaseURL     string
	APIKey      string
	Model       string
	WorkerModel string
}

// Resolve aplica flags > env > archivo > defaults. El worker usa el modelo
// del planner si no se especifica otro.
func Resolve(ov Overrides, fc FileConfig) (planner, worker Config) {
	base := firstNonEmpty(ov.BaseURL, os.Getenv("AUDITEK_LLM_BASE_URL"), fc.BaseURL, "https://api.openai.com/v1")
	key := firstNonEmpty(ov.APIKey, os.Getenv("AUDITEK_LLM_API_KEY"), fc.APIKey)
	pm := firstNonEmpty(ov.Model, os.Getenv("AUDITEK_LLM_MODEL"), fc.PlannerModel, "gpt-4o-mini")
	wm := firstNonEmpty(ov.WorkerModel, os.Getenv("AUDITEK_LLM_WORKER_MODEL"), fc.WorkerModel, pm)

	planner = Config{
		BaseURL: base, APIKey: key, Model: pm,
		Temperature: 0.2, MaxTokens: 4096,
		Timeout: 120 * time.Second, MaxRetries: 3,
	}
	worker = planner
	worker.Model = wm
	return planner, worker
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
