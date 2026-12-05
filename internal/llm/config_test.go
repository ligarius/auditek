package llm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolvePrecedence(t *testing.T) {
	t.Setenv("AUDITEK_LLM_BASE_URL", "http://env")
	t.Setenv("AUDITEK_LLM_API_KEY", "env-key")
	t.Setenv("AUDITEK_LLM_MODEL", "env-model")
	t.Setenv("AUDITEK_LLM_WORKER_MODEL", "")

	fc := FileConfig{BaseURL: "http://file", APIKey: "file-key", PlannerModel: "file-model", WorkerModel: "file-worker"}

	p, w := Resolve(Overrides{}, fc)
	if p.BaseURL != "http://env" || p.APIKey != "env-key" || p.Model != "env-model" {
		t.Fatalf("env no gana al archivo: %+v", p)
	}
	if w.Model != "file-worker" {
		t.Fatalf("worker model del archivo ignorado: %+v", w)
	}

	p, w = Resolve(Overrides{BaseURL: "http://flag", APIKey: "flag-key", Model: "flag-model"}, fc)
	if p.BaseURL != "http://flag" || p.APIKey != "flag-key" || p.Model != "flag-model" {
		t.Fatalf("flags no ganan: %+v", p)
	}
	if w.Model != "file-worker" {
		t.Fatalf("worker_model explícito del archivo debe ganar a la herencia: %+v", w)
	}

	_, w = Resolve(Overrides{Model: "flag-model"}, FileConfig{})
	if w.Model != "flag-model" {
		t.Fatalf("sin worker explícito, worker hereda modelo del planner: %+v", w)
	}
}

func TestResolveDefaults(t *testing.T) {
	t.Setenv("AUDITEK_LLM_BASE_URL", "")
	t.Setenv("AUDITEK_LLM_API_KEY", "")
	t.Setenv("AUDITEK_LLM_MODEL", "")
	t.Setenv("AUDITEK_LLM_WORKER_MODEL", "")
	p, w := Resolve(Overrides{}, FileConfig{})
	if p.BaseURL != "https://api.openai.com/v1" || p.Model == "" || w.Model != p.Model {
		t.Fatalf("defaults incorrectos: %+v / %+v", p, w)
	}
}

func TestLoadFileConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")

	fc, err := LoadFileConfig(path)
	if err != nil || fc.BaseURL != "" {
		t.Fatalf("archivo ausente debe dar config vacía sin error: %+v %v", fc, err)
	}

	if err := os.WriteFile(path, []byte(`{"base_url":"http://x","planner_model":"m","send_evidence":false,"exec_tools":[{"name":"t"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	fc, err = LoadFileConfig(path)
	if err != nil || fc.BaseURL != "http://x" || fc.PlannerModel != "m" || fc.SendEvidence == nil || *fc.SendEvidence || len(fc.ExecTools) == 0 {
		t.Fatalf("parseo incorrecto: %+v %v", fc, err)
	}

	if err := os.WriteFile(path, []byte("{roto"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFileConfig(path); err == nil {
		t.Fatal("JSON roto aceptado")
	}
}
