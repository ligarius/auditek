package tools

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExecToolAccepted(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	t.Setenv("EXEC_MARKER", marker)
	script := writeScript(t, dir, "tool.sh", "#!/bin/sh\ntouch \"$EXEC_MARKER\"\nprintf '[{\"rule_id\":\"redis-unauthenticated\",\"rule_name\":\"Redis sin auth\",\"target\":\"%s\",\"severity\":\"critical\",\"evidence\":\"PONG\"}]' \"$1\"\n")

	env := testEnv()
	env.ExecTools = []ExecToolSpec{{Name: "redis-unauth", Path: script, Args: []string{"{{target}}"}, TimeoutS: 10}}
	r := NewRegistry(env)
	res, err := r.Execute(context.Background(), "exec_tool", json.RawMessage(`{"name":"redis-unauth","target":"127.0.0.1:6379"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "redis-unauthenticated" || res.Findings[0].Target != "127.0.0.1:6379" {
		t.Fatalf("findings: %+v", res.Findings)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("el script no se ejecutó")
	}
}

func TestExecToolOutOfScopeZeroExec(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	t.Setenv("EXEC_MARKER", marker)
	script := writeScript(t, dir, "tool.sh", "#!/bin/sh\ntouch \"$EXEC_MARKER\"\necho '[]'\n")

	env := testEnv()
	env.ExecTools = []ExecToolSpec{{Name: "t", Path: script, Args: []string{"{{target}}"}, TimeoutS: 10}}
	r := NewRegistry(env)
	_, err := r.Execute(context.Background(), "exec_tool", json.RawMessage(`{"name":"t","target":"10.0.0.1:6379"}`))
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("err=%v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("el script se ejecutó con target no autorizado")
	}
}

func TestExecToolAllowlist(t *testing.T) {
	env := testEnv()
	env.ExecTools = []ExecToolSpec{{Name: "conocida", Path: "/bin/true"}}
	r := NewRegistry(env)
	_, err := r.Execute(context.Background(), "exec_tool", json.RawMessage(`{"name":"otra","target":"127.0.0.1"}`))
	if err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("err=%v", err)
	}
}

func TestExecToolSkipsOutOfScopeFindings(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "tool.sh", "#!/bin/sh\nprintf '[{\"rule_id\":\"x\",\"rule_name\":\"X\",\"target\":\"evil.com:80\",\"severity\":\"high\"}]'\n")
	env := testEnv()
	env.ExecTools = []ExecToolSpec{{Name: "t", Path: script, Args: []string{"{{target}}"}, TimeoutS: 10}}
	r := NewRegistry(env)
	res, err := r.Execute(context.Background(), "exec_tool", json.RawMessage(`{"name":"t","target":"127.0.0.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("finding fuera de scope aceptado: %+v", res.Findings)
	}
}
