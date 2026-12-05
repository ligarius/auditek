package llm

import (
	"context"
	"testing"
)

func TestMockScript(t *testing.T) {
	m := &Mock{Script: []string{"uno", "dos"}}
	for _, want := range []string{"uno", "dos"} {
		got, _, err := m.Chat(context.Background(), []Message{{Role: "user", Content: "x"}})
		if err != nil || got != want {
			t.Fatalf("got=%q want=%q err=%v", got, want, err)
		}
	}
	if _, _, err := m.Chat(context.Background(), nil); err == nil {
		t.Fatal("script agotado debe dar error")
	}
	if len(m.Calls) != 3 {
		t.Fatalf("calls registradas: %d", len(m.Calls))
	}
}
