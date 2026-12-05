package llm

import (
	"context"
	"fmt"
	"sync"
)

// Mock es un Chatter guionizado para --dry-run y tests: devuelve las
// respuestas de Script en orden y registra las llamadas recibidas. Si Fn está
// definida, genera la respuesta dinámicamente (p.ej. para citar call_ids
// reales que solo existen en runtime).
type Mock struct {
	mu     sync.Mutex
	Script []string
	Fn     func(call int, msgs []Message) string
	Calls  [][]Message
}

func (m *Mock) Chat(ctx context.Context, msgs []Message) (string, Usage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", Usage{}, err
	}
	m.Calls = append(m.Calls, msgs)
	n := len(m.Calls)
	var resp string
	if m.Fn != nil {
		resp = m.Fn(n, msgs)
	} else {
		if n > len(m.Script) {
			return "", Usage{}, fmt.Errorf("mock LLM: script agotado (%d llamadas, %d respuestas)", n, len(m.Script))
		}
		resp = m.Script[n-1]
	}
	return resp, estimateUsage(msgs, resp), nil
}
