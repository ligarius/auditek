package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// ExtractJSON deserializa el primer objeto JSON de raw en v. Tolera fences
// markdown y prosa alrededor; el contrato con planner/worker es JSON-en-content
// porque los servidores OpenAI-compatible varían en soporte de tool-calling.
func ExtractJSON(raw string, v any) error {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "```"); i >= 0 {
		rest := strings.TrimPrefix(s[i+3:], "json")
		if j := strings.Index(rest, "```"); j >= 0 {
			s = strings.TrimSpace(rest[:j])
		}
	}
	if err := json.Unmarshal([]byte(s), v); err == nil {
		return nil
	}
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return fmt.Errorf("sin objeto JSON en la respuesta")
	}
	obj, ok := balancedObject(s[start:])
	if !ok {
		return fmt.Errorf("objeto JSON sin cerrar en la respuesta")
	}
	if err := json.Unmarshal([]byte(obj), v); err != nil {
		return fmt.Errorf("JSON inválido: %w", err)
	}
	return nil
}

func balancedObject(s string) (string, bool) {
	depth, inStr, esc := 0, false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case ch == '\\':
				esc = true
			case ch == '"':
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[:i+1], true
			}
		}
	}
	return "", false
}

// UnmarshalStrict rechaza campos desconocidos: los args de tools del agente
// se validan contra structs tipados y cualquier campo extra es un error.
func UnmarshalStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
