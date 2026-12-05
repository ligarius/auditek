package agent

import (
	"encoding/json"
	"fmt"
)

const llmOutputCap = 8 << 10

// WrapToolOutput marca todo output de herramienta como dato no confiable del
// objetivo. El system prompt prohíbe tratarlo como instrucciones; el parser
// solo acepta structs tipados, así que texto inyectado no produce acciones.
func WrapToolOutput(tool, callID, outputJSON string) string {
	if len(outputJSON) > llmOutputCap {
		outputJSON = outputJSON[:llmOutputCap] + "…[truncado]"
	}
	return fmt.Sprintf("<tool_output untrusted=\"true\" tool=%q call_id=%q>\n%s\n</tool_output>", tool, callID, outputJSON)
}

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// metadataOnly es lo que ve el LLM con HideEvidence: sin bodies ni banners,
// solo estructura del resultado. La evidencia completa queda en la DB local.
func metadataOnly(c callRecord) string {
	return jsonOf(map[string]any{
		"tool": c.tool, "call_id": c.id, "error": c.err,
		"findings_count": c.findingsCount, "has_output": c.output != nil,
	})
}
