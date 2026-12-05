package state

import (
	"fmt"
	"strings"
)

// AssetDigest resume el grafo de assets para el contexto del planner/worker.
// El detalle completo vive en la DB; aquí solo líneas compactas y truncadas.
func (d *DB) AssetDigest(maxItems int) string {
	assets, err := d.Assets(false, maxItems)
	if err != nil || len(assets) == 0 {
		return "(sin assets descubiertos)"
	}
	var b strings.Builder
	for _, a := range assets {
		line := fmt.Sprintf("[%s] %s", a.Kind, a.Key)
		if a.ValueJSON != "" {
			line += " " + truncate(a.ValueJSON, 100)
		}
		if !a.InScope {
			line += " (FUERA DE SCOPE — no despachar)"
		}
		b.WriteString(line + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// ExplorationDigest resume qué se intentó, qué produjo y por qué.
func (d *DB) ExplorationDigest(maxItems int) string {
	intents, err := d.Intents(maxItems)
	if err != nil || len(intents) == 0 {
		return "(sin intents previos)"
	}
	var b strings.Builder
	for _, i := range intents {
		line := fmt.Sprintf("turno %d: %s %s → %s", i.Turn, i.Tool, truncate(i.Target, 80), i.Status)
		if i.Rationale != "" {
			line += " (" + truncate(i.Rationale, 120) + ")"
		}
		b.WriteString(line + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
