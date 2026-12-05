package agent

import (
	"fmt"
	"strings"

	"auditek/internal/scope"
)

// Declaration es la reflexión declarada del planner antes de una acción
// intrusiva (p.ej. un salto lateral). Es un riel de reflexión+auditoría, NO una
// frontera de seguridad: es texto del LLM y el scope (Guard) sigue siendo el
// muro duro. En modo autónomo, sin declaración válida no hay auto-aprobación.
type Declaration struct {
	Origin         string `json:"origin"`          // host desde el que se pivota (seed u hop previo)
	Destination    string `json:"destination"`     // host del salto; debe == host del target efectivo
	Reasoning      string `json:"reasoning"`       // por qué este salto (obligatorio)
	Method         string `json:"method"`          // qué se va a demostrar y cómo (proof-only)
	ExpectedImpact string `json:"expected_impact"` // impacto esperado
}

func validateDeclaration(d *Declaration, target string) error {
	if d == nil {
		return fmt.Errorf("sin declaración (requerida en modo autónomo)")
	}
	for _, f := range []struct{ name, val string }{
		{"origin", d.Origin}, {"destination", d.Destination}, {"reasoning", d.Reasoning}, {"method", d.Method},
	} {
		if strings.TrimSpace(f.val) == "" {
			return fmt.Errorf("declaración incompleta: %s vacío", f.name)
		}
	}
	if len(d.Reasoning) > 2000 || len(d.Origin) > 500 || len(d.Destination) > 500 || len(d.Method) > 500 || len(d.ExpectedImpact) > 500 {
		return fmt.Errorf("declaración excede caps de longitud")
	}
	if strings.TrimSpace(target) == "" {
		return fmt.Errorf("sin target efectivo para validar la declaración")
	}
	if scope.HostOf(d.Destination) != scope.HostOf(target) {
		return fmt.Errorf("destination %q no coincide con el target %q", d.Destination, target)
	}
	return nil
}