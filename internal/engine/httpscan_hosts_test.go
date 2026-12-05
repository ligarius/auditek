package engine

import (
	"strings"
	"testing"
)

func TestEvidenceWithHosts(t *testing.T) {
	body := "APP_ENV=production\n" + strings.Repeat("X=1\n", 60) + "INTERNAL_DB_HOST=10.0.0.9\nREDIS_HOST=192.168.1.50\n"
	ev := evidenceWithHosts([]string{"exposure", "secrets"}, body)
	if !strings.Contains(ev, "hosts internos: 10.0.0.9, 192.168.1.50") {
		t.Fatalf("IPs más allá del cap no preservadas: %q", ev)
	}
	if strings.Contains(ev, "REDIS_HOST=192.168.1.50") {
		t.Fatal("el cap de 200 chars del cuerpo no se respetó")
	}
	if ev2 := evidenceWithHosts([]string{"web"}, body); strings.Contains(ev2, "hosts internos") {
		t.Fatal("regla no-exposure no debe ganar hosts")
	}
	if ev3 := evidenceWithHosts([]string{"exposure"}, "DB_PASSWORD=x\n"); strings.Contains(ev3, "hosts internos") {
		t.Fatal("cuerpo sin IPs privadas no debe ganar sufijo")
	}
	dup := "a=10.0.0.9\nb=10.0.0.9\nc=172.16.0.1\n"
	if ev4 := evidenceWithHosts([]string{"secrets"}, dup); !strings.Contains(ev4, "hosts internos: 10.0.0.9, 172.16.0.1") {
		t.Fatalf("dedup/orden: %q", ev4)
	}
}
