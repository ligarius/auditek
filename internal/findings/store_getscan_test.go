package findings

import (
	"path/filepath"
	"testing"
	"time"
)

func TestGetScan(t *testing.T) {
	s, err := OpenAt(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	sc := Scan{ID: "scan-abc", Type: "agent", Target: "http://127.0.0.1:8080", StartedAt: time.Now()}
	if err := s.SaveScan(sc); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.GetScan("scan-abc")
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if got.Type != "agent" || got.Target != sc.Target {
		t.Fatalf("campos: %+v", got)
	}
	if _, ok, err := s.GetScan("scan-nope"); ok || err != nil {
		t.Fatalf("inexistente: ok=%v err=%v", ok, err)
	}
}
