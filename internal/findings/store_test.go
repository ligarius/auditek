package findings

import (
	"path/filepath"
	"testing"
	"time"
)

func TestOpenAtAndSaveFindingsWithIDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "test.db")
	s, err := OpenAt(path)
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	defer s.Close()

	scanID := NewScanID()
	if err := s.SaveScan(Scan{ID: scanID, Type: "agent", Target: "127.0.0.1", StartedAt: time.Now()}); err != nil {
		t.Fatalf("SaveScan: %v", err)
	}

	fs := []Finding{
		{RuleID: "open-port", RuleName: "Puerto abierto", Target: "127.0.0.1:8080", Severity: "info", Timestamp: time.Now()},
		{RuleID: "exposed-env-file", RuleName: ".env expuesto", Target: "http://127.0.0.1:8080/.env", Severity: "high", Evidence: "DB_PASSWORD=...", Timestamp: time.Now()},
	}
	ids, err := s.SaveFindingsWithIDs(scanID, fs)
	if err != nil {
		t.Fatalf("SaveFindingsWithIDs: %v", err)
	}
	if len(ids) != 2 || ids[0] == 0 || ids[1] == 0 || ids[0] == ids[1] {
		t.Fatalf("IDs inesperados: %v", ids)
	}

	got, err := s.GetFindingsByScan(scanID)
	if err != nil {
		t.Fatalf("GetFindingsByScan: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("se esperaban 2 findings, got %d", len(got))
	}
	byID := map[int64]Finding{}
	for _, f := range got {
		byID[f.ID] = f
	}
	if byID[ids[0]].RuleID != "open-port" || byID[ids[1]].RuleID != "exposed-env-file" {
		t.Fatalf("los IDs no corresponden al orden de inserción: %v", ids)
	}

	if err := s.SaveFindings(scanID, fs[:1]); err != nil {
		t.Fatalf("SaveFindings (delegación): %v", err)
	}
	got, _ = s.GetFindingsByScan(scanID)
	if len(got) != 3 {
		t.Fatalf("SaveFindings no persistió: %d findings", len(got))
	}

	empty, err := s.SaveFindingsWithIDs(scanID, nil)
	if err != nil || empty != nil {
		t.Fatalf("lista vacía: ids=%v err=%v", empty, err)
	}
}