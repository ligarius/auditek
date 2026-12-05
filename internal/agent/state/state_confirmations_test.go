package state

import (
	"testing"
	"time"
)

func TestConfirmationsRoundtripIdempotent(t *testing.T) {
	d := openTemp(t)
	now := time.Now()
	c := Confirmation{ScanID: "scan-x", ConfirmedFindingID: 10, DetectedFindingID: 3, Method: "confirm_secrets", ToolCallID: "tc-1", CreatedAt: now}
	if err := d.LinkConfirmation(c); err != nil {
		t.Fatal(err)
	}
	if err := d.LinkConfirmation(c); err != nil { // idempotente
		t.Fatal(err)
	}
	got, err := d.Confirmations("scan-x")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("confirmaciones=%d, want 1 (UNIQUE+OR IGNORE)", len(got))
	}
	if got[0].ConfirmedFindingID != 10 || got[0].DetectedFindingID != 3 || got[0].Method != "confirm_secrets" {
		t.Fatalf("campos: %+v", got[0])
	}
	other, _ := d.Confirmations("scan-otro")
	if len(other) != 0 {
		t.Fatal("filtro por scan")
	}
}