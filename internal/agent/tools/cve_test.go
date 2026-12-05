package tools

import (
	"context"
	"encoding/json"
	"testing"
)

func TestBannerCVEApache(t *testing.T) {
	r := NewRegistry(testEnv())
	res, err := r.Execute(context.Background(), "banner_cve", json.RawMessage(`{"target":"127.0.0.1:80","banner":"Apache/2.4.49"}`))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if f.CVE == "CVE-2021-41773" && f.Severity == "critical" && f.Target == "127.0.0.1:80" {
			found = true
		}
	}
	if !found {
		t.Fatalf("sin CVE-2021-41773: %+v", res.Findings)
	}
}

func TestBannerCVEProductVersion(t *testing.T) {
	r := NewRegistry(testEnv())
	res, err := r.Execute(context.Background(), "banner_cve", json.RawMessage(`{"target":"127.0.0.1:80","product":"apache","version":"2.4.49"}`))
	if err != nil || len(res.Findings) == 0 {
		t.Fatalf("err=%v findings=%d", err, len(res.Findings))
	}
}
