package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"auditek/internal/netscan"
)

func bannerListener(t *testing.T, banner string) (host string, port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte(banner))
			conn.Close()
		}
	}()
	addr := l.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func TestPortScanOpenPort(t *testing.T) {
	host, port := bannerListener(t, "SSH-2.0-OpenSSH_9.0\r\n")
	r := NewRegistry(testEnv())
	res, err := r.Execute(context.Background(), "port_scan", json.RawMessage(fmt.Sprintf(`{"target":%q,"ports":%q}`, host, fmt.Sprint(port))))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if f.RuleID == "open-port" && f.Target == fmt.Sprintf("%s:%d", host, port) {
			found = true
		}
	}
	if !found {
		t.Fatalf("sin open-port: %+v", res.Findings)
	}
	hasPortAsset := false
	for _, a := range res.Assets {
		if a.Kind == "port" && strings.HasPrefix(a.Key, host+":") {
			hasPortAsset = true
		}
	}
	if !hasPortAsset {
		t.Fatal("sin asset de puerto")
	}
}

func TestPortScanOutOfScope(t *testing.T) {
	r := NewRegistry(testEnv())
	_, err := r.Execute(context.Background(), "port_scan", json.RawMessage(`{"target":"10.0.0.1","ports":"80"}`))
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("err=%v", err)
	}
}

func TestPortScanCIDRSizeGuard(t *testing.T) {
	r := NewRegistry(testEnv())
	// /8 = 16M hosts: debe rechazarse ANTES de expandir (sin alloc gigante)
	_, err := r.Execute(context.Background(), "port_scan", json.RawMessage(`{"target":"10.0.0.0/8","ports":"80"}`))
	if err == nil || !strings.Contains(err.Error(), "demasiado grande") {
		t.Fatalf("err=%v", err)
	}
}

func TestPortScanProbeCap(t *testing.T) {
	env := testEnv()
	env.MaxProbesPerCall = 1
	r := NewRegistry(env)
	_, err := r.Execute(context.Background(), "port_scan", json.RawMessage(`{"target":"127.0.0.1","ports":"80,443"}`))
	if err == nil || !strings.Contains(err.Error(), "cap de sondas") {
		t.Fatalf("err=%v", err)
	}
}

func TestPortScanClassFor(t *testing.T) {
	r := NewRegistry(testEnv())
	c, _ := r.ClassFor("port_scan", json.RawMessage(`{"target":"127.0.0.1","profile":"deep"}`))
	if c != ClassIntrusive {
		t.Fatalf("deep=%s", c)
	}
	c, _ = r.ClassFor("port_scan", json.RawMessage(`{"target":"127.0.0.1"}`))
	if c != ClassRecon {
		t.Fatalf("normal=%s", c)
	}
}

func TestPortScanInternalLateralSurface(t *testing.T) {
	// red interna + puerto 22 abierto → lateral-movement-surface (mapa de cmd/scan.go)
	fs := portFindings("scan-test", "127.0.0.1", []netscan.PortResult{
		{Host: "127.0.0.1", Port: 22, Open: true, Service: "ssh"},
	}, true)
	hasLateral := false
	for _, f := range fs {
		if f.RuleID == "lateral-movement-surface" && f.Severity == "medium" {
			hasLateral = true
		}
	}
	if !hasLateral {
		t.Fatalf("sin lateral-movement-surface: %+v", fs)
	}
}
