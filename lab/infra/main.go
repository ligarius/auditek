// infra: hosts internos falsos del laboratorio auditek (loopback, in-memory).
// Extiende fakelateral con SSH antiguo, DC probable y SMTP para ejercitar
// CVEs por banner, lateral-movement-surface, ad_recon y reglas TCP.
//
// ⚠️ SOLO LAB LOCAL. Nada aquí es un servicio real ni ejecuta comandos reales.
//
// Modos (-mode):
//
//	ssh     22                SSH-2.0-OpenSSH_7.2 (speak-first) → CVE-2016-10009/2018-15473
//	windows 445,3389,5985,6200 SMB/RDP/WinRM/backdoor vsftpd → lateral-movement-surface
//	dc      88,389,3268,445   Kerberos/LDAP/GC/SMB → ad-domain-controller (ad_recon)
//	mail    21,25             vsFTPd 2.3.4 + anonymous → CVE-2011-2523/ftp-anonymous; SMTP VRFY
//	all     todos los anteriores
//
// Los puertos <1024 requieren root: en el lab se containerizan (compose) o se
// corre nativo tras `sudo sysctl -w net.ipv4.ip_unprivileged_port_start=0`.
package main

import (
	"bufio"
	"flag"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

func main() {
	bind := flag.String("bind", "127.0.0.1", "dirección loopback a escuchar (127.0.0.x)")
	mode := flag.String("mode", "all", "ssh|windows|dc|mail|all")
	flag.Parse()

	modes := map[string][]int{
		"ssh":     {22},
		"windows": {445, 3389, 5985, 6200},
		"dc":      {88, 389, 3268, 445},
		"mail":    {21, 25},
	}
	var ports []int
	if *mode == "all" {
		seen := map[int]bool{}
		for _, ms := range modes {
			for _, p := range ms {
				if !seen[p] {
					seen[p] = true
					ports = append(ports, p)
				}
			}
		}
	} else {
		var ok bool
		ports, ok = modes[*mode]
		if !ok {
			log.Fatalf("modo inválido: %q (ssh|windows|dc|mail|all)", *mode)
		}
	}

	var wg sync.WaitGroup
	opened := 0
	for _, port := range ports {
		ln, err := net.Listen("tcp", net.JoinHostPort(*bind, strconv.Itoa(port)))
		if err != nil {
			log.Printf("no se pudo abrir %s:%d (%v) — se omite", *bind, port, err)
			continue
		}
		opened++
		wg.Add(1)
		go accept(ln, handlerFor(port), &wg)
		log.Printf("escuchando en %s:%d", *bind, port)
	}
	if opened == 0 {
		log.Fatal("no se abrió ningún puerto")
	}
	log.Printf("%d puerto(s) abierto(s). Ctrl+C para salir.", opened)
	wg.Wait()
}

func handlerFor(port int) func(net.Conn) {
	switch port {
	case 22:
		return handleSSH
	case 21:
		return handleFTP
	case 25:
		return handleSMTP
	case 6200:
		return handleBackdoorShell
	case 5985:
		return handleWinRM
	case 3389:
		return handleRDP
	default:
		return handleSilent // 445/88/389/3268: puerto abierto, sin protocolo
	}
}

func accept(ln net.Listener, h func(net.Conn), wg *sync.WaitGroup) {
	defer wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(6 * time.Second))
			h(c)
		}(conn)
	}
}

// handleSSH habla primero (el banner grab del scanner no envía probes).
func handleSSH(c net.Conn) {
	c.Write([]byte("SSH-2.0-OpenSSH_7.2\r\n"))
	buf := make([]byte, 256)
	_, _ = c.Read(buf) // banner del cliente (o deadline)
}

// handleSilent mantiene el puerto abierto sin hablar: basta para open-port +
// lateral-movement-surface / ad_recon (que solo usan flags de puertos).
func handleSilent(c net.Conn) {
	buf := make([]byte, 256)
	_, _ = c.Read(buf)
}

func handleFTP(c net.Conn) {
	c.Write([]byte("220 (vsFTPd 2.3.4)\r\n"))
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch {
		case strings.HasPrefix(strings.ToUpper(line), "USER"):
			c.Write([]byte("331 Please specify the password.\r\n"))
		case strings.HasPrefix(strings.ToUpper(line), "PASS"):
			c.Write([]byte("230 Login successful.\r\n"))
		default:
			c.Write([]byte("200 OK\r\n"))
		}
	}
}

func handleSMTP(c net.Conn) {
	c.Write([]byte("220 lab ESMTP\r\n"))
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "VRFY"):
			c.Write([]byte("252 Cannot VRFY user, but will accept message for delivery\r\n"))
		case strings.HasPrefix(cmd, "QUIT"):
			c.Write([]byte("221 Bye\r\n"))
			return
		default:
			c.Write([]byte("250 lab\r\n"))
		}
	}
}

// handleBackdoorShell simula el bind shell del backdoor vsftpd: responde a
// cualquier comando con la salida canónica de 'id'. Simulación de LAB.
func handleBackdoorShell(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		c.Write([]byte("uid=0(root) gid=0(root) groups=0(root)\n"))
	}
}

func handleWinRM(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil || strings.TrimSpace(line) == "" {
			break
		}
	}
	c.Write([]byte("HTTP/1.1 401 Unauthorized\r\nServer: Microsoft-HTTPAPI/2.0\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n"))
}

func handleRDP(c net.Conn) {
	buf := make([]byte, 64)
	if _, err := c.Read(buf); err != nil {
		return
	}
	// TPKT + X.224 Connection Confirm
	c.Write([]byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00})
}
