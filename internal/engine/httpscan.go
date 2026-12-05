package engine

import (
	"auditek/internal/cvedb"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type HTTPScanner struct {
	Rules  []Rule
	Client *http.Client
	// NoRedirectClient se usa para requests marcadas con no_follow_redirects:
	// true — devuelve la respuesta 3xx cruda en vez de seguir la cadena de
	// redirects, para reglas que necesitan observar el primer salto tal cual
	// (ej. confirmar que HTTP realmente redirige a HTTPS).
	NoRedirectClient *http.Client
	DelayMs          int // pausa entre requests, en milisegundos (0 = sin límite)
	// Headers se agregan a CADA request del scan — pensado para autenticación
	// (ej. "Cookie: session=...", "Authorization: Bearer ...") en sitios que
	// no son públicos o que requieren estar logueado para ver ciertas rutas.
	Headers map[string]string
	// OSV activa la consulta a osv.dev para dependencias encontradas en
	// manifiestos expuestos (opt-in por --osv, porque contacta un tercero).
	OSV bool
	// Quiet silencia el progreso a stdout (lo usa la capa agent, que imprime
	// su propio ui). Default false = comportamiento clásico de auditek scan.
	Quiet bool
}

func NewHTTPScanner(rules []Rule, delayMs int, headers map[string]string) *HTTPScanner {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return &HTTPScanner{
		Rules:   rules,
		DelayMs: delayMs,
		Headers: headers,
		Client: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
		},
		NoRedirectClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (s *HTTPScanner) Scan(baseURL string) []Finding {
	var findings []Finding

	if !s.Quiet {
		fmt.Printf("\n🔍 Iniciando escaneo de: %s\n", baseURL)
		fmt.Printf("   Reglas a aplicar: %d\n", len(s.Rules))
		fmt.Println("   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	}

	// Fase 1: Verificación de TLS y certificado
	if !s.Quiet {
		fmt.Print("   [1/3] Verificando TLS y certificado...")
	}
	if resp, err := s.doRequest("GET", baseURL); err == nil {
		// Solo procesar si NO es un redirect (3xx)
		if !isRedirect(resp.StatusCode) {
			if resp.TLSVersion == "TLSv1.0" || resp.TLSVersion == "TLSv1.1" {
				findings = append(findings, Finding{
					RuleID:    "weak-tls-version",
					RuleName:  fmt.Sprintf("Versión de TLS obsoleta detectada (%s)", resp.TLSVersion),
					Target:    baseURL,
					Severity:  "high",
					Impact:    "Permite ataques de downgrade y man-in-the-middle: un atacante en la misma red puede interceptar o alterar el tráfico explotando debilidades conocidas de TLS 1.0/1.1 (ej. BEAST, POODLE).",
					Timestamp: time.Now(),
					Evidence:  resp.TLSVersion,
				})
			}

			if resp.Cert != nil {
				findings = append(findings, certFindings(baseURL, resp.Cert)...)
			}

			if resp.StatusCode == 200 {
				if missing := FindExternalScriptsWithoutSRI(resp.Body, baseURL); len(missing) > 0 {
					findings = append(findings, Finding{
						RuleID:    "missing-sri-external-script",
						RuleName:  "Scripts externos sin Subresource Integrity (SRI)",
						Target:    baseURL,
						Severity:  "medium",
						Impact:    "Si el proveedor externo (CDN, librería de terceros) es comprometido, el script servido desde ahí se ejecutaría en el sitio sin ninguna verificación — es el vector de varios ataques de supply chain conocidos (ej. compromisos de CDN que afectaron miles de sitios simultáneamente).",
						Timestamp: time.Now(),
						Evidence:  strings.Join(missing, "\n"),
					})
				}

				seenTech := map[string]bool{}
				for _, fp := range ExtractFingerprints(resp) {
					// Hallazgo informativo: tecnología+versión detectada, aunque
					// no haya CVE conocido para ella. Severidad info (no suma al
					// score de riesgo), pero enriquece el reconocimiento.
					techKey := fp.Product + " " + fp.Version
					if !seenTech[techKey] {
						seenTech[techKey] = true
						findings = append(findings, Finding{
							RuleID:    "technology-detected",
							RuleName:  fmt.Sprintf("Tecnología detectada: %s %s", fp.Product, fp.Version),
							Target:    baseURL,
							Severity:  "info",
							Impact:    "Exponer la versión exacta de un componente le facilita a un atacante buscar exploits conocidos para esa versión. Ocultar el banner de versión y mantener el componente actualizado reduce esa superficie.",
							Timestamp: time.Now(),
							Evidence:  fmt.Sprintf("%s %s", fp.Product, fp.Version),
						})
					}

					for _, cve := range cvedb.Lookup(fp.Product, fp.Version) {
						findings = append(findings, Finding{
							RuleID:    cve.CVE,
							RuleName:  fmt.Sprintf("%s (%s %s)", cve.Description, fp.Product, fp.Version),
							Target:    baseURL,
							Severity:  cve.Severity,
							CVE:       []string{cve.CVE},
							Impact:    cve.Impact,
							Timestamp: time.Now(),
							Evidence:  fmt.Sprintf("Versión detectada: %s %s", fp.Product, fp.Version),
						})
					}
				}
			}
		}

		// Lockfiles primero: dan la versión EXACTA instalada, así el cruce de
		// CVEs no depende de aproximar el constraint del manifiesto.
		lockCovered := map[string]bool{}
		for _, lf := range []struct{ path, eco string }{
			{"/composer.lock", "Packagist"},
			{"/package-lock.json", "npm"},
			{"/yarn.lock", "npm"},
			{"/pnpm-lock.yaml", "npm"},
			{"/Pipfile.lock", "PyPI"},
			{"/requirements.txt", "PyPI"},
			{"/poetry.lock", "PyPI"},
			{"/go.mod", "Go"},
			{"/go.sum", "Go"},
			{"/Gemfile.lock", "RubyGems"},
		} {
			if mresp, err := s.doRequest("GET", baseURL+lf.path); err == nil && mresp.StatusCode == 200 {
				findings = append(findings, AnalyzeLockfile(mresp.Body, baseURL+lf.path, lf.path, lf.eco, s.OSV)...)
				lockCovered[lf.eco] = true
			}
		}
		// Manifiestos: siempre para constraints sueltas (loose-version); el cruce
		// aproximado de versión se omite si un lockfile ya cubrió ese ecosistema.
		for _, mf := range []struct{ path, eco string }{
			{"/package.json", "npm"},
			{"/composer.json", "Packagist"},
		} {
			if mresp, err := s.doRequest("GET", baseURL+mf.path); err == nil && mresp.StatusCode == 200 {
				findings = append(findings, AnalyzeDependencyManifest(mresp.Body, baseURL+mf.path, mf.path, mf.eco, s.OSV, lockCovered[mf.eco])...)
			}
		}

		if !s.Quiet {
			fmt.Printf(" ✓ (%d hallazgos)\n", len(findings))
		}
	} else {
		if !s.Quiet {
			fmt.Println(" ✗ (no se pudo conectar)")
		}
	}

	// Detección de catch-all / soft-404: muchos sitios (SPAs, algunos WAFs)
	// responden 200 con su página genérica para CUALQUIER ruta. Sin esto, las
	// reglas que asumen "si responde 200, el recurso existe" (.env, /login,
	// backups, etc.) disparan falsos positivos en masa.
	catchAll, catchAllSig := s.detectCatchAll(baseURL)
	if catchAll && !s.Quiet {
		fmt.Println("   [i] catch-all/soft-404 detectado: se descartan coincidencias que devuelven la página genérica")
	}

	// Fase 2: Escaneo de reglas HTTP
	if !s.Quiet {
		fmt.Printf("   [2/3] Aplicando %d reglas de seguridad...\n", len(s.Rules))
	}
	rulesProcessed := 0
	httpRuleCount := 0
	for _, rule := range s.Rules {
		if rule.Type != "http" {
			continue
		}
		httpRuleCount++
	}

	for _, rule := range s.Rules {
		if rule.Type != "http" {
			continue
		}

		rulesProcessed++
		// Mostrar progreso cada 5 reglas o al final
		if !s.Quiet && (rulesProcessed%5 == 0 || rulesProcessed == httpRuleCount) {
			fmt.Printf("        Procesadas %d/%d reglas...\r", rulesProcessed, httpRuleCount)
		}

		for _, req := range rule.HTTP {
			for _, path := range req.Path {
				reqURL := strings.Replace(path, "{{BaseURL}}", baseURL, 1)
				if req.ForceScheme != "" {
					reqURL = withScheme(reqURL, req.ForceScheme)
				}

				if s.DelayMs > 0 {
					time.Sleep(time.Duration(s.DelayMs) * time.Millisecond)
				}

				resp, err := s.doRequestWithOptions(req.Method, reqURL, req.NoFollowRedirects)
				if err != nil {
					continue
				}

				// IMPORTANTE: No reportar si es un redirect (3xx)
				// Los redirects son normales, no son vulnerabilidades
				if isRedirect(resp.StatusCode) {
					continue
				}

				// Si el sitio redirigió TODO camino a la home ("/") en vez de
				// responder al recurso específico que pedimos, el contenido
				// evaluado no corresponde al recurso probado — evaluar
				// matchers sobre él produciría un falso positivo (ej. un
				// endpoint /graphql inexistente que cae a la home del sitio,
				// que naturalmente no tiene el schema de GraphQL pero sí
				// puede contener coincidencias accidentales de palabras).
				if requestedPath := pathOf(reqURL); requestedPath != "/" && resp.FinalPath == "/" && resp.FinalPath != requestedPath {
					continue
				}

				// Si el sitio es catch-all y este recurso específico devolvió la
				// misma página genérica que una ruta aleatoria inexistente, el
				// recurso NO existe: la coincidencia es un falso positivo.
				if catchAllHit(catchAll, pathOf(reqURL), catchAllSig, bodySignature(resp.Body), resp.StatusCode) {
					continue
				}

				// Evaluar matchers SOLO si el status code es apropiado
				if EvaluateMatchers(req.Matchers, req.MatchersCondition, resp) {
					findings = append(findings, Finding{
						RuleID:    rule.ID,
						RuleName:  rule.Info.Name,
						Target:    reqURL,
						Severity:  rule.Info.Severity,
						CVE:       rule.Info.CVE,
						Impact:    rule.Info.Impact,
						Timestamp: time.Now(),
						Evidence:  evidenceWithHosts(rule.Info.Tags, resp.Body),
					})
				}
			}
		}
	}
	if !s.Quiet {
		fmt.Printf("        Procesadas %d/%d reglas... ✓\n", httpRuleCount, httpRuleCount)
	}

	// Fase 3: Finalizar (el resumen por severidad y el total se imprimen en
	// displayFindings, ya sobre el set final incluyendo correlación)
	if !s.Quiet {
		fmt.Println("   [3/3] Finalizando...")
	}

	return findings
}

// isRedirect verifica si el status code es un redirect (3xx)
// Los redirects son respuestas normales, no vulnerabilidades
func isRedirect(statusCode int) bool {
	return statusCode >= 300 && statusCode < 400
}

// detectCatchAll pide una ruta aleatoria que casi seguro no existe. Si el
// servidor responde 200 con cuerpo, es un catch-all/soft-404 (SPA, etc.);
// devolvemos la firma de ese cuerpo para reconocer la página genérica.
func (s *HTTPScanner) detectCatchAll(baseURL string) (bool, string) {
	resp, err := s.doRequest("GET", strings.TrimRight(baseURL, "/")+"/auditek-probe-"+randomToken())
	if err != nil || resp.StatusCode != 200 || len(strings.TrimSpace(resp.Body)) == 0 {
		return false, ""
	}
	return true, bodySignature(resp.Body)
}

// catchAllHit decide si una coincidencia es en realidad la página catch-all: el
// sitio es catch-all, se pidió una ruta específica (no "/"), respondió 200 y su
// cuerpo tiene la misma firma que la ruta aleatoria inexistente.
func catchAllHit(catchAll bool, reqPath, baselineSig, bodySig string, status int) bool {
	return catchAll && reqPath != "/" && reqPath != "" && status == 200 && bodySig == baselineSig
}

// bodySignature normaliza el cuerpo (quita dígitos y colapsa espacios, para
// tolerar nonces/ids que varían por request) y devuelve un hash + bucket de
// tamaño, para comparar si dos respuestas son "la misma plantilla".
func bodySignature(body string) string {
	var b strings.Builder
	space := false
	for _, r := range body {
		switch {
		case r >= '0' && r <= '9':
			// omite dígitos
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if !space {
				b.WriteByte(' ')
				space = true
			}
		default:
			b.WriteRune(r)
			space = false
		}
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(b.String()))
	return strconv.FormatUint(h.Sum64(), 16) + ":" + strconv.Itoa(len(body)/64)
}

func randomToken() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// withScheme reemplaza el esquema de rawURL por scheme. Si rawURL no es una
// URL válida, se devuelve tal cual (el error de conexión resultante ya se
// maneja donde se hace la request).
func withScheme(rawURL, scheme string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.Scheme = scheme
	return u.String()
}

// pathOf extrae el path de rawURL, devolviendo "/" si está vacío o si
// rawURL no es parseable.
func pathOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" {
		return "/"
	}
	return u.Path
}

// certFindings evalúa el certificado TLS presentado y genera hallazgos de
// configuración (no de vulnerabilidad de software): auto-firmado, vencido,
// o por vencer en menos de 30 días. Un cert auto-firmado en producción no
// es "inseguro" criptográficamente, pero rompe la cadena de confianza que
// los navegadores esperan — los visitantes ven advertencias, y es señal de
// que TLS se configuró apurado o mal.
func certFindings(target string, cert *CertInfo) []Finding {
	var out []Finding
	now := time.Now()

	if cert.SelfSigned {
		out = append(out, Finding{
			RuleID:    "tls-cert-self-signed",
			RuleName:  "Certificado TLS auto-firmado",
			Target:    target,
			Severity:  "medium",
			Impact:    "Los navegadores muestran advertencias de seguridad a los visitantes, dañando confianza; además, un cert auto-firmado no protege contra man-in-the-middle de la misma forma que uno emitido por una CA confiable, porque cualquiera puede generar uno igual de válido a simple vista.",
			Timestamp: now,
			Evidence:  fmt.Sprintf("Subject y Issuer coinciden: %s", cert.Subject),
		})
	}

	if cert.NotAfter.Before(now) {
		out = append(out, Finding{
			RuleID:    "tls-cert-expired",
			RuleName:  "Certificado TLS vencido",
			Target:    target,
			Severity:  "high",
			Impact:    "El certificado ya venció — los navegadores bloquean o advierten fuertemente a los visitantes, y técnicamente ya no hay garantía de identidad del servidor.",
			Timestamp: now,
			Evidence:  fmt.Sprintf("Venció el %s", cert.NotAfter.Format("2006-01-02")),
		})
	} else if cert.NotAfter.Before(now.Add(30 * 24 * time.Hour)) {
		out = append(out, Finding{
			RuleID:    "tls-cert-expiring-soon",
			RuleName:  "Certificado TLS vence pronto",
			Target:    target,
			Severity:  "low",
			Impact:    "Si no se renueva a tiempo, el sitio quedará con un certificado vencido — riesgo operacional más que de seguridad, pero fácil de prevenir.",
			Timestamp: now,
			Evidence:  fmt.Sprintf("Vence el %s", cert.NotAfter.Format("2006-01-02")),
		})
	}

	return out
}

func (s *HTTPScanner) doRequest(method, target string) (*Response, error) {
	return s.doRequestWithOptions(method, target, false)
}

func (s *HTTPScanner) doRequestWithOptions(method, target string, noFollowRedirects bool) (*Response, error) {
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		return nil, err
	}

	for k, v := range s.Headers {
		req.Header.Set(k, v)
	}

	client := s.Client
	if noFollowRedirects {
		client = s.NoRedirectClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	headers := make(map[string]string)
	for k, v := range resp.Header {
		headers[k] = strings.Join(v, ", ")
	}

	finalPath := "/"
	if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Path != "" {
		finalPath = resp.Request.URL.Path
	}

	tlsVersion := ""
	var certInfo *CertInfo
	if resp.TLS != nil {
		tlsVersion = tlsVersionName(resp.TLS.Version)
		if len(resp.TLS.PeerCertificates) > 0 {
			cert := resp.TLS.PeerCertificates[0]
			certInfo = &CertInfo{
				Subject:    cert.Subject.CommonName,
				Issuer:     cert.Issuer.CommonName,
				NotAfter:   cert.NotAfter,
				SelfSigned: cert.Subject.CommonName != "" && cert.Subject.CommonName == cert.Issuer.CommonName,
			}
		}
	}

	return &Response{
		StatusCode: resp.StatusCode,
		Body:       string(body),
		Headers:    headers,
		TLSVersion: tlsVersion,
		Cert:       certInfo,
		FinalPath:  finalPath,
	}, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLSv1.0"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	default:
		return "unknown"
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

var privateIPRe = regexp.MustCompile(`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`)

// evidenceWithHosts trunca el cuerpo para evidencia pero preserva las IPs
// privadas extraídas del cuerpo COMPLETO: en configuración expuesta son
// indicadores de movimiento lateral que el cap de 200 chars puede cortar.
// Solo aplica a reglas exposure/secrets para no inflar el resto.
func evidenceWithHosts(tags []string, body string) string {
	ev := truncate(body, 200)
	for _, t := range tags {
		if t == "exposure" || t == "secrets" {
			seen := map[string]bool{}
			var hosts []string
			for _, ip := range privateIPRe.FindAllString(body, -1) {
				if !seen[ip] && len(hosts) < 8 {
					seen[ip] = true
					hosts = append(hosts, ip)
				}
			}
			if len(hosts) > 0 {
				ev += " | hosts internos: " + strings.Join(hosts, ", ")
			}
			break
		}
	}
	return ev
}
