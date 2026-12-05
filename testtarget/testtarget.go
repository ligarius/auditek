// testtarget: servidor web VULNERABLE A PROPÓSITO para probar `auditek scan web`.
//
// ⚠️  SOLO PARA PRUEBAS LOCALES. Expone rutas y respuestas diseñadas para
//
//	disparar las reglas de rules/exposure, rules/compliance y rules/thirdparty
//	de Auditek, además del motor de fingerprint→CVE, SRI y manifiestos.
//	NO lo publiques ni lo expongas a Internet.
//
// Uso (colócalo en su propio subdirectorio para no chocar con main.go del repo):
//
//	mkdir -p testtarget && mv testtarget.go testtarget/
//	go run ./testtarget            # escucha en :8080
//	go run ./testtarget -addr :9000
//
//	./auditek scan web http://localhost:8080 --yes
//
// Solo stdlib.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
)

func main() {
	addr := flag.String("addr", ":8080", "direccion de escucha, ej. :8080")
	flag.Parse()

	mux := http.NewServeMux()

	// Raíz: fingerprint (Server/X-Powered-By) → CVE, script externo sin SRI,
	// jQuery vulnerable en el body, Set-Cookie sin flags, y sin HSTS/CSP.
	// Dispara: apache CVE-2021-41773, jquery CVE-2020-11022, missing-sri,
	// missing-security-headers, missing-csp, cookie-flags, http-no-https.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			verboseError(w) // 404 con traza → verbose-error-disclosure
			return
		}
		w.Header().Set("Server", "Apache/2.4.49")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		w.Header().Set("Set-Cookie", "session=abc123; Path=/")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><head><title>Test Target</title>
<script src="https://cdn.jsdelivr.net/jquery-3.4.1.min.js"></script>
</head><body><h1>Objetivo de prueba de Auditek</h1></body></html>`)
	})

	// Secretos expuestos -> reglas exposure críticas.
	serve(mux, "/.env", "text/plain",
		"APP_ENV=production\nDB_PASSWORD=SuperSecret123\nAPI_KEY=ak_live_abc123\nSECRET=changeme\nDATABASE_URL=postgres://user:pass@db:5432/app\nSTRIPE_KEY=sk_live_51H8xQ2eZvKYlo2CabcdEfGhIjKl\nINTERNAL_DB_HOST=10.0.0.9\nREDIS_HOST=192.168.1.50\n")
	serve(mux, "/.git/config", "text/plain",
		"[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:acme/secret-repo.git\n")
	wpcfg := "<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', 'admin');\ndefine('DB_PASSWORD', 'hunter2');\n"
	serve(mux, "/wp-config.php.bak", "text/plain", wpcfg)
	serve(mux, "/wp-config.php.old", "text/plain", wpcfg)

	// Llave SSH privada -> ssh-key-exposed (y patrón PEM para secrets-validate).
	privKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdefFAKEKEYFORTESTINGonly==\n-----END RSA PRIVATE KEY-----\n"
	serve(mux, "/id_rsa", "text/plain", privKey)
	serve(mux, "/.ssh/id_rsa", "text/plain", privKey)

	// phpinfo -> phpinfo-exposed
	phpinfo := "<html><body><h1>phpinfo()</h1><table><tr><td>PHP Version</td><td>8.1.2</td></tr></table></body></html>"
	serve(mux, "/phpinfo.php", "text/html", phpinfo)
	serve(mux, "/info.php", "text/html", phpinfo)

	// swagger -> exposed-swagger
	serve(mux, "/swagger.json", "application/json",
		`{"swagger":"2.0","info":{"title":"API"},"paths":{"/users":{}},"components":{"schemas":{}}}`)

	// GraphQL introspection -> exposed-graphql-introspection
	serve(mux, "/graphql", "application/json",
		`{"data":{"__schema":{"types":[{"name":"User"},{"name":"Query"}]}}}`)

	// Configs de CI/CD -> exposed-cicd-config
	gha := "name: deploy\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
	serve(mux, "/.github/workflows/deploy.yml", "text/yaml", gha)
	serve(mux, "/.github/workflows/ci.yml", "text/yaml", gha)
	serve(mux, "/.gitlab-ci.yml", "text/yaml", "stages:\n  - build\nbuild:\n  image: golang:1.22\n  script:\n    - go build ./...\n")

	// Manifiestos de dependencias -> dependency-manifest (+ análisis del motor)
	serve(mux, "/composer.json", "application/json",
		`{"name":"acme/app","version":"1.0.0","require":{"monolog/monolog":"1.0.0"},"dependencies":{}}`)
	serve(mux, "/package.json", "application/json",
		`{"name":"acme-app","version":"1.0.0","dependencies":{"lodash":"4.17.4","express":"4.16.0"}}`)

	// backup SQL -> backup-files
	sql := "CREATE TABLE users (id INT);\nINSERT INTO users VALUES (1);\nSELECT * FROM users;\n"
	serve(mux, "/backup.sql", "application/sql", sql)
	serve(mux, "/db_backup.sql", "application/sql", sql)

	// listado de directorios -> directory-listing
	dirList := `<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><pre><a href="a.txt">a.txt</a></pre></body></html>`
	serve(mux, "/uploads/", "text/html", dirList)
	serve(mux, "/files/", "text/html", dirList)
	serve(mux, "/backup/", "text/html", dirList)

	// panel admin con formulario de login -> exposed-admin + default-login-page
	loginForm := `<html><body><h2>Admin Login</h2>
<form method="post" action="/admin/login">
  <input type="text" name="username" placeholder="usuario">
  <input type="password" name="password" placeholder="clave">
  <button type="submit">Entrar</button>
</form>
<!-- credenciales por defecto: admin/admin, cambiar el default password -->
</body></html>`
	serve(mux, "/admin", "text/html", loginForm)
	serve(mux, "/admin/login", "text/html", loginForm)
	serve(mux, "/wp-login.php", "text/html", loginForm)
	serve(mux, "/login", "text/html", loginForm)

	// VULNERABLE A PROPÓSITO: path traversal en /download?file= (join sin
	// sanitizar sobre un docroot simulado en memoria). El traversal viaja en el
	// QUERY porque ServeMux limpiaría ".." en el path. Fixture local para probar
	// confirm_path_traversal; no toca el filesystem real.
	fakeFS := map[string]string{
		"var/www/html/index.html": "<html>docs</html>",
		"etc/passwd":              "root:x:0:0:auditek-traversal-proof:/root:/bin/sh\n",
	}
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("file")
		if name == "" {
			http.Error(w, "file requerido", http.StatusBadRequest)
			return
		}
		body, ok := fakeFS[filepath.Join("var/www/html", name)] // SIN sanitizar — deliberado
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, body)
	})

	log.Printf("Objetivo de prueba escuchando en %s — apunta: ./auditek scan web http://localhost%s --yes", *addr, *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

// serve registra una ruta que responde 200 con el cuerpo dado.
func serve(mux *http.ServeMux, path, ctype, body string) {
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ctype)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, body)
	})
}

// verboseError simula una página de error que filtra una traza -> dispara
// verbose-error-disclosure en cualquier ruta inexistente.
func verboseError(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	fmt.Fprint(w, `<html><body><h1>Fatal error:</h1>
<pre>Traceback (most recent call last):
  File "/var/www/app/index.php", line 42, in handler
    throw new Exception("db connection failed")
Fatal error: Uncaught Exception at /var/www/app/index.php:42</pre></body></html>`)
}
