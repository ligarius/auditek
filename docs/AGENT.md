# auditek agent — pentesting autónomo multi-agente

Capa de agentes LLM sobre el escáner nativo de Auditek, inspirada en ARTEX:
un **planner** descompone el goal en intents, **workers** ejecutan tools reales
y proponen hallazgos **solo con evidencia**, y todo queda limitado por el
scope firmado, gates de aprobación y presupuestos duros.

> Uso exclusivo contra sistemas con autorización escrita. El scope.yaml es
> obligatorio siempre. En modo supervisado (default) las acciones intrusivas
> requieren aprobación humana interactiva. En modo autónomo declarado
> (`--autonomy autonomous`) solo las tools nativas **proof-only** se
> auto-aprueban, y únicamente con una declaración válida previa; el scope
> firmado sigue siendo el muro duro en ambos modos.

## Arquitectura

```
auditek agent (CLI)
 └── agent.Run
       ├── Planner (LLM)  → intents JSON {tool, args, target, why}
       ├── Gates          passive→auto · recon→auto (--gate-recon para pedir) · intrusive→humano
       │                  (--autonomy autonomous: proof-only declarado→auto; resto→humano)
       ├── tools.Registry validate args tipados → scope.HostOf + IsAuthorized → Run
       │     nativas: port_scan, http_request, web_rules, tcp_rules, subdomain_enum,
       │              banner_cve, osv_lookup, ad_recon, risk_score
       │     exec_tool: allowlist del operador, argv fijo ({{target}})
       ├── Worker (LLM)   → observaciones + finding_proposals citando tool_call_id
       └── Write-back     findings → ~/.auditek/auditek.db (report existente)
                          grafos/evidencia/transcripción → ~/.auditek/agent-<sesión>.db
```

Garantías:
- **Scope**: cada target se normaliza y valida contra `scope.yaml` antes de
  cualquier I/O. Assets descubiertos fuera de scope se registran pero nunca se
  despachan. Los redirects HTTP no se siguen automáticamente.
- **Evidencia**: un hallazgo solo se persiste si viene de una tool nativa, de
  un `ExternalFinding` validado, o de una propuesta del worker que cite un
  `tool_call_id` real y exitoso. Las hipótesis quedan como observaciones.
- **Anti prompt-injection**: el LLM nunca genera comandos ni argv; solo elige
  tools del catálogo con args tipados. Los outputs se envuelven como
  `<tool_output untrusted="true">` y el system prompt los trata como datos.
- **Presupuestos**: turnos, pasos de worker, tokens, tool calls, wall-time y
  saltos laterales (`--max-hops`, hosts nuevos ≠ seed). Ctrl-C persiste el
  estado parcial y los findings ya guardados.
- **Fail-closed**: sin TTY interactiva, lo intrusivo se rechaza (salvo
  proof-only con declaración válida en modo autónomo).

## Configuración del LLM

Precedencia: flags > entorno > `~/.auditek/agent.json` > defaults.

- Env: `AUDITEK_LLM_BASE_URL`, `AUDITEK_LLM_API_KEY`, `AUDITEK_LLM_MODEL`,
  `AUDITEK_LLM_WORKER_MODEL`.
- Archivo: ver `examples/agent-config.example.json` (copiar a
  `~/.auditek/agent.json`, permisos 0600). Cualquier endpoint OpenAI-compatible
  sirve (OpenAI, DeepSeek, GLM, Kimi, OpenRouter, Ollama con `/v1`, etc.).
- `send_evidence: false` → al LLM solo van metadatos de los outputs; la
  evidencia completa queda local en la DB de sesión.
- `exec_tools` → allowlist de binarios externos. El LLM solo elige `name` y
  `target`; el argv lo fija el operador con el placeholder `{{target}}`.
  Clase intrusive: aprobación humana siempre.

## Demo local sin API key (dry-run)

```bash
go build -o auditek .
go run ./testtarget -addr :8080 &        # objetivo vulnerable local
./auditek agent \
  --goal "Mapear superficie web y exposición de secretos" \
  --target http://127.0.0.1:8080 \
  --scope examples/agent-local.scope.yaml \
  --dry-run --yes --internal-yes --export html -v
./auditek report <scan-id> --format console
```

`--dry-run` simula el LLM (planner guionizado: http_request → web_rules →
done) pero ejecuta tools, scope y gates reales. Los hallazgos vienen del
motor nativo, no del mock.

## Uso real

```bash
export AUDITEK_LLM_API_KEY=sk-...
./auditek agent \
  --goal "Evaluar superficie externa y exposición de secretos" \
  --scope scope-firmado.yaml --target https://objetivo-autorizado.com \
  --gate-recon --export html -v
```

- `--gate-recon`: pide aprobación también para reconocimiento.
- Intrusive (p.ej. `exec_tool`, `port_scan` profile deep, AD en red privada):
  gate siempre. Opciones: `s` aprobar, `n` rechazar, `a` aprobar siempre ese
  tool+target, `q` abortar la sesión.
- Redes privadas: confirmación reforzada escribiendo `AUTORIZADO` (igual que
  `scan`), o `--internal-yes` bajo tu responsabilidad.

## Modo autónomo declarado (--autonomy autonomous)

```bash
./auditek agent \
  --goal "Demostrar explotabilidad y moverse lateralmente dentro del scope" \
  --scope scope-firmado.yaml --target https://objetivo-autorizado.com \
  --autonomy autonomous --max-hops 3 --export html -v
```

Rieles estructurales (no gates humanos por acción):
- **Declaración previa obligatoria**: toda acción intrusiva proof-only
  (`confirm_*`) debe llegar del planner con un `declaration` tipado
  `{origin, destination, reasoning, method, expected_impact}`. Sin declaración
  válida → rechazo fail-closed. `destination` debe coincidir con el host del
  target efectivo. La declaración es reflexión + auditoría, **no autorización**:
  el scope firmado sigue siendo el muro duro.
- **Solo proof-only nativo se auto-aprueba**: `exec_tool` y barridos profundos
  mantienen gate humano (sin TTY, fail-closed). Un worker no puede pedir
  intrusivas directamente en autónomo: el planner debe declarar el intent.
- **Presupuesto de saltos** (`--max-hops`, default 3): cada host nuevo (≠ seed)
  que se va a contactar consume un hop, aunque el tool luego falle. Agotado el
  budget, los intents a hosts nuevos se bloquean. Es un total de sesión: en
  resume se restaura lo consumido (tabla `hops`).
- **Superficie lateral**: el contexto del planner incluye una sección
  SUPERFICIE LATERAL extraída de la evidencia (puertos de gestión SSH/SMB/RDP/
  WinRM, hosts internos, subdominios, IPs privadas mencionadas en `.env`).
  Cada candidato se marca `[dentro]` o `[FUERA DE SCOPE — bloqueado]` contra el
  scope firmado; los de fuera nunca se despachan.
- **Auditoría completa**: cada declaración se persista (aceptada o no) ligada
  al tool call que la ejecutó, y se muestra en consola como SALTO DECLARADO
  antes de ejecutar. Kill switch (Ctrl-C) y confirmación inicial de
  autorización siguen activos.

La política queda persistida en la sesión (`config_json`): al reanudar se
hereda salvo `--autonomy` explícito.

## Auditoría de la sesión

```bash
sqlite3 ~/.auditek/agent-<sesión>.db 'select tool,target,status from intents;'
sqlite3 ~/.auditek/agent-<sesión>.db 'select tool,error,duration_ms from tool_calls;'
sqlite3 ~/.auditek/agent-<sesión>.db 'select decision,class,reason from approvals;'
sqlite3 ~/.auditek/agent-<sesión>.db 'select origin,destination,accepted,tool_call_id from declarations;'
sqlite3 ~/.auditek/agent-<sesión>.db 'select host,intent_id from hops;'
```

Tablas: `session`, `assets` (grafo de lo descubierto), `intents` (grafo de
exploración), `tool_calls` (evidencia cruda, cap 64 KB), `observations`,
`messages` (transcripción LLM completa), `approvals`, `finding_links`
(finding ↔ tool_call que lo respalda), `confirmations`, `declarations`
(reflexión declarada de cada salto, aceptada o no), `hops` (hosts nuevos
contactados, presupuesto de saltos).

## Reanudar una sesión (--resume)

Las sesiones persisten en `~/.auditek/agent-<id>.db`. Si una sesión quedó
`aborted` (Ctrl-C), `budget_exhausted` o `error` —o quieres extender una `done`—
puedes reanudarla reutilizando el mismo scan y toda la evidencia previa:

```bash
./auditek agent --list-sessions                 # id · status · fecha · scan · goal
./auditek agent --resume agent-XXXX --dry-run --yes --internal-yes --max-turns 4
./auditek report <scan-id> --format console     # set completo, sin duplicados
```

Semántica:
- **Presupuestos**: los persistidos son el TOTAL de la sesión; lo consumido
  (turnos, tokens, tool calls, saltos) se restaura y el remanente es
  total−consumido.
  Los flags de presupuesto que pases explícitamente **reemplazan** ese total
  (p.ej. `--max-turns 4` amplía una sesión agotada con 1 turno). `--timeout`
  es por invocación, no acumulado.
- **goal/scope/target** se derivan de la sesión; `--goal` y `--scope` son
  overrides opcionales (p.ej. scope re-firmado). `--target` se rechaza.
- El scope se **revalida** al reanudar: si la autorización fue revocada, la
  sesión no arranca (sin I/O al objetivo).
- Las aprobaciones "siempre" (`a`) NO se persisten: los gates vuelven a
  preguntar; sin TTY, fail-closed.
- Se asume **un proceso por sesión** (no hay lock); una sesión `running`
  stale (crash previo) se reanuda con un warning.
- La política de autonomía (`--autonomy`) se persiste y se hereda al reanudar
  salvo flag explícito. GateRecon, HideEvidence y exec-tools vienen de la
  invocación actual.

## Confirmación de exploits (proof-only)

El agente no solo detecta: **demuestra explotabilidad con evidencia**. Una
detección con un método de prueba disponible aparece en la sección CONFIRMABLES
del contexto del planner, que puede proponer una tool `confirm_*`. Estas son
**intrusive**: requieren aprobación humana (gate), incluso siendo read-only.

Catálogo actual:
- `confirm_secrets`: valida estáticamente que un archivo expuesto (`.env`,
  backups de wp-config, `.git/config`, clave SSH) contiene material de alto valor
  (claves live, llaves privadas, URIs con credenciales). **No autentica contra
  ningún servicio**; la evidencia se emite siempre enmascarada. Prueba la URL
  exacta detectada.
- `confirm_path_traversal`: demuestra lectura fuera del docroot (p.ej. Apache
  CVE-2021-41773/42013) leyendo `/etc/passwd` con payloads fijos. Read-only, sin
  escritura, sin seguir redirects.

Flujo: detección → CONFIRMABLES (con `finding_id` exacto) → intent `confirm_*` →
gate humano → proof → finding con rule_id confirmado (`secrets-validated`,
`traversal-confirmed`) enlazado a la detección que demuestra (tabla
`confirmations` de la DB de sesión). El reporte muestra un badge **CONFIRMADO**
(HTML verde, consola, y `status:confirmed` en SARIF) y correlate arma cadenas
como `path-secrets-detected-and-validated` o `path-traversal-detected-and-confirmed`.

Integridad: solo las tools `confirm_*` (y los caminos de operador `import` /
`--exec-hook`) pueden emitir rule_ids confirmados; un worker no puede forjar un
CONFIRMADO citando una tool de recon. Un proof negativo (sin material / sin
lectura) **no** emite finding confirmado: la herramienta declara honestamente
"no demostrado", nunca inventa impacto.

```bash
# demo dry-run: detección → confirmable → gate (aprobación en tu terminal)
./auditek agent --goal "Demostrar con evidencia la exposición de secretos" \
  --scope examples/agent-local.scope.yaml --target http://localhost:8080 --dry-run -v
```

Límites proof-only: solo GET read-only, payloads/rutas fijos en código (el LLM
solo elige `finding_id`+target), traversal limitado a `/etc/passwd` (público, sin
secretos), nada destructivo ni que requiera cleanup. SQLi/SSTI/upload/credenciales
/AD son fases posteriores. El movimiento lateral autónomo declarado ya opera
con presupuesto de saltos y superficie lateral (ver `--autonomy autonomous`),
limitado a demostraciones proof-only dentro del scope.

```bash
# demo dry-run del modo autónomo: detección → confirmable → declaración → auto-aprobación
./auditek agent --goal "Demostrar con evidencia la exposición de secretos" \
  --scope examples/agent-local.scope.yaml --target http://localhost:8080 \
  --autonomy autonomous --dry-run --yes --internal-yes -v
```

## Límites

- Sin shell genérico, fuerza bruta, movimiento lateral activo, POST/PUT/DELETE,
  fuzzing ni UDP. `http_request` solo GET/HEAD/OPTIONS.
- Cap de sondas por tool call (4096 hosts×puertos); CIDRs gigantes se rechazan
  antes de expandirse.
- Concurrencia 1 en el dispatch; sin UI web ni rotación multi-LLM (post-MVP).
- El motor web corre en modo silencioso dentro del agente (Quiet); el
  progreso clásico de `auditek scan` no cambia.