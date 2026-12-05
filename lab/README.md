# Laboratorio auditek

Lab local de vulnerabilidades para probar el agent de punta a punta: apps
reales (Juice Shop, DVWA, Redis, Mongo, Gitea…), un Apache 2.4.49 **realmente
vulnerable** a CVE-2021-41773, hosts internos simulados (SSH antiguo, Windows,
DC, mail) y un mock-llm OpenAI-compatible. **Todo escucha solo en 127.0.0.0/8.**
Nada aquí es un servicio real ni ejecuta comandos reales; la infra es in-memory.

## Requisitos

- Docker Desktop con **integración WSL activada para esta distro**
  (Settings → Resources → WSL Integration). Verificar: `docker version`.
- Go 1.26 (los binarios del lab se compilan estáticos y se montan en alpine).
- Puertos privilegiados (22/21/25/88/389/445…) los bindea Docker como root
  dentro de la VM; no hace falta sudo en WSL.

## Levantar / bajar

```bash
lab/up.sh          # compila binarios + docker compose up -d --build (core)
lab/down.sh        # baja todo
docker compose -f lab/docker-compose.yml --profile optional up -d   # + pesadas
```

Core ≈ 1 GB RAM. El perfil `optional` (vampi, elasticsearch, localstack) suma
varios GB; crapi (multi-container) queda como fase futura. vampi/crapi/DVWA
autenticado requieren POST/auth: fuera del catálogo GET-only actual del agent.

## Mapa host → servicio → detección esperada

| Host:puerto | Servicio | Detecciones |
|---|---|---|
| 127.0.0.1:8080 | testtarget (web Go) | exposiciones → `secrets-validated`; `/download` traversal; banner Apache → CVE-2021-41773 |
| 127.0.0.1:8082 | apache-vuln (httpd 2.4.49) | CVE-2021-41773 real → `traversal-confirmed` (cgi-bin `.%2e`) |
| 127.0.0.1:3000 | Juice Shop | superficie web real (web_rules) |
| 127.0.0.1:8081 | DVWA | login/expuestos (vulns autenticadas: pasar Cookie del operador en headers) |
| 127.0.0.1:6379 | Redis sin auth | `redis-unauthenticated` (tcp_rules) |
| 127.0.0.1:11211 | Memcached | `memcached-exposed` (tcp_rules) |
| 127.0.0.1:27017 | Mongo sin auth | open-port |
| 127.0.0.1:3001 | Gitea | superficie web |
| 127.0.0.1:8000 | mock-llm | endpoint `/v1` del tour (ver abajo) |
| 127.0.0.2:22 | SSH OpenSSH_7.2 | CVE-2016-10009, CVE-2018-15473, lateral-movement-surface |
| 127.0.0.3:445/3389/5985/6200 | SMB/RDP/WinRM/backdoor | lateral-movement-surface; hooks lateral-probe/vsftpd-backdoor |
| 127.0.0.4:88/389/3268/445 | "DC" | ad-domain-controller, ad-ldap-cleartext, ad-kerberos-exposed (ad_recon, gate humano) |
| 127.0.0.5:21/25 | vsFTPd 2.3.4 + SMTP | CVE-2011-2523, ftp-anonymous-login, smtp-vrfy-enabled |

Hops: el seed (127.0.0.1) no consume; cada host .2–.5 nuevo consume 1 →
`--max-hops 4` cubre el tour; con `--max-hops 2` se bloquean .4/.5 (demo del riel).

## Tours

```bash
# Supervisado (sin API key): confirmaciones y ad_recon piden gate en tu terminal
./auditek agent --goal "tour lab" --scope lab/lab.scope.yaml \
  --target http://127.0.0.1:8080 --dry-run-scenario lab \
  --max-hops 4 --max-turns 10 --delay 0 --yes --internal-yes -v

# Autónomo declarado (sin API key): confirmaciones proof-only se auto-aprueban
# con SALTO DECLARADO; ad_recon se omite (intrusivo no-proof-only)
./auditek agent --goal "tour lab" --scope lab/lab.scope.yaml \
  --target http://127.0.0.1:8080 --dry-run-scenario lab --autonomy autonomous \
  --max-hops 4 --max-turns 10 --delay 0 --yes --internal-yes -v

# Cliente LLM REAL contra el mock-llm del lab (sin API key externa)
./auditek agent --goal "tour lab" --scope lab/lab.scope.yaml \
  --target http://127.0.0.1:8080 --base-url http://127.0.0.1:8000/v1 --api-key lab \
  --autonomy autonomous --max-hops 4 --max-turns 10 --delay 0 --yes --internal-yes -v
```

El mock-llm corre el tour autónomo (declaraciones siempre; en supervisado son
opcionales). Para el tour supervisado completo con ad_recon, usa `--dry-run-scenario lab`.

Reporte: `./auditek report <scan-id> --format console` (badge CONFIRMADO) o `--export html`.

## Verificaciones rápidas

```bash
curl --path-as-is 'http://127.0.0.1:8082/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd'  # → root:x:0:0:
printf 'PING\r\n' | timeout 2 nc 127.0.0.1 6379    # → +PONG
printf 'stats\r\n' | timeout 2 nc 127.0.0.1 11211  # → STAT pid ...
timeout 2 nc 127.0.0.2 22                          # → SSH-2.0-OpenSSH_7.2
```

## Particularidades WSL + Docker Desktop (verificadas)

- **Puerto 445**: Windows lo ocupa (SMB) y Docker Desktop no puede reenviarlo
  (3389 sí funciona). Por eso `infra-windows`/`infra-dc` corren **nativos** en
  WSL: `lab/up.sh` los arranca solo si el bind es posible. Requiere una vez por
  arranque de WSL:
  ```bash
  sudo sysctl -w net.ipv4.ip_unprivileged_port_start=0
  ```
  (persistible en `/etc/sysctl.conf`). En Linux nativo sin conflicto:
  `docker compose --profile container-infra up -d`.
- **Redis**: si el host ya tiene un redis sin auth en 6379 (servicio WSL), ese
  sirve al lab; si no, `up.sh` levanta el del compose (`--profile container-redis`).
- El reenvío de direcciones ≠127.0.0.1 (127.0.0.2/.5) **sí funciona** con la
  integración WSL activa (verificado: SSH en 127.0.0.2:22).
- apache-vuln lleva cgid **desactivado** a propósito: con mod_cgi el traversal
  intenta ejecutar el archivo (500); sin cgi lo sirve estático (200), que es lo
  que demuestra `confirm_path_traversal` (read-only).

## Seguridad

- Solo loopback; ningún puerto se publica a la LAN.
- La infra es simulación in-memory: el "backdoor" 6200 responde un `id` fijo,
  no es un shell real; Redis/Memcached/Mongo son reales pero sin datos.
- El traversal de apache-vuln lee archivos del **contenedor**, no del host.
- DVWA/Juice Shop tienen vulns reales: no los expongas fuera de loopback.
