#!/usr/bin/env bash
# Levanta el laboratorio auditek (solo loopback). Requiere docker + integración
# WSL activa en esta distro (Docker Desktop → Settings → Resources → WSL Integration).
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p lab/bin
CGO_ENABLED=0 go build -o lab/bin/infra ./lab/infra
CGO_ENABLED=0 go build -o lab/bin/mock-llm ./lab/mock-llm
CGO_ENABLED=0 go build -o lab/bin/testtarget ./testtarget

docker compose -f lab/docker-compose.yml up -d --build "$@"

# infra windows/dc: Windows bloquea el reenvío del puerto 445 → nativa en WSL.
# El bind-test detecta si ya están cubiertos (container-infra) o si falta sysctl.
if python3 -c "import socket; s=socket.socket(); s.bind(('127.0.0.3',445)); s.close()" 2>/dev/null; then
  nohup lab/bin/infra -bind 127.0.0.3 -mode windows > lab/bin/infra-windows.log 2>&1 &
  nohup lab/bin/infra -bind 127.0.0.4 -mode dc > lab/bin/infra-dc.log 2>&1 &
  echo "infra windows/dc nativa: 127.0.0.3 (445/3389/5985/6200) · 127.0.0.4 (88/389/3268/445)"
else
  echo "⚠ infra windows/dc no levantada (puerto 445 ocupado o sin permiso)."
  echo "  Si es permiso: sudo sysctl -w net.ipv4.ip_unprivileged_port_start=0 y re-ejecuta lab/up.sh"
fi

# redis: si el host no tiene uno en 6379, levantar el del compose
if ! python3 -c "import socket; s=socket.socket(); s.settimeout(1); s.connect(('127.0.0.1',6379)); s.close()" 2>/dev/null; then
  docker compose -f lab/docker-compose.yml --profile container-redis up -d redis
fi

echo
echo "Lab arriba. Mapa y comandos: lab/README.md"
echo "Tour rápido: ./auditek agent --goal 'tour lab' --scope lab/lab.scope.yaml --target http://127.0.0.1:8080 --dry-run-scenario lab --max-hops 4 --max-turns 10 --delay 0 --yes --internal-yes -v"
