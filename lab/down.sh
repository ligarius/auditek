#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose -f lab/docker-compose.yml --profile container-redis --profile container-infra down --remove-orphans "$@"
pkill -f "lab/bin/infra -bind" 2>/dev/null || true
