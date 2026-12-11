#!/usr/bin/env bash
# Bring up the full stack (proxy + PostgreSQL + a real upstream MCP server) and run the
# end-to-end checks against it. Needs Docker and a Python with: mcp>=2, asyncpg, httpx
# (pip install -e ".[e2e]").
#
#   tests/e2e/run.sh           # leave the stack running afterwards
#   tests/e2e/run.sh --down    # tear it down (including the database volume) afterwards
set -euo pipefail

cd "$(dirname "$0")/../.."
PYTHON="${PYTHON:-python3}"
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.e2e.yml)

"${COMPOSE[@]}" up --build -d --wait

status=0
"$PYTHON" tests/e2e/run_e2e.py \
  --proxy-url "http://localhost:8080" \
  --database-url "postgresql://${POSTGRES_USER:-toolwarden}:${POSTGRES_PASSWORD:-toolwarden_secret_pass}@localhost:5432/${POSTGRES_DB:-toolwarden}" \
  --admin-key "${ADMIN_API_KEY:-change_me_in_production}" || status=$?

echo "image size: $(docker image inspect "$("${COMPOSE[@]}" images -q mcp-proxy | head -1)" --format '{{.Size}}' | awk '{printf "%.0f MB\n", $1/1000000}')"
echo "proxy user: $("${COMPOSE[@]}" exec -T mcp-proxy id -un)"

if [[ "${1:-}" == "--down" ]]; then
  "${COMPOSE[@]}" down -v
fi
exit "$status"
