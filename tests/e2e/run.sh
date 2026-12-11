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

# The base compose file limits the proxy to 4 CPUs; a smaller Docker VM rejects that.
ncpu="$(docker info --format '{{.NCPU}}')"
export E2E_PROXY_CPUS="${E2E_PROXY_CPUS:-$(( ncpu < 4 ? ncpu : 4 )).0}"

"${COMPOSE[@]}" up --build -d --wait

status=0
"$PYTHON" tests/e2e/run_e2e.py \
  --proxy-url "http://localhost:8080" \
  --database-url "postgresql://${POSTGRES_USER:-toolwarden}:${POSTGRES_PASSWORD:-toolwarden_secret_pass}@localhost:5432/${POSTGRES_DB:-toolwarden}" \
  --admin-key "${ADMIN_API_KEY:-change_me_in_production}" || status=$?

# Unpacked root filesystem size. `docker image inspect .Size` and `docker images` are not
# comparable across image stores (compressed size, or compressed + unpacked), so measure it.
echo "image size (unpacked rootfs): $(docker export "$("${COMPOSE[@]}" ps -q mcp-proxy)" | wc -c | awk '{printf "%.0f MB\n", $1/1000000}')"
echo "proxy user: $("${COMPOSE[@]}" exec -T mcp-proxy id -un)"

if [[ "${1:-}" == "--down" ]]; then
  "${COMPOSE[@]}" down -v
fi
exit "$status"
