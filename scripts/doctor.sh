#!/usr/bin/env bash
# Check everything SIP Trace Analyzer needs, and say how to fix what is missing.
# Safe to run at any time: it reads, it never changes anything.
#   make doctor        (or: ./scripts/doctor.sh)
set -uo pipefail
cd "$(dirname "$0")/.."

# Settings from .env, if there is one, so the ports checked are the ports used.
if [ -f .env ]; then
    set -a
    # shellcheck disable=SC1091
    . ./.env
    set +a
fi
WEB_PORT=${SIPTRACE_WEB_PORT:-8080}
DB_PORT=${SIPTRACE_DB_PORT:-55432}

problems=0
ok()   { printf '  \033[32mok\033[0m    %s\n' "$1"; }
warn() { printf '  \033[33mnote\033[0m  %s\n' "$1"; }
fail() { printf '  \033[31mFIX\033[0m   %s\n        -> %s\n' "$1" "$2"; problems=$((problems + 1)); }

port_busy() {   # true when something on this machine already listens on the port
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

echo "SIP Trace Analyzer - checking this computer"
echo

# --- Docker ------------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
    fail "Docker is not installed" \
         "install Docker Desktop (macOS) or Docker Engine (Linux): see INSTALL.md step 1"
else
    ok "Docker installed ($(docker --version 2>/dev/null | cut -d, -f1))"
    if ! docker compose version >/dev/null 2>&1; then
        fail "Docker Compose v2 is missing ('docker compose' does not work)" \
             "install the Compose plugin; the old 'docker-compose' command is not enough"
    else
        ok "Docker Compose v2"
    fi
    info=$(docker info 2>&1)
    if echo "$info" | grep -qi "permission denied"; then
        fail "Docker is running but you are not allowed to use it" \
             "run: sudo usermod -aG docker \$USER   then log out and back in"
    elif ! docker info >/dev/null 2>&1; then
        fail "Docker is installed but not running" \
             "start Docker Desktop (macOS), or run: sudo systemctl start docker (Linux)"
    else
        ok "Docker is running"
    fi
fi

# --- Ports ---------------------------------------------------------------------
running=$(docker ps --format '{{.Names}}' 2>/dev/null || true)
for spec in "web:$WEB_PORT:siptrace-web:SIPTRACE_WEB_PORT" "db:$DB_PORT:siptrace-db:SIPTRACE_DB_PORT"; do
    IFS=: read -r name port container var <<<"$spec"
    if echo "$running" | grep -qx "$container"; then
        ok "port $port is in use by SIP Trace Analyzer itself ($name)"
    elif port_busy "$port"; then
        fail "port $port is already used by another program" \
             "set $var to a free port in .env (e.g. $var=$((port + 1))), then run: make up"
    else
        ok "port $port is free ($name)"
    fi
done

# --- Files ---------------------------------------------------------------------
if [ ! -f .env ]; then
    warn "no .env yet - make setup creates it from .env.example (that is fine)"
else
    ok ".env present"
fi
expected=$(grep -oE '^RFCS=\([^)]*\)' scripts/fetch-corpus.sh | tr -cd '0-9 \n' | wc -w | tr -d ' ')
have=$(find rfc -name 'rfc*.txt' 2>/dev/null | wc -l | tr -d ' ')
if [ "$have" -lt "$expected" ]; then
    fail "the RFC corpus is incomplete ($have of $expected files in rfc/)" \
         "run: git status rfc/   (restore deleted files with: git checkout -- rfc/)"
else
    ok "RFC corpus complete ($have files)"
fi

# --- The running service, if any -------------------------------------------------
if echo "$running" | grep -qx siptrace-api; then
    health=$(curl -fsS "http://127.0.0.1:$WEB_PORT/api/health" 2>/dev/null || true)
    if [ -n "$health" ]; then
        ok "the service answers: $health"
        echo
        echo "  Open http://localhost:$WEB_PORT"
    else
        fail "the containers run but the web UI does not answer on port $WEB_PORT" \
             "look at the last lines of: make logs"
    fi
else
    warn "SIP Trace Analyzer is not running - start it with: make up"
fi

echo
if [ "$problems" -eq 0 ]; then
    echo "Nothing to fix."
else
    echo "$problems thing(s) to fix - see FIX above."
fi
exit "$problems"
