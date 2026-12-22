#!/usr/bin/env bash
# ================================================================
# Jagantara AI — Local Development Helper Script (run.sh)
# ================================================================
# Usage:
#   ./run.sh dev           — start Flask dev server on http://localhost:3000
#   ./run.sh prod          — start Gunicorn production server on port 8080
#   ./run.sh scan          — run one-off OSINT scan via scheduler (uses env TARGET_URL)
#   ./run.sh ddns          — run legacy DDNS blocker once (dry-run)
#   ./run.sh dns-dev       — start Jagantara Autonomous DNS Guard on port 5353 (no root)
#   ./run.sh dns-prod      — start Jagantara Autonomous DNS Guard on port 53 (LAN DNS)
#   ./run.sh test          — run unit tests
# ================================================================

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_BIN="${PROJECT_DIR}/.venv/Scripts/activate"
VENV_LINUX="${PROJECT_DIR}/.venv/bin/activate"

# Activate venv if available
if [ -f "$VENV_BIN" ]; then
    source "$VENV_BIN"
elif [ -f "$VENV_LINUX" ]; then
    source "$VENV_LINUX"
fi

export FLASK_APP=app
export PORT="${PORT:-3000}"
export FLASK_DEBUG="${FLASK_DEBUG:-true}"

cmd="${1:-dev}"

case "$cmd" in
  dev)
    echo "🚀 Starting Jagantara AI (dev mode) on http://localhost:${PORT}"
    python app.py
    ;;
  prod)
    echo "🚀 Starting Jagantara AI (production/Gunicorn) on port ${PORT:-8080}"
    exec gunicorn --bind 0.0.0.0:"${PORT:-8080}" --workers 2 --threads 4 --timeout 120 --access-logfile - --error-logfile - app:app
    ;;
  scan)
    echo "🔍 Running one-off OSINT scan ..."
    export TARGET_URL="${TARGET_URL:-}"
    python -m scheduler.run
    ;;
  ddns)
    echo "🛡️  Running DDNS blocker (dry-run) ..."
    export DDNS_DOMAIN="${DDNS_DOMAIN:-example-slot.xyz}"
    python ddns_blocker.py --domain "$DDNS_DOMAIN" --dry-run
    ;;
  ddns-live)
    echo "🛡️  Running DDNS blocker (LIVE - will modify iptables) ..."
    export DDNS_DOMAIN="${DDNS_DOMAIN:-example-slot.xyz}"
    python ddns_blocker.py --domain "$DDNS_DOMAIN"
    ;;
  dns-dev)
    echo "🛡️  Starting Jagantara Autonomous DNS Guard (dev, port 5353) ..."
    python -m dns_guard.service --host 127.0.0.1 --port 5353
    ;;
  dns-prod)
    echo "🛡️  Starting Jagantara Autonomous DNS Guard (production, port 53) ..."
    python -m dns_guard.service --host "${DNS_GUARD_HOST:-0.0.0.0}" --port "${DNS_GUARD_PORT:-53}"
    ;;
  test)
    echo "🧪 Running unit tests ..."
    python -m pytest tests/ -v || python run_tests.py
    ;;
  *)
    echo "Usage: $0 {dev|prod|scan|ddns|ddns-live|dns-dev|dns-prod|test}"
    exit 1
    ;;
esac