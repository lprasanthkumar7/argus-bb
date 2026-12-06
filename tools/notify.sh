#!/usr/bin/env bash
# ARGUS — Discord Notifier
# Usage: bash tools/notify.sh <program-slug> <title> <severity> <description> [endpoint]
#
# Requires DISCORD_WEBHOOK to be set in .env or environment:
#   export DISCORD_WEBHOOK=https://discord.com/api/webhooks/YOUR_WEBHOOK_HERE

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"

# Load .env if present
if [ -f "$REPO_ROOT/.env" ]; then
  set -a
  source "$REPO_ROOT/.env"
  set +a
fi

DISCORD_WEBHOOK="${DISCORD_WEBHOOK:-}"
DASHBOARD_URL="${DASHBOARD_URL:-http://localhost:3000}"

PROGRAM="${1:-}"
TITLE="${2:-Bug Found}"
SEVERITY="${3:-medium}"
DESCRIPTION="${4:-No description provided}"
ENDPOINT="${5:-N/A}"

if [ -z "$PROGRAM" ]; then
  echo "Usage: $0 <program-slug> <title> <severity> <description> [endpoint]"
  exit 1
fi

SEV_LOWER=$(echo "$SEVERITY" | tr '[:upper:]' '[:lower:]')

case "$SEV_LOWER" in
  critical) COLOR="16711680" ;;
  high)     COLOR="16733184" ;;
  medium)   COLOR="16755200" ;;
  low)      COLOR="43775"    ;;
  info)     COLOR="8882564"  ;;
  *)        COLOR="16755200" ;;
esac

NOW=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Try dashboard API first
if curl -sf -X POST "$DASHBOARD_URL/api/findings" \
  -H "Content-Type: application/json" \
  -d "{"programSlug":"$PROGRAM","title":"$TITLE","severity":"$SEVERITY","description":"$DESCRIPTION","endpoint":"$ENDPOINT"}" \
  > /dev/null 2>&1; then
  echo "[ARGUS] Finding sent to dashboard"
  exit 0
fi

# Fallback: direct Discord
if [ -z "$DISCORD_WEBHOOK" ]; then
  echo "[ARGUS] WARNING: DISCORD_WEBHOOK not set in .env"
  echo "  Program: $PROGRAM | Title: $TITLE | Severity: $SEVERITY"
  exit 0
fi

curl -sf -X POST "$DISCORD_WEBHOOK" \
  -H "Content-Type: application/json" \
  -d "{"embeds":[{"title":"[${SEVERITY^^}] ${TITLE}","color":${COLOR},"fields":[{"name":"Program","value":"${PROGRAM}","inline":true},{"name":"Severity","value":"${SEVERITY^^}","inline":true},{"name":"Endpoint","value":"${ENDPOINT}","inline":false},{"name":"Description","value":"${DESCRIPTION}","inline":false}],"footer":{"text":"ARGUS Bug Bounty Hunter"},"timestamp":"${NOW}"}]}" \
  && echo "[ARGUS] Discord notification sent" \
  || echo "[ARGUS] Discord failed — check DISCORD_WEBHOOK in .env"