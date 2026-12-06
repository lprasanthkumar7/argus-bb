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
  # shellcheck disable=SC1091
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
  echo "Example: $0 web-com 'SQL Injection in login' high 'The /api/login endpoint is vulnerable to SQL injection' '/api/login'"
  exit 1
fi

SEV_LOWER=$(echo "$SEVERITY" | tr '[:upper:]' '[:lower:]')

case "$SEV_LOWER" in
  critical) COLOR="16711680"  ;;  # Red
  high)     COLOR="16733184"  ;;  # Orange-Red
  medium)   COLOR="16755200"  ;;  # Orange
  low)      COLOR="43775"     ;;  # Blue
  info)     COLOR="8882564"   ;;  # Grey
  *)        COLOR="16755200"  ;;  # Default orange
esac

NOW=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Try dashboard API first (keeps everything in sync)
if curl -sf -X POST "$DASHBOARD_URL/api/findings" \
  -H "Content-Type: application/json" \
  -d "{\"programSlug\":\"$PROGRAM\",\"title\":\"$TITLE\",\"severity\":\"$SEVERITY\",\"description\":\"$DESCRIPTION\",\"endpoint\":\"$ENDPOINT\"}" \
  > /dev/null 2>&1; then
  echo "[ARGUS] Finding sent to dashboard — Discord will be notified automatically"
  exit 0
fi

# Fallback: send directly to Discord
if [ -z "$DISCORD_WEBHOOK" ]; then
  echo "[ARGUS] WARNING: DISCORD_WEBHOOK not set in .env"
  echo "[ARGUS] Set it with: echo 'DISCORD_WEBHOOK=https://discord.com/api/webhooks/...' >> .env"
  echo ""
  echo "[ARGUS] Finding summary:"
  echo "  Program:     $PROGRAM"
  echo "  Title:       $TITLE"
  echo "  Severity:    $SEVERITY"
  echo "  Endpoint:    $ENDPOINT"
  echo "  Description: $DESCRIPTION"
  exit 0
fi

PAYLOAD=$(cat <<EOF
{
  "embeds": [{
    "title": "[${SEVERITY^^}] ${TITLE}",
    "color": ${COLOR},
    "fields": [
      {"name": "Program",     "value": "${PROGRAM}",      "inline": true},
      {"name": "Severity",    "value": "${SEVERITY^^}",   "inline": true},
      {"name": "Endpoint",    "value": "${ENDPOINT}",     "inline": false},
      {"name": "Description", "value": "${DESCRIPTION}",  "inline": false}
    ],
    "footer": {"text": "ARGUS Bug Bounty Hunter"},
    "timestamp": "${NOW}"
  }]
}
EOF
)

if curl -sf -X POST "$DISCORD_WEBHOOK" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" > /dev/null; then
  echo "[ARGUS] Discord notification sent ✓"
else
  echo "[ARGUS] Discord notification failed — check your DISCORD_WEBHOOK in .env"
  exit 1
fi
