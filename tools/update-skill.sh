#!/bin/bash
# ============================================================
# AUTO-SKILL UPDATER
# Usage: bash tools/update-skill.sh [SKILL_NAME] [TECHNIQUE_DESCRIPTION] [SOURCE_URL]
#
# When you share a new disclosed report, run this to auto-update the right skill file.
# If no args provided, runs in interactive mode.
# ============================================================

SKILLS_DIR="$(dirname "$0")/../skills"
DATE=$(date +%Y-%m-%d)

# Map keywords to skill files
detect_skill() {
  local desc="${1,,}"

  if echo "$desc" | grep -qE "ssrf|server.side request|webhook|url parameter|cloud metadata|169\.254"; then
    echo "ssrf"
  elif echo "$desc" | grep -qE "pii|personal data|user export|data leak|gdpr|ccpa|user enum"; then
    echo "pii-exposure"
  elif echo "$desc" | grep -qE "idor|bola|object reference|horizontal priv|uuid|user id"; then
    echo "idor"
  elif echo "$desc" | grep -qE "xss|cross.site script|csp bypass|stored xss|reflected"; then
    echo "xss"
  elif echo "$desc" | grep -qE "auth|jwt|oauth|mfa|2fa|password reset|session|token"; then
    echo "auth-bypass"
  elif echo "$desc" | grep -qE "rce|remote code|command inject|ssti|template inject|deseri|file upload"; then
    echo "rce"
  elif echo "$desc" | grep -qE "sql|sqli|injection|union select|blind sql"; then
    echo "sqli"
  elif echo "$desc" | grep -qE "javascript|js analysis|source map|api key in js|endpoint in js"; then
    echo "js-analysis"
  elif echo "$desc" | grep -qE "api|graphql|rest|endpoint|swagger|openapi"; then
    echo "api-testing"
  elif echo "$desc" | grep -qE "xxe|xml external|dtd|file read via xml"; then
    echo "xxe"
  elif echo "$desc" | grep -qE "recon|subdomain|asset discovery|amass|subfinder"; then
    echo "recon"
  else
    echo "UNKNOWN"
  fi
}

# Interactive mode
if [ "$#" -lt 2 ]; then
  echo "=== AUTO-SKILL UPDATER (Interactive Mode) ==="
  echo ""
  echo "Paste the vulnerability description/technique:"
  read -r TECHNIQUE
  echo ""
  echo "Source URL (HackerOne/Bugcrowd report URL or 'manual'):"
  read -r SOURCE

  SKILL=$(detect_skill "$TECHNIQUE")

  if [ "$SKILL" = "UNKNOWN" ]; then
    echo ""
    echo "Available skills: ssrf, pii-exposure, idor, xss, auth-bypass, rce, sqli, js-analysis, api-testing, xxe, recon"
    echo "Which skill should this update?"
    read -r SKILL
  fi

  echo ""
  echo "Adding to: $SKILLS_DIR/$SKILL.md"
  echo "Technique: $TECHNIQUE"
  echo "Source: $SOURCE"
  echo ""

else
  SKILL="$1"
  TECHNIQUE="$2"
  SOURCE="${3:-manual}"
fi

# Validate skill exists
SKILL_FILE="$SKILLS_DIR/$SKILL.md"
if [ ! -f "$SKILL_FILE" ]; then
  echo "ERROR: Skill file not found: $SKILL_FILE"
  echo "Available skills:"
  ls "$SKILLS_DIR/"
  exit 1
fi

# Append the new technique
cat >> "$SKILL_FILE" << EOF

---

## 🆕 Community Finding — ${DATE}
**Source**: ${SOURCE}

${TECHNIQUE}

EOF

echo "✅ Updated: $SKILL_FILE"
echo "📅 Date: $DATE"
echo "🔗 Source: $SOURCE"
echo ""
echo "Run 'git add skills/$SKILL.md && git commit -m \"skill: add finding from $DATE\"' to save."
