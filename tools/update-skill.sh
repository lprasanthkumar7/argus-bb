#!/bin/bash
# update-skill.sh - Add new technique to a skill file
# Usage: bash tools/update-skill.sh SKILL TECHNIQUE SOURCE_URL
# Interactive: bash tools/update-skill.sh

SKILL_DIR="skills"
SKILLS="ssrf pii-exposure idor xss auth-bypass rce sqli js-analysis api-testing xxe recon"

if [ "$#" -eq 0 ]; then
  echo "=== Skill Updater (Interactive) ==="
  echo "Available skills: $SKILLS"
  read -p "Skill name: " SKILL
  read -p "Technique name: " TECHNIQUE
  read -p "Source URL: " SOURCE_URL
  read -p "Description: " DESCRIPTION
  read -p "Payload/PoC: " PAYLOAD
  read -p "Impact: " IMPACT
else
  SKILL="$1"
  TECHNIQUE="$2"
  SOURCE_URL="${3:-}"
  DESCRIPTION="${4:-}"
  PAYLOAD="${5:-}"
  IMPACT="${6:-}"
fi

SKILL_FILE="$SKILL_DIR/$SKILL.md"

if [ ! -f "$SKILL_FILE" ]; then
  echo "[-] Not found: $SKILL_FILE"
  exit 1
fi

DATE=$(date +%Y-%m-%d)

printf "\n---\n## [%s] %s\n\n**Source**: %s\n**Description**: %s\n\n**Payload**: %s\n\n**Impact**: %s\n" \
  "$DATE" "$TECHNIQUE" "$SOURCE_URL" "$DESCRIPTION" "$PAYLOAD" "$IMPACT" >> "$SKILL_FILE"

echo "[+] Added $TECHNIQUE to $SKILL_FILE"
echo "Commit: git add $SKILL_FILE && git commit -m 'skill: add $TECHNIQUE to $SKILL'"