#!/bin/bash
# hunt.sh - Main hunting orchestrator for bug bounty
# Usage: bash tools/hunt.sh TARGET [PROGRAM_DIR]

set -e

TARGET="$1"
PROGRAM_DIR="${2:-programs/template}"
TIMESTAMP=$(date +%Y%m%d-%H%M%S)
OUTPUT_DIR="output/$TIMESTAMP"

if [ -z "$TARGET" ]; then
  echo "Usage: bash tools/hunt.sh target.com [programs/myprogram]"
  exit 1
fi

mkdir -p "$OUTPUT_DIR"
echo "[*] Starting hunt on $TARGET"
echo "[*] Output: $OUTPUT_DIR"

# Phase 1: Recon
echo ""
echo "=== PHASE 1: RECON ==="
bash tools/recon.sh "$TARGET" "$OUTPUT_DIR"

# Phase 2: Alive check
echo ""
echo "=== PHASE 2: ALIVE CHECK ==="
if [ -f "$OUTPUT_DIR/subdomains-all.txt" ]; then
  cat "$OUTPUT_DIR/subdomains-all.txt" | httpx -silent -o "$OUTPUT_DIR/alive.txt"
  COUNT=$(wc -l < "$OUTPUT_DIR/alive.txt")
  echo "[+] Alive hosts: $COUNT"
fi

# Phase 3: Nuclei
echo ""
echo "=== PHASE 3: NUCLEI SCAN ==="
if [ -f "$OUTPUT_DIR/alive.txt" ]; then
  nuclei -l "$OUTPUT_DIR/alive.txt" -severity critical,high,medium -o "$OUTPUT_DIR/nuclei.txt" 2>/dev/null || true
  NCOUNT=$(wc -l < "$OUTPUT_DIR/nuclei.txt" 2>/dev/null || echo 0)
  echo "[+] Nuclei findings: $NCOUNT"
fi

# Phase 4: JS Analysis
echo ""
echo "=== PHASE 4: JS ANALYSIS ==="
if [ -f "$OUTPUT_DIR/alive.txt" ]; then
  katana -list "$OUTPUT_DIR/alive.txt" -silent -d 3 -jc -o "$OUTPUT_DIR/js-urls.txt" 2>/dev/null || true
  grep "\.js" "$OUTPUT_DIR/js-urls.txt" > "$OUTPUT_DIR/js-files.txt" 2>/dev/null || true
  JSCOUNT=$(wc -l < "$OUTPUT_DIR/js-files.txt" 2>/dev/null || echo 0)
  echo "[+] JS files: $JSCOUNT"
fi

# Phase 5: Secret scanning
echo ""
echo "=== PHASE 5: SECRET SCANNING ==="
if [ -f "$OUTPUT_DIR/js-files.txt" ]; then
  grep -E "(api_key|apikey|secret|password|token|aws_)" "$OUTPUT_DIR/js-files.txt" > "$OUTPUT_DIR/secrets.txt" 2>/dev/null || true
fi

echo ""
echo "=== HUNT COMPLETE ==="
echo "Results in: $OUTPUT_DIR/"
echo ""
echo "Next: Open Claude Code and invoke /bb-methodology or /apex-hunter"