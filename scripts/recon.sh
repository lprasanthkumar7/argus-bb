#!/bin/bash
# ARGUS Automated Recon Pipeline
# Usage: ./scripts/recon.sh <target-domain> [output-dir]

set -euo pipefail

TARGET="${1:-}"
OUTPUT_DIR="${2:-output}"
THREADS="${THREADS:-50}"
RATE="${RATE:-150}"

if [[ -z "$TARGET" ]]; then
    echo "Usage: $0 <target-domain> [output-dir]"
    echo "       THREADS=100 RATE=200 $0 example.com"
    exit 1
fi

# Normalize target (remove protocol/trailing slash)
TARGET=$(echo "$TARGET" | sed 's|https\?://||' | sed 's|/.*||')
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUT="$OUTPUT_DIR/${TARGET}_${TIMESTAMP}"
mkdir -p "$OUT"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info() { echo -e "${BLUE}[*]${NC} $1"; }
log_ok()   { echo -e "${GREEN}[+]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1"; }

echo ""
echo "╔══════════════════════════════════════╗"
echo "║   ARGUS Recon Pipeline               ║"
echo "╠══════════════════════════════════════╣"
echo "║   Target: $TARGET"
echo "║   Output: $OUT"
echo "╚══════════════════════════════════════╝"
echo ""

# Phase 1: Subdomain Enumeration
echo "━━━ Phase 1: Subdomain Enumeration ━━━"

log_info "Running subfinder..."
subfinder -d "$TARGET" -silent -o "$OUT/subs-subfinder.txt" 2>/dev/null \
    && log_ok "subfinder: $(wc -l < "$OUT/subs-subfinder.txt") subdomains" \
    || log_warn "subfinder failed or not installed"

log_info "Running assetfinder..."
assetfinder --subs-only "$TARGET" 2>/dev/null | grep "$TARGET" > "$OUT/subs-assetfinder.txt" \
    && log_ok "assetfinder: $(wc -l < "$OUT/subs-assetfinder.txt") subdomains" \
    || log_warn "assetfinder failed or not installed"

# Certificate transparency
log_info "Certificate transparency (crt.sh)..."
curl -s "https://crt.sh/?q=%.${TARGET}&output=json" 2>/dev/null \
    | python3 -c "import sys,json; [print(e['name_value']) for e in json.load(sys.stdin)]" 2>/dev/null \
    | sed 's/\*\.//g' | sort -u > "$OUT/subs-crtsh.txt" \
    && log_ok "crt.sh: $(wc -l < "$OUT/subs-crtsh.txt") subdomains" \
    || log_warn "crt.sh query failed"

# Merge and deduplicate
log_info "Deduplicating..."
cat "$OUT"/subs-*.txt 2>/dev/null | grep -v "^\*" | sort -u > "$OUT/all-subdomains.txt"
TOTAL_SUBS=$(wc -l < "$OUT/all-subdomains.txt")
log_ok "Total unique subdomains: $TOTAL_SUBS"

# Phase 2: HTTP Probing
echo ""
echo "━━━ Phase 2: HTTP Probing ━━━"

log_info "Probing live hosts with httpx..."
httpx -silent \
    -l "$OUT/all-subdomains.txt" \
    -status-code -title -tech-detect \
    -threads "$THREADS" \
    -rate-limit "$RATE" \
    -o "$OUT/live-hosts.txt" 2>/dev/null \
    && log_ok "Live hosts: $(wc -l < "$OUT/live-hosts.txt")" \
    || log_warn "httpx failed or not installed"

# Extract just the URLs
grep -oP 'https?://[^\s]+' "$OUT/live-hosts.txt" 2>/dev/null | sort -u > "$OUT/live-urls.txt" || true

# Find interesting subdomains
log_info "Flagging interesting subdomains..."
grep -iE "(admin|api|dev|stage|test|internal|vpn|mail|jenkins|gitlab|jira|confluence|kibana|grafana|elastic|sonar|nexus|harbor|rancher)" \
    "$OUT/live-hosts.txt" > "$OUT/interesting-hosts.txt" 2>/dev/null || true
INTERESTING=$(wc -l < "$OUT/interesting-hosts.txt" 2>/dev/null || echo 0)
log_ok "Interesting hosts: $INTERESTING"

# Phase 3: URL Collection
echo ""
echo "━━━ Phase 3: URL Collection ━━━"

log_info "Running gau..."
gau --threads 5 "$TARGET" 2>/dev/null > "$OUT/urls-gau.txt" \
    && log_ok "gau: $(wc -l < "$OUT/urls-gau.txt") URLs" \
    || log_warn "gau failed or not installed"

log_info "Running waybackurls..."
waybackurls "$TARGET" 2>/dev/null > "$OUT/urls-wayback.txt" \
    && log_ok "waybackurls: $(wc -l < "$OUT/urls-wayback.txt") URLs" \
    || log_warn "waybackurls failed or not installed"

# Web crawling with katana
if [[ -f "$OUT/live-urls.txt" ]]; then
    log_info "Running katana crawler..."
    katana -list "$OUT/live-urls.txt" -depth 3 -silent \
        -o "$OUT/urls-katana.txt" 2>/dev/null \
        && log_ok "katana: $(wc -l < "$OUT/urls-katana.txt") URLs" \
        || log_warn "katana failed or not installed"
fi

# Merge URLs
cat "$OUT"/urls-*.txt 2>/dev/null | sort -u > "$OUT/all-urls.txt"
TOTAL_URLS=$(wc -l < "$OUT/all-urls.txt" 2>/dev/null || echo 0)
log_ok "Total unique URLs: $TOTAL_URLS"

# Phase 4: Intelligence Extraction
echo ""
echo "━━━ Phase 4: Intelligence Extraction ━━━"

log_info "Extracting interesting URL patterns..."

# URLs with parameters
grep "?" "$OUT/all-urls.txt" 2>/dev/null | sort -u > "$OUT/urls-with-params.txt"
log_ok "Parameterized URLs: $(wc -l < "$OUT/urls-with-params.txt")"

# API endpoints
grep -iE "(/api/|/v[0-9]+/|/graphql|/rest/|/ws)" "$OUT/all-urls.txt" 2>/dev/null | sort -u > "$OUT/api-endpoints.txt"
log_ok "API endpoints: $(wc -l < "$OUT/api-endpoints.txt")"

# JS files
grep -iE "\.js(\?|$)" "$OUT/all-urls.txt" 2>/dev/null | grep -v "node_modules" | sort -u > "$OUT/js-files.txt"
log_ok "JS files: $(wc -l < "$OUT/js-files.txt")"

# Potential secrets in URLs
grep -iE "(key|token|secret|password|api_key|access_token|auth)=" "$OUT/all-urls.txt" 2>/dev/null | sort -u > "$OUT/sensitive-params.txt"
log_ok "Sensitive parameter URLs: $(wc -l < "$OUT/sensitive-params.txt")"

# Dynamic pages
grep -iE "\.(php|asp|aspx|jsp|do|action|cgi)" "$OUT/all-urls.txt" 2>/dev/null | sort -u > "$OUT/dynamic-pages.txt"
log_ok "Dynamic pages: $(wc -l < "$OUT/dynamic-pages.txt")"

# Phase 5: Quick vulnerability scan
echo ""
echo "━━━ Phase 5: Nuclei Quick Scan ━━━"

if command -v nuclei &>/dev/null && [[ -f "$OUT/live-urls.txt" ]]; then
    log_info "Running nuclei (critical/high templates)..."
    nuclei -l "$OUT/live-urls.txt" \
        -severity critical,high \
        -silent \
        -o "$OUT/nuclei-findings.txt" 2>/dev/null \
        && log_ok "Nuclei done: $(wc -l < "$OUT/nuclei-findings.txt" 2>/dev/null || echo 0) findings" \
        || log_warn "nuclei scan failed"
else
    log_warn "Skipping nuclei (not installed or no live hosts)"
fi

# Final Summary
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  ARGUS RECON COMPLETE: $TARGET"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Subdomains:  $TOTAL_SUBS"
echo "  Live hosts:  $(wc -l < "$OUT/live-hosts.txt" 2>/dev/null || echo 0)"
echo "  Total URLs:  $TOTAL_URLS"
echo "  With params: $(wc -l < "$OUT/urls-with-params.txt" 2>/dev/null || echo 0)"
echo "  API paths:   $(wc -l < "$OUT/api-endpoints.txt" 2>/dev/null || echo 0)"
echo "  JS files:    $(wc -l < "$OUT/js-files.txt" 2>/dev/null || echo 0)"
echo "  Interesting: $INTERESTING"
echo ""
echo "  Output: $OUT"
echo ""

if [[ "$(wc -l < "$OUT/interesting-hosts.txt" 2>/dev/null || echo 0)" -gt 0 ]]; then
    echo "  PRIORITY TARGETS:"
    head -5 "$OUT/interesting-hosts.txt" | while read -r line; do
        echo "  → $line"
    done
fi

echo ""
echo "Next steps:"
echo "  /hunt [interesting host]   → Start testing"
echo "  /surface [target]          → Map attack surface"
