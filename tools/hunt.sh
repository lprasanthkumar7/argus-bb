#!/bin/bash
# ============================================================
# Claude Bug Bounty System — Hunt Launcher
# Usage: bash hunt.sh PROGRAMNAME TARGET.COM
# Example: bash hunt.sh shopify shopify.com
# ============================================================

set -e
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
section() { echo -e "\n${BLUE}[*] $1${NC}"; }

PROGRAM="${1:-}"
TARGET="${2:-}"
BBROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [[ -z "$PROGRAM" || -z "$TARGET" ]]; then
  echo "Usage: bash hunt.sh PROGRAMNAME TARGET.COM"
  echo "Example: bash hunt.sh shopify shopify.com"
  exit 1
fi

# ---- Setup Program Directory ----
PROGRAM_DIR="$BBROOT/programs/$PROGRAM"
OUTPUT_DIR="$PROGRAM_DIR/output/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTPUT_DIR"

if [ ! -f "$PROGRAM_DIR/claude.md" ]; then
  info "New program! Setting up from template..."
  cp -r "$BBROOT/programs/template/." "$PROGRAM_DIR/"
  # Update program name in files
  sed -i "s/\[PROGRAM NAME\]/$PROGRAM/g" "$PROGRAM_DIR/claude.md" 2>/dev/null || true
  sed -i "s/\[PROGRAM NAME\]/$PROGRAM/g" "$PROGRAM_DIR/memory.md" 2>/dev/null || true
  info "Program directory created: $PROGRAM_DIR"
  warn "IMPORTANT: Edit $PROGRAM_DIR/scope.md to define in-scope targets!"
fi

# ---- Wordlist Paths ----
SECLISTS="$HOME/wordlists/SecLists"
DNS_WL="$SECLISTS/Discovery/DNS/subdomains-top1million-20000.txt"
DIR_WL="$SECLISTS/Discovery/Web-Content/raft-large-words.txt"
API_WL="$SECLISTS/Discovery/Web-Content/api/api-endpoints.txt"
PARAMS_WL="$SECLISTS/Discovery/Web-Content/burp-parameter-names.txt"

echo ""
echo -e "${YELLOW}╔══════════════════════════════════════════╗${NC}"
echo -e "${YELLOW}║   Claude Bug Bounty System — Hunt Mode   ║${NC}"
echo -e "${YELLOW}╚══════════════════════════════════════════╝${NC}"
echo -e "  Program : ${GREEN}$PROGRAM${NC}"
echo -e "  Target  : ${GREEN}$TARGET${NC}"
echo -e "  Output  : ${GREEN}$OUTPUT_DIR${NC}"
echo -e "  Started : $(date)"
echo ""

# ============================================================
# PHASE 1: SUBDOMAIN ENUMERATION
# ============================================================
section "PHASE 1: Subdomain Enumeration"

info "Running subfinder..."
subfinder -d "$TARGET" -all -recursive -silent -o "$OUTPUT_DIR/subfinder.txt" 2>/dev/null || warn "subfinder failed"

info "Running assetfinder..."
assetfinder --subs-only "$TARGET" > "$OUTPUT_DIR/assetfinder.txt" 2>/dev/null || warn "assetfinder failed"

info "Fetching from crt.sh..."
curl -s "https://crt.sh/?q=%25.$TARGET&output=json" 2>/dev/null | \
  python3 -c "import sys,json; [print(x['name_value']) for x in json.load(sys.stdin)]" 2>/dev/null | \
  sed 's/\*\.//g' | sort -u > "$OUTPUT_DIR/crtsh.txt" || warn "crt.sh failed"

# Merge all subdomains
cat "$OUTPUT_DIR/subfinder.txt" "$OUTPUT_DIR/assetfinder.txt" "$OUTPUT_DIR/crtsh.txt" 2>/dev/null | \
  sort -u > "$OUTPUT_DIR/all_subdomains.txt"

SUBDOMAIN_COUNT=$(wc -l < "$OUTPUT_DIR/all_subdomains.txt")
info "Total unique subdomains found: $SUBDOMAIN_COUNT"

# ============================================================
# PHASE 2: LIVE HOST DETECTION
# ============================================================
section "PHASE 2: Live Host Detection"

info "Probing live hosts with httpx..."
httpx -l "$OUTPUT_DIR/all_subdomains.txt" \
  -title -tech-detect -status-code -content-length \
  -follow-redirects -silent \
  -o "$OUTPUT_DIR/live_hosts.txt" \
  -json -o "$OUTPUT_DIR/live_hosts.json" 2>/dev/null || warn "httpx failed"

# Extract clean URLs
grep -oE "https?://[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}" "$OUTPUT_DIR/live_hosts.txt" 2>/dev/null | \
  sort -u > "$OUTPUT_DIR/live_urls.txt" || true

LIVE_COUNT=$(wc -l < "$OUTPUT_DIR/live_urls.txt" 2>/dev/null || echo 0)
info "Live hosts: $LIVE_COUNT"

# Add main target if not found
echo "https://$TARGET" >> "$OUTPUT_DIR/live_urls.txt"

# ============================================================
# PHASE 3: URL COLLECTION
# ============================================================
section "PHASE 3: URL Collection (Wayback + Crawl)"

info "Fetching wayback URLs..."
waybackurls "$TARGET" 2>/dev/null | sort -u > "$OUTPUT_DIR/wayback.txt" || warn "waybackurls failed"

info "Running gau..."
gau "$TARGET" --o "$OUTPUT_DIR/gau.txt" 2>/dev/null || warn "gau failed"

info "Crawling with katana..."
katana -list "$OUTPUT_DIR/live_urls.txt" -d 3 -jc -silent \
  -o "$OUTPUT_DIR/katana.txt" 2>/dev/null || warn "katana failed"

# Merge all URLs
cat "$OUTPUT_DIR/wayback.txt" "$OUTPUT_DIR/gau.txt" "$OUTPUT_DIR/katana.txt" 2>/dev/null | \
  sort -u > "$OUTPUT_DIR/all_urls.txt"

URL_COUNT=$(wc -l < "$OUTPUT_DIR/all_urls.txt" 2>/dev/null || echo 0)
info "Total URLs collected: $URL_COUNT"

# ============================================================
# PHASE 4: JS ANALYSIS
# ============================================================
section "PHASE 4: JavaScript Analysis"

mkdir -p "$OUTPUT_DIR/js_files"

info "Extracting JS URLs..."
grep -E "\.js(\?|$)" "$OUTPUT_DIR/all_urls.txt" 2>/dev/null | sort -u > "$OUTPUT_DIR/js_urls.txt" || true
JS_COUNT=$(wc -l < "$OUTPUT_DIR/js_urls.txt" 2>/dev/null || echo 0)
info "JS files found: $JS_COUNT"

info "Downloading JS files..."
wget -P "$OUTPUT_DIR/js_files" -i "$OUTPUT_DIR/js_urls.txt" \
  --quiet --timeout=10 --tries=2 2>/dev/null || warn "Some JS downloads failed"

info "Extracting endpoints from JS..."
find "$OUTPUT_DIR/js_files" -name "*.js" 2>/dev/null | xargs -I{} \
  grep -oE "['\"]\/[a-zA-Z0-9_/?=&#.+-]{3,}['\"]" {} 2>/dev/null | \
  sed "s/['\"]//g" | sort -u > "$OUTPUT_DIR/js_endpoints.txt" || true

info "Scanning for secrets..."
trufflehog filesystem "$OUTPUT_DIR/js_files/" --only-verified --json > "$OUTPUT_DIR/secrets.json" 2>/dev/null || \
  grep -rniE "api[_-]?key|secret|password|token|bearer|aws|stripe|github" \
    "$OUTPUT_DIR/js_files/" 2>/dev/null > "$OUTPUT_DIR/potential_secrets.txt" || warn "Secret scan failed"

# ============================================================
# PHASE 5: NUCLEI SCANNING
# ============================================================
section "PHASE 5: Nuclei Vulnerability Scanning"

info "Running Nuclei (critical + high)..."
nuclei -l "$OUTPUT_DIR/live_urls.txt" \
  -t cves/ -t exposures/ -t misconfigurations/ -t vulnerabilities/ \
  -severity high,critical \
  -silent \
  -o "$OUTPUT_DIR/nuclei_findings.txt" \
  -stats 2>/dev/null || warn "nuclei failed"

NUCLEI_COUNT=$(wc -l < "$OUTPUT_DIR/nuclei_findings.txt" 2>/dev/null || echo 0)
info "Nuclei findings: $NUCLEI_COUNT"

# ============================================================
# PHASE 6: DIRECTORY / ENDPOINT FUZZING
# ============================================================
section "PHASE 6: Directory & API Endpoint Fuzzing"

if [ -f "$DIR_WL" ]; then
  info "Fuzzing main target..."
  ffuf -u "https://$TARGET/FUZZ" \
    -w "$DIR_WL" \
    -mc 200,201,204,301,302,400,403,405,500 \
    -o "$OUTPUT_DIR/ffuf_dirs.json" \
    -of json -s 2>/dev/null || warn "ffuf failed"
fi

if [ -f "$API_WL" ]; then
  info "Fuzzing API endpoints..."
  ffuf -u "https://$TARGET/api/FUZZ" \
    -w "$API_WL" \
    -mc 200,201,204,400,401,403,500 \
    -o "$OUTPUT_DIR/ffuf_api.json" \
    -of json -s 2>/dev/null || warn "API ffuf failed"
fi

# ============================================================
# PHASE 7: PARAMETER ANALYSIS
# ============================================================
section "PHASE 7: Parameter Analysis"

info "Finding interesting parameters..."
grep -E "[?&](id|user|uid|account|invoice|order|ticket|report|file|path|dir|document|page|item|product)=" \
  "$OUTPUT_DIR/all_urls.txt" 2>/dev/null | sort -u > "$OUTPUT_DIR/idor_candidates.txt" || true

grep -E "[?&](redirect|url|next|return|goto|dest|destination|redir|r|u)=" \
  "$OUTPUT_DIR/all_urls.txt" 2>/dev/null | sort -u > "$OUTPUT_DIR/redirect_candidates.txt" || true

grep -E "[?&](file|path|template|include|load|read|view|page|dir|show|fetch)=" \
  "$OUTPUT_DIR/all_urls.txt" 2>/dev/null | sort -u > "$OUTPUT_DIR/lfi_ssrf_candidates.txt" || true

# ============================================================
# SUMMARY
# ============================================================
section "HUNT COMPLETE — Summary"

echo ""
echo -e "${GREEN}╔══════════════════════════════╗${NC}"
echo -e "${GREEN}║         HUNT RESULTS         ║${NC}"
echo -e "${GREEN}╚══════════════════════════════╝${NC}"
echo -e "  Subdomains     : $(wc -l < "$OUTPUT_DIR/all_subdomains.txt" 2>/dev/null || echo 0)"
echo -e "  Live Hosts     : $(wc -l < "$OUTPUT_DIR/live_urls.txt" 2>/dev/null || echo 0)"
echo -e "  URLs Collected : $(wc -l < "$OUTPUT_DIR/all_urls.txt" 2>/dev/null || echo 0)"
echo -e "  JS Files       : $(wc -l < "$OUTPUT_DIR/js_urls.txt" 2>/dev/null || echo 0)"
echo -e "  Nuclei Hits    : $(wc -l < "$OUTPUT_DIR/nuclei_findings.txt" 2>/dev/null || echo 0)"
echo -e "  IDOR Candidates: $(wc -l < "$OUTPUT_DIR/idor_candidates.txt" 2>/dev/null || echo 0)"
echo -e "  SSRF Candidates: $(wc -l < "$OUTPUT_DIR/lfi_ssrf_candidates.txt" 2>/dev/null || echo 0)"
echo ""
echo -e "  Output dir: ${YELLOW}$OUTPUT_DIR${NC}"
echo ""
echo -e "${YELLOW}Next Steps:${NC}"
echo "  1. Review nuclei_findings.txt first"
echo "  2. Check secrets.json / potential_secrets.txt"
echo "  3. Manually test idor_candidates.txt endpoints"
echo "  4. Test lfi_ssrf_candidates.txt for SSRF"
echo "  5. Open claude.md in this program's directory and start hunting with Claude"
echo ""

# Update memory.md with session log
echo "" >> "$PROGRAM_DIR/memory.md"
echo "| $(date +%Y-%m-%d) | Automated recon run | Subs:$(wc -l < "$OUTPUT_DIR/all_subdomains.txt"), Live:$LIVE_COUNT, URLs:$URL_COUNT, Nuclei:$NUCLEI_COUNT |" >> "$PROGRAM_DIR/memory.md"

info "Session logged to memory.md"
info "Now open Claude Code in $PROGRAM_DIR and start hunting! 🎯"
