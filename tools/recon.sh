#!/bin/bash
# ============================================================
# Claude Bug Bounty System — Full Recon Script
# Usage: bash recon.sh TARGET.COM [OUTPUT_DIR]
# Example: bash recon.sh shopify.com ./output/shopify
# ============================================================

set -e
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; CYAN='\033[0;36m'; NC='\033[0m'
info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[-]${NC} $1"; }
section() { echo -e "\n${BLUE}════════════════════════════════════════${NC}"; echo -e "${CYAN}  $1${NC}"; echo -e "${BLUE}════════════════════════════════════════${NC}"; }

TARGET="${1:-}"
OUTPUT="${2:-./recon_$(date +%Y%m%d_%H%M%S)}"
BBROOT="$(cd "$(dirname "$0")/.." && pwd)"
SECLISTS="$HOME/wordlists/SecLists"

if [[ -z "$TARGET" ]]; then
  echo "Usage: bash recon.sh TARGET.COM [OUTPUT_DIR]"
  exit 1
fi

mkdir -p "$OUTPUT"/{subdomains,live,urls,js,secrets,vulns,params,dirs,cloud,github}
LOG="$OUTPUT/recon.log"
exec > >(tee -a "$LOG") 2>&1

echo ""
echo -e "${YELLOW}╔═══════════════════════════════════════════╗${NC}"
echo -e "${YELLOW}║   Claude Bug Bounty — Full Recon Mode     ║${NC}"
echo -e "${YELLOW}╚═══════════════════════════════════════════╝${NC}"
echo -e "  Target : ${GREEN}$TARGET${NC}"
echo -e "  Output : ${GREEN}$OUTPUT${NC}"
echo -e "  Time   : $(date)"
echo ""

# ============================================================
# PHASE 1: SUBDOMAIN ENUMERATION
# ============================================================
section "Phase 1: Subdomain Enumeration"

# subfinder
if command -v subfinder &>/dev/null; then
  info "subfinder..."
  subfinder -d "$TARGET" -all -recursive -silent -o "$OUTPUT/subdomains/subfinder.txt" 2>/dev/null
  info "subfinder: $(wc -l < "$OUTPUT/subdomains/subfinder.txt") results"
else warn "subfinder not installed"; fi

# assetfinder
if command -v assetfinder &>/dev/null; then
  info "assetfinder..."
  assetfinder --subs-only "$TARGET" > "$OUTPUT/subdomains/assetfinder.txt" 2>/dev/null
  info "assetfinder: $(wc -l < "$OUTPUT/subdomains/assetfinder.txt") results"
else warn "assetfinder not installed"; fi

# crt.sh
info "crt.sh certificate transparency..."
curl -s "https://crt.sh/?q=%25.$TARGET&output=json" 2>/dev/null | \
  python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    names = set()
    for entry in data:
        for name in entry.get('name_value','').split('\n'):
            name = name.strip().lstrip('*.')
            if name and '.' in name:
                names.add(name)
    print('\n'.join(sorted(names)))
except: pass
" > "$OUTPUT/subdomains/crtsh.txt" 2>/dev/null || warn "crt.sh failed"
info "crt.sh: $(wc -l < "$OUTPUT/subdomains/crtsh.txt") results"

# amass (passive only, may be slow)
if command -v amass &>/dev/null; then
  info "amass (passive, timeout 3min)..."
  timeout 180 amass enum -passive -d "$TARGET" -o "$OUTPUT/subdomains/amass.txt" 2>/dev/null || warn "amass timed out"
fi

# Merge and deduplicate
cat "$OUTPUT/subdomains/"*.txt 2>/dev/null | sort -u > "$OUTPUT/subdomains/all.txt"
TOTAL_SUBS=$(wc -l < "$OUTPUT/subdomains/all.txt")
info "Total unique subdomains: $TOTAL_SUBS"

# DNS resolution
if command -v dnsx &>/dev/null; then
  info "Resolving with dnsx..."
  dnsx -l "$OUTPUT/subdomains/all.txt" -silent -o "$OUTPUT/subdomains/resolved.txt" 2>/dev/null
  info "Resolved: $(wc -l < "$OUTPUT/subdomains/resolved.txt")"
  cp "$OUTPUT/subdomains/resolved.txt" "$OUTPUT/subdomains/all.txt"
fi

# ============================================================
# PHASE 2: LIVE HOST DETECTION
# ============================================================
section "Phase 2: Live Host Detection"

if command -v httpx &>/dev/null; then
  info "Probing with httpx (full detection)..."
  httpx \
    -l "$OUTPUT/subdomains/all.txt" \
    -title \
    -tech-detect \
    -status-code \
    -content-length \
    -follow-redirects \
    -silent \
    -threads 50 \
    -o "$OUTPUT/live/hosts.txt" \
    -json -o "$OUTPUT/live/hosts.json" 2>/dev/null

  # Extract clean URLs
  httpx -l "$OUTPUT/subdomains/all.txt" -silent -o "$OUTPUT/live/urls.txt" 2>/dev/null

  LIVE=$(wc -l < "$OUTPUT/live/urls.txt" 2>/dev/null || echo 0)
  info "Live hosts: $LIVE"

  # Port scan interesting ports
  if command -v naabu &>/dev/null; then
    info "Port scan with naabu (top ports)..."
    naabu -l "$OUTPUT/subdomains/all.txt" \
      -top-ports 1000 \
      -silent \
      -o "$OUTPUT/live/ports.txt" 2>/dev/null || warn "naabu failed"
    info "Open ports found: $(wc -l < "$OUTPUT/live/ports.txt" 2>/dev/null || echo 0)"
  fi
else
  warn "httpx not installed — generating URL list from subdomains"
  while read -r sub; do
    echo "https://$sub"
    echo "http://$sub"
  done < "$OUTPUT/subdomains/all.txt" > "$OUTPUT/live/urls.txt"
fi

# Always include main target
echo "https://$TARGET" >> "$OUTPUT/live/urls.txt"
echo "http://$TARGET" >> "$OUTPUT/live/urls.txt"
sort -u "$OUTPUT/live/urls.txt" -o "$OUTPUT/live/urls.txt"

# ============================================================
# PHASE 3: URL DISCOVERY
# ============================================================
section "Phase 3: URL Discovery"

# Wayback Machine
if command -v waybackurls &>/dev/null; then
  info "Fetching from Wayback Machine..."
  waybackurls "$TARGET" 2>/dev/null | sort -u > "$OUTPUT/urls/wayback.txt"
  info "Wayback URLs: $(wc -l < "$OUTPUT/urls/wayback.txt")"
fi

# gau
if command -v gau &>/dev/null; then
  info "Fetching with gau..."
  gau "$TARGET" --o "$OUTPUT/urls/gau.txt" 2>/dev/null
  info "gau URLs: $(wc -l < "$OUTPUT/urls/gau.txt" 2>/dev/null || echo 0)"
fi

# katana crawler
if command -v katana &>/dev/null; then
  info "Crawling with katana..."
  katana -list "$OUTPUT/live/urls.txt" \
    -d 3 \
    -jc \
    -kf all \
    -silent \
    -o "$OUTPUT/urls/katana.txt" 2>/dev/null || warn "katana failed"
  info "katana URLs: $(wc -l < "$OUTPUT/urls/katana.txt" 2>/dev/null || echo 0)"
fi

# Merge all URLs
cat "$OUTPUT/urls/"*.txt 2>/dev/null | sort -u > "$OUTPUT/urls/all.txt"
info "Total unique URLs: $(wc -l < "$OUTPUT/urls/all.txt")"

# ============================================================
# PHASE 4: PARAMETER EXTRACTION
# ============================================================
section "Phase 4: Parameter & Endpoint Extraction"

# IDOR candidates
grep -E "[?&](id|user_id|uid|account_id|invoice_id|order_id|ticket_id|report_id|customer_id|user|account|invoice|order|ticket|report)=" \
  "$OUTPUT/urls/all.txt" 2>/dev/null | sort -u > "$OUTPUT/params/idor_candidates.txt"
info "IDOR candidates: $(wc -l < "$OUTPUT/params/idor_candidates.txt")"

# SSRF / LFI candidates
grep -E "[?&](url|redirect|dest|destination|next|return|goto|r|u|link|src|source|path|file|template|include|load|fetch|webhook|callback|endpoint|proxy|remote|uri|page|dir|view|show|document|read)=" \
  "$OUTPUT/urls/all.txt" 2>/dev/null | sort -u > "$OUTPUT/params/ssrf_lfi_candidates.txt"
info "SSRF/LFI candidates: $(wc -l < "$OUTPUT/params/ssrf_lfi_candidates.txt")"

# SQLi candidates
grep -E "[?&](id|search|query|q|s|name|title|category|sort|order|filter|where|from|to|date|year|month|day|page|limit|offset)=" \
  "$OUTPUT/urls/all.txt" 2>/dev/null | sort -u > "$OUTPUT/params/sqli_candidates.txt"
info "SQLi candidates: $(wc -l < "$OUTPUT/params/sqli_candidates.txt")"

# Open redirect candidates
grep -E "[?&](redirect|url|next|return|returnUrl|returnTo|goto|dest|destination|redir|r|forward|continue|back)=" \
  "$OUTPUT/urls/all.txt" 2>/dev/null | sort -u > "$OUTPUT/params/redirect_candidates.txt"
info "Open redirect candidates: $(wc -l < "$OUTPUT/params/redirect_candidates.txt")"

# API endpoints
grep -iE "/api/|/v[0-9]+/|/graphql|/rest/|/soap|/rpc|/json|/xml" \
  "$OUTPUT/urls/all.txt" 2>/dev/null | sort -u > "$OUTPUT/params/api_endpoints.txt"
info "API endpoints: $(wc -l < "$OUTPUT/params/api_endpoints.txt")"

# ============================================================
# PHASE 5: JAVASCRIPT ANALYSIS
# ============================================================
section "Phase 5: JavaScript Analysis"

# Extract JS URLs
grep -E "\.js(\?|$)" "$OUTPUT/urls/all.txt" 2>/dev/null | sort -u > "$OUTPUT/js/urls.txt"
info "JS files discovered: $(wc -l < "$OUTPUT/js/urls.txt")"

mkdir -p "$OUTPUT/js/files"
info "Downloading JS files..."
wget -P "$OUTPUT/js/files" -i "$OUTPUT/js/urls.txt" \
  --quiet --timeout=10 --tries=2 \
  --content-disposition 2>/dev/null || warn "Some JS downloads failed"

# Endpoint extraction
info "Extracting endpoints from JS..."
find "$OUTPUT/js/files" -name "*.js" 2>/dev/null | xargs -I{} \
  grep -oE "(https?://[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}[a-zA-Z0-9._/?=&#%@+:-]*|['\"][/][a-zA-Z0-9_/?=&#.@+:-]{2,}['\"])" {} 2>/dev/null | \
  sed "s/['\"]//g" | sort -u > "$OUTPUT/js/endpoints.txt" || true
info "JS endpoints extracted: $(wc -l < "$OUTPUT/js/endpoints.txt")"

# Secret scanning
info "Scanning for secrets..."
find "$OUTPUT/js/files" -name "*.js" 2>/dev/null | \
  xargs grep -hniE \
    "(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|aws[_-]?access|s3[_-]?bucket|database[_-]?url|db[_-]?pass|passwd|password|bearer|authorization|stripe[_-]?key|slack[_-]?token|github[_-]?token|firebase)" \
    2>/dev/null > "$OUTPUT/secrets/js_secrets.txt" || warn "No secrets found in JS"

# GitHub dorks
info "GitHub secret scan..."
if command -v trufflehog &>/dev/null; then
  trufflehog filesystem "$OUTPUT/js/files/" --only-verified --json > "$OUTPUT/secrets/trufflehog.json" 2>/dev/null || true
fi

# ============================================================
# PHASE 6: VULNERABILITY SCANNING
# ============================================================
section "Phase 6: Automated Vulnerability Scanning"

if command -v nuclei &>/dev/null; then
  # Update templates first
  info "Updating nuclei templates..."
  nuclei -update-templates -silent 2>/dev/null || true

  # Critical/High scan
  info "Nuclei critical+high scan..."
  nuclei -l "$OUTPUT/live/urls.txt" \
    -t cves/ -t exposures/ -t misconfigurations/ -t vulnerabilities/ -t fuzzing/ \
    -severity critical,high \
    -silent \
    -o "$OUTPUT/vulns/nuclei_critical_high.txt" 2>/dev/null || warn "nuclei failed"

  # Medium scan
  info "Nuclei medium scan..."
  nuclei -l "$OUTPUT/live/urls.txt" \
    -t cves/ -t exposures/ -t misconfigurations/ \
    -severity medium \
    -silent \
    -o "$OUTPUT/vulns/nuclei_medium.txt" 2>/dev/null || warn "nuclei medium scan failed"

  TOTAL_VULNS=$(cat "$OUTPUT/vulns/nuclei_critical_high.txt" "$OUTPUT/vulns/nuclei_medium.txt" 2>/dev/null | wc -l)
  info "Total nuclei findings: $TOTAL_VULNS"
else warn "nuclei not installed"; fi

# XSS scan with dalfox
if command -v dalfox &>/dev/null; then
  info "XSS scanning with dalfox..."
  dalfox file "$OUTPUT/params/sqli_candidates.txt" \
    --silence \
    --output "$OUTPUT/vulns/dalfox_xss.txt" 2>/dev/null || warn "dalfox failed"
fi

# ============================================================
# PHASE 7: DIRECTORY FUZZING
# ============================================================
section "Phase 7: Directory Fuzzing"

if command -v ffuf &>/dev/null; then
  DIR_WL="$SECLISTS/Discovery/Web-Content/raft-large-words.txt"
  if [ -f "$DIR_WL" ]; then
    info "Directory fuzzing on main target..."
    ffuf -u "https://$TARGET/FUZZ" \
      -w "$DIR_WL" \
      -mc 200,201,204,301,302,307,400,401,403,405,500 \
      -ac \
      -o "$OUTPUT/dirs/ffuf_main.json" \
      -of json -s 2>/dev/null || warn "ffuf failed"

    # Extract found paths
    python3 -c "
import json, sys
try:
    with open('$OUTPUT/dirs/ffuf_main.json') as f:
        data = json.load(f)
    for r in data.get('results', []):
        print(f\"{r['status']} {r['url']} [{r['length']}]\")
except: pass
" > "$OUTPUT/dirs/found.txt" 2>/dev/null || true

    info "Directories found: $(wc -l < "$OUTPUT/dirs/found.txt" 2>/dev/null || echo 0)"
  else
    warn "SecLists not installed — skipping directory fuzzing"
  fi
fi

# ============================================================
# PHASE 8: CLOUD ASSETS
# ============================================================
section "Phase 8: Cloud Asset Discovery"

info "Checking for S3 buckets..."
# Common bucket naming patterns
COMPANY=$(echo "$TARGET" | sed 's/\..*//')
BUCKET_NAMES=(
  "$COMPANY" "$COMPANY-backup" "$COMPANY-dev" "$COMPANY-prod" "$COMPANY-staging"
  "$COMPANY-assets" "$COMPANY-static" "$COMPANY-uploads" "$COMPANY-files"
  "$COMPANY-data" "$COMPANY-logs" "$COMPANY-images" "$COMPANY-media"
  "dev-$COMPANY" "prod-$COMPANY" "staging-$COMPANY" "api-$COMPANY"
)

for bucket in "${BUCKET_NAMES[@]}"; do
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" "https://$bucket.s3.amazonaws.com/" 2>/dev/null || echo 000)
  if [[ "$STATUS" == "200" || "$STATUS" == "403" ]]; then
    echo "[$STATUS] https://$bucket.s3.amazonaws.com/" >> "$OUTPUT/cloud/s3_buckets.txt"
    if [[ "$STATUS" == "200" ]]; then
      warn "OPEN BUCKET FOUND: $bucket ($STATUS)"
    else
      info "Bucket exists (private): $bucket ($STATUS)"
    fi
  fi
done
info "S3 check complete: $(wc -l < "$OUTPUT/cloud/s3_buckets.txt" 2>/dev/null || echo 0) found"

# ============================================================
# GENERATE REPORT
# ============================================================
section "Generating Recon Report"

cat > "$OUTPUT/RECON_SUMMARY.md" << REPORT
# Recon Summary: $TARGET
**Date:** $(date)
**Output:** $OUTPUT

## Statistics
| Category | Count |
|----------|-------|
| Subdomains discovered | $(wc -l < "$OUTPUT/subdomains/all.txt" 2>/dev/null || echo 0) |
| Live hosts | $(wc -l < "$OUTPUT/live/urls.txt" 2>/dev/null || echo 0) |
| URLs collected | $(wc -l < "$OUTPUT/urls/all.txt" 2>/dev/null || echo 0) |
| JS files | $(wc -l < "$OUTPUT/js/urls.txt" 2>/dev/null || echo 0) |
| IDOR candidates | $(wc -l < "$OUTPUT/params/idor_candidates.txt" 2>/dev/null || echo 0) |
| SSRF/LFI candidates | $(wc -l < "$OUTPUT/params/ssrf_lfi_candidates.txt" 2>/dev/null || echo 0) |
| SQLi candidates | $(wc -l < "$OUTPUT/params/sqli_candidates.txt" 2>/dev/null || echo 0) |
| Nuclei findings | $(cat "$OUTPUT/vulns/"*.txt 2>/dev/null | wc -l || echo 0) |
| Potential secrets | $(wc -l < "$OUTPUT/secrets/js_secrets.txt" 2>/dev/null || echo 0) |
| S3 buckets | $(wc -l < "$OUTPUT/cloud/s3_buckets.txt" 2>/dev/null || echo 0) |

## High Priority Leads
$([ -s "$OUTPUT/vulns/nuclei_critical_high.txt" ] && echo "### Nuclei Critical/High" && head -20 "$OUTPUT/vulns/nuclei_critical_high.txt" || echo "No critical/high nuclei findings")

$([ -s "$OUTPUT/secrets/js_secrets.txt" ] && echo "### Potential Secrets (review $OUTPUT/secrets/)" && head -10 "$OUTPUT/secrets/js_secrets.txt" || echo "No secrets found")

## Next Steps
1. Review \`vulns/nuclei_critical_high.txt\` immediately
2. Check \`secrets/\` directory for exposed keys
3. Manually test \`params/idor_candidates.txt\`
4. Test \`params/ssrf_lfi_candidates.txt\` with Collaborator
5. Review \`cloud/s3_buckets.txt\` for open buckets
6. Import \`js/endpoints.txt\` into Burp for manual testing

## Files
- **Subdomains:** \`subdomains/all.txt\`
- **Live hosts:** \`live/urls.txt\`
- **All URLs:** \`urls/all.txt\`
- **API endpoints:** \`params/api_endpoints.txt\`
- **Nuclei findings:** \`vulns/\`
- **Secrets:** \`secrets/\`
REPORT

echo ""
echo -e "${GREEN}╔═══════════════════════════════════════╗${NC}"
echo -e "${GREEN}║         RECON COMPLETE                ║${NC}"
echo -e "${GREEN}╚═══════════════════════════════════════╝${NC}"
echo ""
cat "$OUTPUT/RECON_SUMMARY.md"
echo ""
echo -e "  Full output: ${YELLOW}$OUTPUT${NC}"
echo -e "  Log: ${YELLOW}$LOG${NC}"
echo ""
echo -e "${YELLOW}Start hunting! Open Claude Code and reference $BBROOT/skills/ 🎯${NC}"
