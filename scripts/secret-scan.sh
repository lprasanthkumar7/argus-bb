#!/bin/bash
# ARGUS Secret Scanner
# Scans for exposed secrets in JS files, repos, and responses
# Usage: ./scripts/secret-scan.sh <target-domain> [js-file-list]

set -euo pipefail

TARGET="${1:-}"
JS_LIST="${2:-}"

if [[ -z "$TARGET" ]]; then
    echo "Usage: $0 <target-domain> [js-file-list.txt]"
    exit 1
fi

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUT="output/${TARGET}_secrets_${TIMESTAMP}"
mkdir -p "$OUT"

BLUE='\033[0;34m'
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info() { echo -e "${BLUE}[*]${NC} $1"; }
log_ok()   { echo -e "${GREEN}[+]${NC} $1 (FOUND)"; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1"; }
log_crit() { echo -e "${RED}[!!! CRITICAL !!!]${NC} $1"; }

echo ""
echo "╔══════════════════════════════════════╗"
echo "║   ARGUS Secret Scanner               ║"
echo "╠══════════════════════════════════════╣"
echo "║   Target: $TARGET"
echo "╚══════════════════════════════════════╝"
echo ""

# Secret patterns
declare -A PATTERNS=(
    ["AWS Access Key"]='AKIA[0-9A-Z]{16}'
    ["AWS Secret Key"]='[0-9a-zA-Z/+]{40}'
    ["Google API Key"]='AIza[0-9A-Za-z\-_]{35}'
    ["Google OAuth"]='[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com'
    ["GitHub Token"]='ghp_[0-9a-zA-Z]{36}'
    ["GitHub OAuth"]='gho_[0-9a-zA-Z]{36}'
    ["Slack Token"]='xox[baprs]-([0-9a-zA-Z]{10,48})'
    ["Slack Webhook"]='https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}'
    ["Stripe Key"]='sk_live_[0-9a-zA-Z]{24}'
    ["Stripe Pub"]='pk_live_[0-9a-zA-Z]{24}'
    ["Twilio"]='SK[0-9a-fA-F]{32}'
    ["SendGrid"]='SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}'
    ["Mailgun Key"]='key-[0-9a-zA-Z]{32}'
    ["Private Key"]='-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----'
    ["JWT Token"]='ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
    ["Password Field"]='password["\s]*[:=]["\s]*["\047][^"&\047]{8,}'
    ["API Key Generic"]='api[_-]?key["\s]*[:=]["\s]*["\047][a-zA-Z0-9]{16,}'
    ["Secret Generic"]='secret["\s]*[:=]["\s]*["\047][a-zA-Z0-9]{16,}'
    ["Bearer Token"]='Bearer [a-zA-Z0-9_\-\.]{20,}'
)

# Phase 1: Scan JS files
echo "━━━ Phase 1: JavaScript File Scanning ━━━"

# Collect JS files if not provided
if [[ -z "$JS_LIST" ]]; then
    log_info "Collecting JS files for $TARGET..."

    # Try to find from previous recon output
    LATEST_RECON=$(ls -td output/${TARGET}_* 2>/dev/null | head -1)
    if [[ -n "$LATEST_RECON" && -f "$LATEST_RECON/js-files.txt" ]]; then
        JS_LIST="$LATEST_RECON/js-files.txt"
        log_info "Found previous recon JS list: $JS_LIST ($(wc -l < "$JS_LIST") files)"
    else
        log_info "Collecting with gau..."
        gau "$TARGET" 2>/dev/null | grep "\.js$" | sort -u > "$OUT/js-files.txt"
        JS_LIST="$OUT/js-files.txt"
        log_info "Found $(wc -l < "$JS_LIST") JS files"
    fi
fi

SCAN_RESULTS="$OUT/secrets-found.txt"
touch "$SCAN_RESULTS"

if [[ -f "$JS_LIST" && $(wc -l < "$JS_LIST") -gt 0 ]]; then
    log_info "Scanning $(wc -l < "$JS_LIST") JS files for secrets..."

    while IFS= read -r url; do
        [[ -z "$url" ]] && continue

        # Fetch JS file
        content=$(curl -s --max-time 10 --connect-timeout 5 "$url" 2>/dev/null || echo "")
        [[ -z "$content" ]] && continue

        # Check each pattern
        found=false
        for pattern_name in "${!PATTERNS[@]}"; do
            pattern="${PATTERNS[$pattern_name]}"
            matches=$(echo "$content" | grep -oP "$pattern" 2>/dev/null | head -3 || true)
            if [[ -n "$matches" ]]; then
                found=true
                log_ok "$pattern_name in $url"
                echo "[$pattern_name] $url: $matches" >> "$SCAN_RESULTS"
            fi
        done

    done < "$JS_LIST"

    TOTAL_SECRETS=$(wc -l < "$SCAN_RESULTS")
    log_info "JS scan complete: $TOTAL_SECRETS potential secrets found"
else
    log_warn "No JS files to scan"
fi

# Phase 2: GitHub Secret Search
echo ""
echo "━━━ Phase 2: GitHub Secret Search ━━━"

log_info "Checking GitHub for $TARGET secrets..."
echo "Manual searches to run on GitHub:"
echo ""
echo '  Search 1: Credentials in code'
echo "  https://github.com/search?q=\"$TARGET\"+password&type=code"
echo ""
echo '  Search 2: API keys'
echo "  https://github.com/search?q=\"$TARGET\"+api_key&type=code"
echo ""
echo '  Search 3: Secrets'
echo "  https://github.com/search?q=\"$TARGET\"+secret&type=code"
echo ""
echo "  Search 4: Internal URLs"
echo "  https://github.com/search?q=\"${TARGET}\"&type=code"

# If trufflehog is available, scan org repos
if command -v trufflehog &>/dev/null; then
    # Try to find org name
    ORG=$(echo "$TARGET" | sed 's/\..*//')
    log_info "Running trufflehog on GitHub org (if exists): $ORG"
    trufflehog github --org "$ORG" --only-verified --json 2>/dev/null | head -20 >> "$OUT/trufflehog-results.txt" \
        && log_ok "Trufflehog scan complete" || log_warn "Trufflehog scan failed or no results"
fi

# Phase 3: Common Exposed Paths
echo ""
echo "━━━ Phase 3: Exposed Configuration Files ━━━"

SENSITIVE_PATHS=(
    "/.env"
    "/.env.local"
    "/.env.production"
    "/.git/config"
    "/.git/HEAD"
    "/config.php"
    "/config.json"
    "/wp-config.php"
    "/web.config"
    "/appsettings.json"
    "/application.properties"
    "/application.yml"
    "/database.yml"
    "/secrets.yml"
    "/config/database.yml"
    "/config/secrets.yml"
    "/.htpasswd"
    "/backup.sql"
    "/dump.sql"
    "/phpinfo.php"
    "/info.php"
    "/server-status"
    "/server-info"
    "/.DS_Store"
    "/robots.txt"
    "/sitemap.xml"
    "/swagger.json"
    "/openapi.json"
    "/api-docs"
    "/graphql"
    "/.well-known/security.txt"
)

log_info "Checking ${#SENSITIVE_PATHS[@]} sensitive paths..."
FOUND_PATHS="$OUT/exposed-paths.txt"
touch "$FOUND_PATHS"

for path in "${SENSITIVE_PATHS[@]}"; do
    url="https://$TARGET$path"
    status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 --connect-timeout 3 "$url" 2>/dev/null || echo "000")

    if [[ "$status" == "200" ]]; then
        # Get content length to filter empty responses
        size=$(curl -s --max-time 5 "$url" 2>/dev/null | wc -c)
        if [[ $size -gt 10 ]]; then
            log_ok "EXPOSED: $url (HTTP $status, ${size}b)"
            echo "HTTP $status | ${size}b | $url" >> "$FOUND_PATHS"
        fi
    elif [[ "$status" == "301" || "$status" == "302" ]]; then
        redirect=$(curl -s -o /dev/null -w "%{redirect_url}" "$url" 2>/dev/null)
        [[ -n "$redirect" ]] && echo "REDIRECT: $url → $redirect" >> "$FOUND_PATHS"
    fi
done

EXPOSED=$(wc -l < "$FOUND_PATHS")
log_info "Exposed paths found: $EXPOSED"

# Phase 4: AWS Bucket Check
echo ""
echo "━━━ Phase 4: AWS S3 Bucket Check ━━━"

# Common bucket naming patterns
BUCKET_PATTERNS=(
    "$TARGET"
    "${TARGET%.*}"  # Remove TLD
    "${TARGET//./-}"  # Replace dots with hyphens
    "assets.$TARGET"
    "static.$TARGET"
    "media.$TARGET"
    "files.$TARGET"
    "backup.$TARGET"
)

log_info "Checking ${#BUCKET_PATTERNS[@]} S3 bucket patterns..."
S3_RESULTS="$OUT/s3-buckets.txt"
touch "$S3_RESULTS"

for bucket in "${BUCKET_PATTERNS[@]}"; do
    status=$(curl -s -o /dev/null -w "%{http_code}" "https://${bucket}.s3.amazonaws.com" 2>/dev/null || echo "000")

    if [[ "$status" == "200" ]]; then
        log_crit "OPEN S3 BUCKET: $bucket (publicly readable)"
        echo "OPEN: https://${bucket}.s3.amazonaws.com" >> "$S3_RESULTS"
    elif [[ "$status" == "403" ]]; then
        echo "EXISTS (403): $bucket" >> "$S3_RESULTS"
    fi
done

# Summary
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  ARGUS SECRET SCAN COMPLETE: $TARGET"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Secrets in JS:     $(wc -l < "$SCAN_RESULTS" 2>/dev/null || echo 0)"
echo "  Exposed paths:     $(wc -l < "$FOUND_PATHS" 2>/dev/null || echo 0)"
echo "  S3 buckets found:  $(wc -l < "$S3_RESULTS" 2>/dev/null || echo 0)"
echo ""
echo "  Results: $OUT"
echo ""

if [[ $(wc -l < "$SCAN_RESULTS") -gt 0 ]]; then
    echo "  TOP SECRETS FOUND:"
    head -5 "$SCAN_RESULTS" | while read -r line; do
        echo "  → $line"
    done
fi
