# Skill: Recon (Reconnaissance)

## Philosophy
Recon IS the hunt. 90% of bugs are found in assets that:
1. The program doesn't know they own
2. Are misconfigured because nobody is watching them
3. Have endpoints that the security team never tested

The hunter who finds more surface wins more.

## Full Recon Pipeline

## Phase 1: Subdomain Enumeration

```bash
TARGET="target.com"

# Passive enumeration (no direct traffic to target)
subfinder -d $TARGET -all -recursive -o subfinder.txt
amass enum -passive -d $TARGET -o amass_passive.txt
assetfinder --subs-only $TARGET | tee assetfinder.txt

# Certificate transparency logs
curl -s "https://crt.sh/?q=%25.$TARGET&output=json" | \
  jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u > crtsh.txt

# DNS brute force (active — only within scope)
dnsx -d $TARGET -w /path/to/SecLists/Discovery/DNS/subdomains-top1million-5000.txt -o dnsbf.txt

# Merge and deduplicate
cat subfinder.txt amass_passive.txt assetfinder.txt crtsh.txt dnsbf.txt | \
  sort -u > all_subdomains.txt

echo "[*] Total subdomains: $(wc -l < all_subdomains.txt)"
```

## Phase 2: Alive Host Detection

```bash
# Check which are live (HTTP/HTTPS)
httpx -l all_subdomains.txt \
  -title \
  -tech-detect \
  -status-code \
  -content-length \
  -follow-redirects \
  -o alive_hosts.txt \
  -json | tee alive_detail.json

# Extract just URLs
cat alive_hosts.txt | awk '{print $1}' > live_urls.txt

echo "[*] Live hosts: $(wc -l < live_urls.txt)"

# Port scanning on live hosts
naabu -list live_urls.txt -top-ports 1000 -o open_ports.txt
```

## Phase 3: Technology Fingerprinting

```bash
# Detailed tech stack per host
httpx -l live_urls.txt -tech-detect -json > tech_stack.json

# Whatweb
whatweb -i live_urls.txt --log-json=whatweb.json

# Wappalyzer CLI
wappalyzer https://target.com

# Look for:
# - Old versions of frameworks (check CVEs)
# - Admin panels (WordPress /wp-admin, Drupal /admin, etc.)
# - API documentation (/swagger-ui, /api-docs, /graphql)
# - Dev/staging indicators in headers/bodies
```

## Phase 4: JS File Analysis (GOLDMINE)

```bash
# Crawl and collect all JS files
katana -u https://target.com -jc -d 5 -o katana_urls.txt
grep "\.js" katana_urls.txt | sort -u > js_files.txt

# Download all JS files
mkdir -p js_downloads
wget -P js_downloads -i js_files.txt --quiet

# Extract endpoints from JS
cat js_files.txt | xargs -I{} sh -c 'curl -s {} | grep -oE "['\''\"](\/[a-zA-Z0-9_/?=&#+.-]+)['\''\""]' | sort -u > js_endpoints.txt

# Find secrets in JS
trufflehog filesystem js_downloads/ --only-verified
gitleaks detect -s js_downloads/ -f json -r js_secrets.json
grep -r "api_key\|apikey\|api-key\|secret\|password\|token\|auth\|bearer" js_downloads/ --include="*.js" -i

# Find S3 buckets in JS
grep -r "s3\.amazonaws\.com\|\.s3-" js_downloads/ --include="*.js"

# Find internal endpoints
grep -r "localhost\|127\.0\.0\.1\|internal\|staging\|dev\." js_downloads/ --include="*.js"
```

## Phase 5: URL & Parameter Discovery

```bash
# Gather URLs from multiple sources
# Wayback Machine
waybackurls $TARGET | tee wayback.txt
gau $TARGET --o gau.txt

# Crawl live site
katana -u https://$TARGET -d 5 -o katana.txt
gospider -s https://$TARGET -d 5 -o gospider_out

# Merge all URLs
cat wayback.txt gau.txt katana.txt > all_urls.txt

# Filter for interesting patterns
# Potential SQLi/IDOR params
grep -E "[?&](id|user|uid|account|invoice|order|ticket|report|file|path|dir|document|page|item|product|category)=" all_urls.txt > interesting_params.txt

# Redirect params (potential open redirect)
grep -E "[?&](redirect|url|next|return|goto|dest|destination|redir|r|u)=" all_urls.txt > redirect_params.txt

# File inclusion params
grep -E "[?&](file|path|template|include|load|read|view|page|dir|show|fetch)=" all_urls.txt > lfi_params.txt
```

## Phase 6: Nuclei Scanning

```bash
# Critical findings fast
nuclei -l live_urls.txt \
  -t cves/ \
  -t exposures/ \
  -t misconfigurations/ \
  -t vulnerabilities/ \
  -severity high,critical \
  -o nuclei_critical.txt \
  -stats

# Specific checks
nuclei -l live_urls.txt -t exposures/tokens/ -o api_keys_exposed.txt
nuclei -l live_urls.txt -t exposures/files/ -o sensitive_files.txt
nuclei -l live_urls.txt -t misconfigurations/cors-misconfig.yaml -o cors.txt
nuclei -l live_urls.txt -t technologies/ -o tech_versions.txt

# Custom template for target-specific checks
nuclei -l live_urls.txt -t custom/ -o custom_findings.txt
```

## Phase 7: Google Dorks

```bash
# Run these searches for target.com:
site:target.com filetype:pdf
site:target.com filetype:xls OR filetype:xlsx OR filetype:csv
site:target.com inurl:admin
site:target.com inurl:api
site:target.com inurl:swagger OR inurl:api-docs
site:target.com "api_key" OR "apikey" OR "api-key"
site:target.com "password" OR "passwd" OR "secret"
site:target.com ext:env OR ext:config OR ext:ini OR ext:log
site:target.com inurl:test OR inurl:staging OR inurl:dev
site:*.target.com -www    # Find subdomains

# GitHub dorks
site:github.com "target.com" "api_key"
site:github.com "target.com" "password"
site:github.com org:targetorg filename:.env
site:github.com org:targetorg extension:json "api_key"
```

## Phase 8: S3 / Cloud Asset Discovery

```bash
COMPANY="targetcompany"

# Common bucket names to test
buckets=(
  "$COMPANY" "$COMPANY-backup" "$COMPANY-dev" "$COMPANY-staging"
  "$COMPANY-prod" "$COMPANY-data" "$COMPANY-uploads" "$COMPANY-static"
  "$COMPANY-assets" "$COMPANY-media" "$COMPANY-files" "$COMPANY-logs"
  "$COMPANY-export" "$COMPANY-reports" "$COMPANY-users" "$COMPANY-db"
)

for bucket in "${buckets[@]}"; do
  echo -n "Testing $bucket: "
  status=$(curl -s -o /dev/null -w "%{http_code}" https://$bucket.s3.amazonaws.com/)
  echo $status
done

# s3scanner
s3scanner scan --buckets-file buckets.txt
```

## Recon Cheatsheet: What to Note

| Finding | Priority | Why |
|---------|----------|-----|
| Subdomains with admin/internal | 🔴 Critical | Less hardened, internal access |
| Old/unpatched software versions | 🔴 Critical | Known CVEs |
| Exposed .git directory | 🔴 Critical | Source code = more bugs |
| API keys in JS/responses | 🔴 Critical | Direct service access |
| Open S3 buckets | 🔴 Critical | PII/data exposure |
| Swagger/GraphQL introspection | 🟠 High | Full API map |
| Staging environments | 🟠 High | Usually weaker auth |
| Hidden parameters in JS | 🟠 High | Untested functionality |
| Old subdomains (possible takeover) | 🟠 High | Subdomain takeover |
| CORS misconfiguration | 🟡 Medium | Data theft if + XSS |

## Tools Reference

```bash
# Subdomain enum
subfinder, amass, assetfinder, crt.sh, dnsx

# Live check + tech
httpx, whatweb, wappalyzer

# Port scanning
naabu, nmap, masscan

# URL collection
waybackurls, gau, katana, gospider

# JS analysis
trufflehog, gitleaks, linkfinder, secretfinder

# Scanning
nuclei, nikto, dalfox

# Cloud
s3scanner, cloud_enum, GCPBucketBrute
```
