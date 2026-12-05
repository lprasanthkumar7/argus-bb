# Skill: JavaScript Analysis

## Why JS Is a Goldmine
Modern web apps push critical logic to the client.
JS files routinely contain:
- API endpoints never shown in the UI (admin, internal, debug)
- API keys, tokens, secrets hardcoded by developers
- Business logic that reveals bypass opportunities
- Internal domain names and IP addresses
- Authentication/authorization implementation flaws

**Rule:** Before hunting any vulnerability, mine every JS file first.

## Step-by-Step JS Analysis

## Phase 1: Collect All JS Files

```bash
TARGET="https://target.com"

# Crawl and extract JS URLs
katana -u $TARGET -jc -d 5 -o katana_out.txt
grep -E "\.js(\?|$)" katana_out.txt | sort -u > js_urls.txt

# Also get JS from Wayback Machine (old, potentially forgotten endpoints)
waybackurls target.com | grep "\.js" | sort -u >> js_urls.txt

# Download all JS files
mkdir -p js_files
wget -P js_files -i js_urls.txt --quiet --timeout=10 --tries=2

# For SPAs: check bundle files
# Look for: main.*.js, vendor.*.js, app.*.js, chunk.*.js
```

## Phase 2: Extract Endpoints & Paths

```bash
# LinkFinder — extracts relative/absolute URLs from JS
python3 linkfinder.py -i js_files/ -d -o endpoints.html

# Manual grep approach
find js_files/ -name "*.js" -exec grep -oE \
  "(\"|\')(\/[a-zA-Z0-9_/?=&#.+-]+)(\"|\')|\`\/[a-zA-Z0-9_/?=&#.+-]+\`" {} \; \
  | sed "s/['\"\`]//g" | sort -u > js_endpoints.txt

# Find API base URLs
grep -r "baseURL\|api_url\|apiUrl\|API_URL\|endpoint\|baseUrl" js_files/ \
  | grep -oE "https?://[a-zA-Z0-9./-]+" | sort -u

# Find versioned API paths
grep -roE "\/api\/v[0-9]+\/[a-zA-Z0-9/_-]+" js_files/ | sort -u

# Admin/internal endpoints
grep -roiE "\/admin\/[a-zA-Z0-9/_-]+|\/internal\/|\/debug\/|\/test\/|\/dev\/" js_files/ | sort -u
```

## Phase 3: Extract Secrets & Keys

```bash
# TruffleHog (best for verified secrets)
trufflehog filesystem js_files/ --only-verified --json | tee secrets.json

# GitLeaks
gitleaks detect -s js_files/ -f json -r gitleaks.json

# Manual pattern search
grep -rniE \
  "api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|\
  bearer|private[_-]?key|client[_-]?secret|app[_-]?secret|\
  stripe|twilio|sendgrid|aws|firebase|google|github|slack|discord" \
  js_files/ > potential_secrets.txt

# Regex patterns for common secrets
grep -roE "AKIA[0-9A-Z]{16}" js_files/           # AWS Access Key
grep -roE "sk_live_[0-9a-zA-Z]{24}" js_files/     # Stripe live key
grep -roE "xox[baprs]-[0-9a-zA-Z-]+" js_files/   # Slack token
grep -roE "AIza[0-9A-Za-z\\-_]{35}" js_files/     # Google API key
grep -roE "ghp_[0-9a-zA-Z]{36}" js_files/         # GitHub PAT
grep -roE "eyJ[A-Za-z0-9+/=]+" js_files/ | head   # JWTs
```

## Phase 4: Find Hidden Parameters

```bash
# Parameters referenced in JS but not in visible forms
grep -roE "[\"']([a-zA-Z_][a-zA-Z0-9_]{2,30})[\"']\s*:\s*(\"|\{|\[)" js_files/ \
  | awk -F: '{print $2}' | sed "s/['\"]//g" | sort -u > js_params.txt

# Mass assignment candidates
grep -roE "req\.body\.[a-zA-Z_]+|params\.[a-zA-Z_]+|query\.[a-zA-Z_]+" js_files/ \
  | sort -u > server_params.txt

# Hidden form fields
grep -roiE "type=[\"']hidden[\"'].*name=[\"'][a-zA-Z_]+[\"']" js_files/ | sort -u
```

## Phase 5: Analyze Auth Logic

```bash
# Find authentication checks (look for bypasses)
grep -roiE "isAdmin|isAuthenticated|hasRole|checkAuth|verifyToken|\
  authorization|permission|role|jwt|token" js_files/ | sort -u

# Find hardcoded credentials
grep -roiE "password\s*[=:]\s*['\"][^'\"]+['\"]|\
  username\s*[=:]\s*['\"][^'\"]+['\"]|\
  admin\s*[=:]\s*['\"][^'\"]+['\"]" js_files/

# Find debug/backdoor code
grep -roiE "debug|backdoor|test123|todo|fixme|hack|bypass|skip.*auth" js_files/ | head -50
```

## Phase 6: Source Map Analysis

```bash
# Source maps expose original TypeScript/compiled source
# Look for: main.js.map, app.js.map, vendor.js.map
curl -s https://target.com/static/js/main.abc123.js.map | python3 -m json.tool | head

# Extract all original sources from map
python3 -c "
import json, sys
data = json.load(open('main.js.map'))
for src in data.get('sources', []):
    print(src)
"

# sourcemapper tool
sourcemapper -url https://target.com/static/js/main.abc123.js.map -output sourcemap_out/
```

## Phase 7: GraphQL Schema from JS

```bash
# Extract GraphQL queries/mutations embedded in JS
grep -roE "query\s+[A-Z][a-zA-Z]+\s*\{[^}]+\}" js_files/ | head -20
grep -roE "mutation\s+[A-Z][a-zA-Z]+\s*\([^)]*\)" js_files/ | head -20

# Find GraphQL endpoint
grep -roE "graphql|\/gql\|\/query" js_files/ | sort -u
```

## Tools Reference

```bash
# Crawling
katana          # Best modern crawler, handles JS SPAs
gospider        # Fast spider

# Endpoint extraction
linkfinder      # JS endpoint extractor
getJS           # Simple JS gatherer

# Secret scanning
trufflehog      # Best, with verification
gitleaks        # Pattern-based
secretfinder    # Regex-based

# Source maps
sourcemapper    # Recovers original source from .map files

# Deobfuscation
# js-beautify
npm install -g js-beautify
js-beautify obfuscated.js > readable.js
# webcrack (deobfuscates webpack bundles)
```

## Checklist Before Moving to Active Hunting

- [ ] All JS files downloaded
- [ ] Endpoints extracted and added to scope list
- [ ] Secrets/keys checked (and reported if valid)
- [ ] Admin/internal endpoints noted for testing
- [ ] Hidden parameters noted for fuzzing
- [ ] Auth logic reviewed for bypass opportunities
- [ ] Source maps checked if available
- [ ] GraphQL schema extracted if applicable
