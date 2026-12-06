# Recon: JavaScript Analysis

## Why JS Analysis Matters

JavaScript files contain:
- API endpoints (undocumented, internal, admin)
- Authentication tokens, API keys embedded in code
- Business logic flows
- Feature flags and hidden features
- Internal domain names and infrastructure hints
- GraphQL schemas
- S3 bucket names, CDN URLs

## Collecting JS Files

```bash
# From Wayback + GAU
gau target.com | grep -E "\.js$|\.js\?" | sort -u > js-files.txt

# From live crawling
katana -u https://target.com -jc -d 3 -o katana-js.txt
grep "\.js" katana-js.txt | sort -u >> js-files.txt

# From Burp — browse with Burp proxy on, then:
# Target → Scope → find all .js files in sitemap

# Download all JS files
mkdir js_downloads
cat js-files.txt | xargs -P 10 -I{} sh -c 'filename=$(echo "{}" | md5sum | cut -d " " -f1); curl -sk "{}" > js_downloads/$filename.js'
```

## Endpoint Extraction

```bash
# LinkFinder — extracts relative/absolute endpoints
python3 linkfinder.py -i https://target.com/main.js -o cli

# Batch from URLs
cat js-files.txt | xargs -I{} python3 linkfinder.py -i {} -o cli 2>/dev/null | sort -u > extracted-endpoints.txt

# SecretFinder — finds endpoints AND secrets
python3 SecretFinder.py -i https://target.com/main.js -o cli

# Grep patterns
cat js_downloads/*.js | grep -Eo '"(/[a-zA-Z0-9_/?=&#@%.-]+)"' | sort -u
cat js_downloads/*.js | grep -Eo "'(/[a-zA-Z0-9_/?=&#@%.-]+)'" | sort -u
cat js_downloads/*.js | grep -Eo "`(/[a-zA-Z0-9_/?=&#@%.-]+)`" | sort -u
```

## Secret Scanning in JS

```bash
# Trufflehog — high signal
trufflehog git file://./js_downloads --only-verified

# Gitleaks
gitleaks detect --source=./js_downloads --no-git

# Manual grep patterns
cat js_downloads/*.js | grep -Ei "api[_-]?key|apikey" | grep -v "example\|sample\|placeholder"
cat js_downloads/*.js | grep -Ei "secret[_-]?key|secretkey" 
cat js_downloads/*.js | grep -Ei "access[_-]?token|accesstoken"
cat js_downloads/*.js | grep -Ei "(password|passwd|pwd)\s*[:=]"
cat js_downloads/*.js | grep -Ei "aws[_-]?access[_-]?key"
cat js_downloads/*.js | grep -Ei "s3[._]bucket"
cat js_downloads/*.js | grep -Ei "firebase|supabase|mongodb\+srv"

# AWS key pattern
cat js_downloads/*.js | grep -Eo "AKIA[0-9A-Z]{16}"

# Private keys
cat js_downloads/*.js | grep "BEGIN RSA PRIVATE KEY\|BEGIN EC PRIVATE KEY\|BEGIN PRIVATE KEY"

# JWT secrets
cat js_downloads/*.js | grep -Ei "jwt[_.]?secret\|jwtSecret"
```

## Source Map Analysis

Source maps (`.js.map`) reveal original minified source:

```bash
# Check for source maps
cat js-files.txt | xargs -I{} sh -c 'curl -sI "{}.map" -o /dev/null -w "%{http_code} {}.map\n"' | grep "^200"

# Download and extract
curl -s https://target.com/main.js.map > main.js.map
node -e "
const sm = require('./main.js.map');
const content = JSON.parse(require('fs').readFileSync('./main.js.map'));
content.sources.forEach((s,i) => {
  const code = content.sourcesContent[i];
  const fname = s.replace('../','').replace(/\//g,'_');
  require('fs').writeFileSync('src_'+fname, code || '');
});
"
```

## React / Angular / Vue Analysis

```bash
# React apps expose component names and routes
cat js_downloads/*.js | grep -Eo '"path":"[^"]*"' | sort -u
cat js_downloads/*.js | grep -Eo "'/[a-z][a-zA-Z0-9/_-]*'" | sort -u

# Redux store (React) — may expose data models
cat js_downloads/*.js | grep -Eo "reducer[s]?\s*\{[^}]*\}" | head -20

# Angular — module routing
cat js_downloads/*.js | grep "RouterModule\|Routes\|loadChildren"

# API base URLs
cat js_downloads/*.js | grep -Eo '"https?://[^"]*api[^"]*"' | sort -u
cat js_downloads/*.js | grep -Eo "baseURL\s*[:=]\s*['\"][^'\"]*['\"]"
```

## GraphQL Schema Discovery

```bash
# If GraphQL is used, often the schema is in JS
cat js_downloads/*.js | grep -Eo "gql`[^`]*`" | head -20
cat js_downloads/*.js | grep -i "query\|mutation\|subscription" | grep -v "//" | head -40
```

## Hidden Features / Feature Flags

```bash
# Feature flags often control hidden functionality
cat js_downloads/*.js | grep -Ei "featureFlag|feature_flag|isEnabled|isFeature"
cat js_downloads/*.js | grep -Ei "admin_mode|debug_mode|test_mode|beta_mode"

# A/B testing frameworks
cat js_downloads/*.js | grep -Ei "launchdarkly|splitio|optimizely|growthbook"
```

## Internal Domain / Infrastructure Discovery

```bash
# Internal URLs in JS
cat js_downloads/*.js | grep -Eo '"https?://[a-z0-9._-]+\.(internal|corp|local|intranet|lan)[^"]*"' | sort -u
cat js_downloads/*.js | grep -Eo '"https?://10\.[0-9.]+[^"]*"' | sort -u
cat js_downloads/*.js | grep -Eo '"https?://192\.168\.[0-9.]+[^"]*"' | sort -u
cat js_downloads/*.js | grep -Eo '"https?://172\.(1[6-9]|2[0-9]|3[0-1])\.[0-9.]+[^"]*"' | sort -u
```

## Prioritizing Findings

```
HIGH priority: AWS keys, API keys with write access, JWT secrets, internal endpoints
MEDIUM priority: S3 bucket names, internal domains, feature flags, undocumented API endpoints
LOW priority: CDN URLs, analytics keys, public API keys (read-only)
```
