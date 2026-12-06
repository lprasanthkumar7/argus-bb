# Recon: Surface Mapping

## Goal

Map every accessible entry point that can receive attacker input. Surface = potential attack surface.

## HTTP Surface Discovery

### Directory and File Fuzzing

```bash
# Fast directory scan
ffuf -u https://target.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  -mc 200,201,204,301,302,307,401,403 \
  -o dirs.json

# File fuzzing with extensions
ffuf -u https://target.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt \
  -e .php,.asp,.aspx,.jsp,.html,.txt,.json,.xml,.yml,.yaml,.env,.bak,.sql \
  -mc 200,201,204 \
  -o files.json

# Common admin/sensitive paths
ffuf -u https://target.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -mc 200,301,302,403 \
  -o common.json

# API endpoints
ffuf -u https://target.com/api/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt \
  -mc 200,201,204,401,403 \
  -H "Authorization: Bearer TOKEN" \
  -o api-endpoints.json
```

### Parameter Discovery

```bash
# arjun — finds hidden parameters
arjun -u https://target.com/page \
  -m GET \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt

arjun -u https://target.com/api/search \
  -m POST \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt

# From historical URLs
cat urls.txt | grep "?" | cut -d? -f2 | tr '&' '\n' | cut -d= -f1 | sort -u > params-historical.txt
```

### Virtual Host Discovery

```bash
# VHOST fuzzing
ffuf -u https://TARGET_IP/ \
  -H "Host: FUZZ.target.com" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -fs 0 \
  -mc 200,201,204,301,302,307

# Gobuster VHOST
gobuster vhost -u https://target.com \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  --append-domain
```

## Web Crawling

```bash
# katana — fast, modern crawler
katana -u https://target.com \
  -d 5 \
  -jc \
  -aff \
  -o katana-output.txt

# Options:
# -d 5     → crawl depth 5
# -jc      → JavaScript crawling (headless)
# -aff     → fetch all file formats
# -hl      → headless mode
# -nc      → no color

# gospider
gospider -s "https://target.com" \
  -o gospider-output \
  -c 20 \
  -d 3 \
  --include-subs \
  --js \
  --robots

# Burp Spider — comprehensive, manual verification
```

## Login and Auth Surfaces

```bash
# Find all login forms
cat urls.txt | xargs -P 10 -I{} sh -c '
  if curl -sk "{}" | grep -qi "password\|login\|signin\|auth"; then
    echo "FORM: {}"
  fi
' 2>/dev/null

# SSO/OAuth endpoints
cat urls.txt | grep -Ei "oauth|sso|saml|openid|login|auth|signin"

# API auth endpoints
cat urls.txt | grep -Ei "/api/(auth|login|token|session|register|signup)"
```

## Input Points Inventory

For each discovered page/endpoint, categorize inputs:

```
URL Parameters:    GET /search?q=USER_INPUT
Path Segments:     GET /user/USER_ID/profile
Request Body:      POST /api/update {"data": USER_INPUT}
HTTP Headers:      X-Custom-Header: USER_INPUT
Cookies:           Cookie: pref=USER_INPUT
File Uploads:      multipart/form-data
JSON/XML Body:     Content-Type: application/json
WebSocket:         ws://target.com/ws (messages)
GraphQL:           POST /graphql (variables)
```

**Record each input point in your notes with:**
- URL and method
- Input parameter name
- Reflected? In header? In body?
- Authentication required?

## Third-Party Integrations

```bash
# Find third-party services used
cat js_downloads/*.js | grep -Eo '"https://[a-z0-9._-]+\.[a-z]+' | sort -u | grep -v target.com

# Common integrations to note:
# Stripe, PayPal, Braintree → payment processing
# Auth0, Okta, Cognito → SSO/identity
# Firebase, Supabase → real-time DB (potential misconfig)
# Intercom, Zendesk → customer support (may expose user data)
# Segment, Amplitude → analytics (may log sensitive data)
# Cloudinary, Imgix → image processing (upload endpoints)
# Algolia → search (may expose schema)
# SendGrid, Mailgun → email (API keys)
```

## Mobile App / APK Surface

```bash
# Extract endpoints from APK
apktool d target.apk -o apk-extracted/
grep -r "https\?://" apk-extracted/ | grep -v "binary" | sort -u

# Strings from native libraries
strings apk-extracted/lib/arm64-v8a/*.so | grep -Eo "https?://[a-zA-Z0-9./_-]+"

# Or use jadx for decompiled Java
# jadx target.apk -d apk-java/
# grep -r "https://" apk-java/ | sort -u
```

## Attack Surface Matrix

After mapping, prioritize by attack surface area:

```
HIGH PRIORITY:
- Authenticated API endpoints accepting user data
- File upload functionality
- Admin panels (even if behind auth)
- Third-party integrations
- Payment processing flows

MEDIUM PRIORITY:
- Public-facing forms
- Search functionality
- Error handling pages
- Password reset / account recovery

LOWER PRIORITY:
- Static pages
- Marketing pages
- Logout endpoints
- Health check endpoints
```
