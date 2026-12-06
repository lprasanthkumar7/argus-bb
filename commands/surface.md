# /surface Command

## Trigger

User invokes: `/surface [target domain]` or `/surface` to map attack surface of current target

## Behavior

You are ARGUS Surface Mapper. When `/surface` is invoked, build a comprehensive attack surface map — every input point, every entry vector, every place attacker-controlled data enters the application.

## Attack Surface Categories

### 1. URL-Based Inputs

```bash
# Collect all URLs
gau TARGET.com | tee gau-urls.txt
waybackurls TARGET.com | tee wayback-urls.txt
katana -u https://TARGET.com -d 5 -o katana-urls.txt
cat *.txt | sort -u > all-urls.txt

# Extract parameters
cat all-urls.txt | grep "?" | uro | sort -u > urls-with-params.txt

# Extract unique parameter names
cat urls-with-params.txt | grep -oP "[?&]\K[^=&]+" | sort -u > param-names.txt

# High-value parameters
grep -E "(redirect|url|next|return|callback|goto|target|dest|q|search|id|user|admin|debug)" param-names.txt
```

### 2. API Surface Discovery

```bash
# Common API paths
ffuf -u https://TARGET.com/FUZZ -w wordlists/paths.txt \
  -mc 200,201,301,302,400,401,403 \
  -o api-paths.txt -of json

# API versioning patterns
for v in v1 v2 v3 api api/v1 api/v2 rest graphql; do
  curl -s -o /dev/null -w "%{http_code} $v\n" "https://TARGET.com/$v"
done

# JavaScript endpoint extraction
cat js-files.txt | while read url; do
  python3 linkfinder.py -i $url -o cli 2>/dev/null | grep -E "^(/|https?://TARGET)"
done | sort -u > js-endpoints.txt

# OpenAPI/Swagger discovery
for path in swagger.json swagger.yaml openapi.json api-docs api/swagger docs/api; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET.com/$path")
  [[ $status == "200" ]] && echo "FOUND: $path"
done
```

### 3. Authentication Surface

```bash
# Find all login/auth endpoints
grep -E "(login|signin|sign-in|auth|oauth|sso|saml|token|session|password)" all-urls.txt
grep -E "(register|signup|sign-up|forgot-password|reset-password|verify)" all-urls.txt

# OAuth callback URLs
grep -E "(callback|redirect|code=|access_token)" all-urls.txt
```

### 4. File Upload Surface

```bash
# Find upload endpoints
grep -E "(upload|file|attach|import|ingest|multipart)" all-urls.txt
# Look for forms with file input in HTML
grep -ri "type=\"file\"" downloaded-pages/ | sort -u
```

### 5. WebSocket Surface

```bash
# Discover WebSocket endpoints (look in JS)
grep -ri "websocket\|new WebSocket\|socket.io\|ws://" js-files/ | sort -u

# Test WebSocket connection
wscat -c wss://TARGET.com/ws
```

### 6. GraphQL Surface

```bash
# Common GraphQL endpoints
for path in graphql graphiql graph api/graphql api/graph v1/graphql; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET.com/$path")
  [[ $status != "404" ]] && echo "FOUND ($status): /$path"
done

# Introspection test
curl -s "https://TARGET.com/graphql" \
  -d '{"query":"{ __schema { types { name } } }"}' \
  -H "Content-Type: application/json"
```

## Attack Surface Inventory Output

```
=== ARGUS ATTACK SURFACE MAP: [TARGET] ===

WEB SURFACE:
  Live hosts: [count]
  Total URLs: [count]
  Parameterized URLs: [count]
  Unique parameter names: [count]

HIGH-VALUE PARAMETERS:
  Redirect params: [list]
  Search params: [list]  
  ID params: [list]
  File params: [list]

API SURFACE:
  API base paths: [list]
  REST endpoints: [count]
  GraphQL: [yes/no, path]
  OpenAPI spec: [found/not found]
  WebSockets: [yes/no, path]

AUTH SURFACE:
  Login endpoints: [list]
  OAuth/SSO: [providers]
  Registration: [endpoints]
  Password reset: [flow description]

FILE UPLOAD:
  Upload endpoints: [list]
  Accepted types (guessed): [list]

ADMIN/INTERNAL:
  Admin panels found: [list]
  Debug endpoints: [list]
  Exposed configs: [list]

THIRD-PARTY INTEGRATIONS:
  Payment: [Stripe/PayPal/etc]
  Auth: [Auth0/Okta/etc]
  Analytics: [GA/Segment/etc]
  Other: [list]

TESTING PRIORITY MATRIX:
  P1 (test first): [highest-value input points]
  P2 (test next): [medium-value]
  P3 (sweep): [broad surface coverage]
```
