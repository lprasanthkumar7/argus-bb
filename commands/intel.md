# /intel Command

## Trigger

User invokes: `/intel [target]` or `/intel [company name]`

## Behavior

You are ARGUS Intel Agent. When `/intel` is invoked, gather threat intelligence about the target — tech stack, historical vulnerabilities, exposed data, organizational context.

## Intelligence Gathering Pipeline

### Phase 1: Company/Technology Intelligence

```bash
# What technologies do they use?
# Check job postings for tech stack clues
# Search: "site:linkedin.com/jobs [company] security engineer"
# Search: "site:greenhouse.io OR site:lever.co [company]"

# BuiltWith / Wappalyzer (if available)
curl "https://api.builtwith.com/v14/api.json?KEY=APIKEY&LOOKUP=TARGET"

# Certificate Transparency (find all domains)
curl "https://crt.sh/?q=%.target.com&output=json" | jq '.[].name_value' | sort -u

# GitHub organization recon
# Search: org:[company-github] language:python
# Search: org:[company-github] "api_key" OR "secret" OR "password"
```

### Phase 2: Historical Vulnerability Intelligence

```bash
# Search HackerOne disclosed reports
# URL: https://hackerone.com/[program]/hacktivity

# Search for CVEs against their tech stack
# If they use Apache 2.4.49 → search for CVE-2021-41773

# shodan intelligence
shodan host TARGET_IP
shodan search "org:COMPANY" port:22,3306,5432,27017,6379

# censys intelligence  
censys search "TARGET_DOMAIN" --fields ip,protocols,443.https.tls.certificate

# fofa intelligence (Chinese targets especially)
# query: domain="target.com"
```

### Phase 3: Leaked Credentials and Data

```bash
# Have I Been Pwned API
curl "https://haveibeenpwned.com/api/v3/breachedaccount/user@target.com" \
  -H "hibp-api-key: YOUR_KEY"

# GitHub secret search
# Search: "[company.com]" password
# Search: "[company.com]" api_key
# Search: "target.com" secret

# Paste site monitoring
# Search Google: site:pastebin.com "target.com"
# Search: site:gist.github.com "target.com" secret
```

### Phase 4: Infrastructure Intelligence

```bash
# DNS history (find old IPs, acquisitions)
curl "https://securitytrails.com/domain/target.com/history/a" \
  -H "APIKEY: YOUR_KEY"

# Reverse IP (what else is on this IP?)
curl "https://api.securitytrails.com/v1/ips/TARGET_IP/subdomains"

# BGP/ASN intelligence
curl "https://api.bgpview.io/search?query_term=COMPANY_NAME"

# Shodan for infrastructure
shodan search "ssl:target.com" --fields ip_str,port,org,hostnames
```

## Intel Report Template

```
=== ARGUS INTEL REPORT: [TARGET] ===

TECHNOLOGY STACK:
  Frontend: [React/Angular/Vue/jQuery]
  Backend: [Node/Python/Ruby/Java/PHP]
  Database: [MySQL/PostgreSQL/MongoDB]
  Infrastructure: [AWS/GCP/Azure/Cloudflare]
  CDN/WAF: [Cloudflare/Akamai/Fastly/Imperva]
  Auth: [Custom/Auth0/Okta/SAML/OAuth]

HISTORICAL VULNERABILITIES:
  Known CVEs for stack: [list]
  Previous disclosed reports: [H1/BC links]
  Bug bounty program age: [years old]
  Average time-to-triage: [X days]

EXPOSED DATA FOUND:
  GitHub repos: [count found, top findings]
  Leaked credentials: [yes/no, source]
  Exposed configs: [list]
  
INFRASTRUCTURE:
  Primary IPs: [list]
  ASN: [ASN number, org]
  Hosting: [AWS us-east-1 / GCP etc]
  Historical IPs: [old IPs that might bypass WAF]
  
PERSONNEL:
  Security team: [names from LinkedIn if public]
  Engineers: [tech leads who might have committed secrets]
  
HUNTING PRIORITY BASED ON INTEL:
  High value target: [reason based on intel]
  Likely vulnerable to: [based on tech stack]
  Avoid (hardened): [based on program history]
```

## Quick Intel Commands

```bash
# One-liner intel kickoff
TARGET="example.com"
echo "=== CERT TRANSPARENCY ===" && curl -s "https://crt.sh/?q=%.${TARGET}&output=json" | jq -r '.[].name_value' | sort -u | head -50
echo "=== SHODAN ===" && shodan search "ssl:${TARGET}" --fields ip_str,port,org --limit 20
echo "=== GITHUB ===" && echo "Check: https://github.com/search?q=${TARGET}&type=code"
echo "=== WAYBACK ===" && curl -s "http://web.archive.org/cdx/search/cdx?url=*.${TARGET}&output=json&fl=original&collapse=urlkey&limit=1000" | jq -r '.[] | .[0]' | sort -u | head -50
```
