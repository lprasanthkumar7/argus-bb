# Recon: OSINT (Open Source Intelligence)

## Corporate Intelligence

### LinkedIn

```
# Key questions:
# - What tech stack do they use? (job postings reveal this)
# - Who are the engineers/DevOps/security people?
# - What tools are in their stack?

# Job postings:
site:linkedin.com "target.com" "software engineer"
site:linkedin.com "target.com" "cloud" OR "aws" OR "kubernetes"

# Tech stack from job descriptions:
# "Experience with AWS EKS, Terraform..."
# "Proficient in Django REST Framework..."
# "Uses Kubernetes, Istio, Prometheus..."
```

### Indeed / Glassdoor (Job Postings)

```
# Job postings reveal tech stack
site:indeed.com "target.com"
site:glassdoor.com "target company name"

# Examples of what you learn:
# Backend: "Node.js, Express, PostgreSQL, Redis"
# Infrastructure: "AWS EC2, RDS, ElastiCache, CloudFront"
# DevOps: "GitHub Actions, Jenkins, Docker, Kubernetes"
# Security: "Using Cloudflare, WAF, SIEM"
```

### BuiltWith / Wappalyzer / Similar

```
# Check technology profile
https://builtwith.com/target.com
https://www.wappalyzer.com/lookup/target.com

# Shows:
# CDN, analytics, ad networks, payment processors
# Server software, frameworks
# SSL/TLS details
```

## Domain Intelligence

### WHOIS History

```bash
# Current WHOIS
whois target.com

# Historical WHOIS (DomainTools, SecurityTrails)
# https://securitytrails.com/domain/target.com/history/whois

# May reveal:
# - Previous registrant (now departed, may still have credentials)
# - Older NS records (previous DNS host)
# - Contact emails
```

### DNS History

```bash
# SecurityTrails (free tier)
curl -s "https://api.securitytrails.com/v1/history/target.com/dns/a" \
  -H "APIKEY: YOUR_KEY" | jq '.records[] | .values[].ip + " " + .first_seen'

# This reveals:
# - Old server IPs (may still have dev/staging ports open)
# - Previous hosting providers
# - IP changes timeline
```

### Certificate Transparency (Advanced)

```bash
# Full CT log search with start date filtering
curl -s "https://crt.sh/?q=%25.target.com&output=json&exclude=expired" | \
  jq -r '.[].name_value' | tr ',' '\n' | sort -u

# Find recently issued certs (new subdomains/services)
curl -s "https://crt.sh/?q=%25.target.com&output=json" | \
  jq -r '.[] | select(.not_before > "2024-01-01") | .name_value' | sort -u

# Monitor for new certs (indicates new services)
# Use cert.sh monitoring or certstream
```

## Code Repository Intelligence

### GitHub

```bash
# Find org repos
https://github.com/TARGET_ORG

# Find by domain in code
https://github.com/search?q=target.com&type=code
https://github.com/search?q="target.com"+api_key&type=code

# Employee repos (they may commit internal code)
# Find employees on LinkedIn, then search their GitHub

# Deleted/archived repos
# (Wayback Machine captures GitHub pages)
# https://web.archive.org/web/*/https://github.com/TARGET_ORG/REPO
```

### GitLab / Bitbucket

```bash
# Public GitLab repos
https://gitlab.com/TARGET_ORG

# Search in GitLab
https://gitlab.com/search?scope=projects&search=target.com
```

## Email Intelligence

### Email Format Discovery

```bash
# Find email format for the company
# hunter.io, emailformat.com, phonebook.cz

# Verify: john.doe@target.com or jdoe@target.com or john@target.com

# Useful for:
# - Password reset testing
# - Finding employee accounts on LinkedIn
# - Social engineering detection
```

### Breach Data

```bash
# Check for credential dumps
# HaveIBeenPwned API
curl -s "https://haveibeenpwned.com/api/v3/breachesforaccount/email@target.com" \
  -H "hibp-api-key: YOUR_KEY"

# Dehashed.com (paid) — full credential search
# BreachDirectory.org
# LeakCheck.io

# This tells you:
# - Which services were breached that target employees use
# - May indicate password reuse risks
# - Which third-party services they were using
```

## Infrastructure Intelligence

### Shodan

```bash
# Find target's servers
shodan search "ssl:target.com" --fields ip_str,port,org,hostnames
shodan search "http.title:\"Target Corp\"" --fields ip_str,port,product

# Find open admin interfaces
shodan search "org:\"Target Corp\" port:8080"
shodan search "org:\"Target Corp\" product:\"Kibana\""
shodan search "org:\"Target Corp\" product:\"Elasticsearch\""
shodan search "org:\"Target Corp\" product:\"Redis\""

# CLI
shodan host 1.2.3.4
```

### Censys

```bash
# Similar to Shodan
# https://search.censys.io/hosts?q=autonomous_system.name%3A"Target+Corp"

# Find by cert
# certificates.names: target.com
```

### Fofa / HUNTER (Chinese targets especially)

```bash
# FOFA query syntax
cert="target.com"
domain="target.com"
header="target.com"
```

## Social Media Intelligence

```bash
# Twitter/X
site:twitter.com "target.com"
site:x.com "target.com" "api key" OR "leaked"

# Reddit
site:reddit.com "target.com" bug OR vulnerability OR breach

# Bug bounty reports (disclosed H1 reports)
site:hackerone.com "target.com"
# Or use: https://www.hacker101.com/resources/archive_reports
# And: https://pentester.land/list-of-bug-bounty-writeups/
```

## Paste Site Monitoring

```bash
# Google dorks
site:pastebin.com "target.com"
site:paste.ee "target.com"
site:ghostbin.co "target.com"
site:hastebin.com "target.com"
site:controlc.com "target.com"
site:rentry.co "target.com"
site:privatebin.net "target.com"

# PasteBin dork for credentials
site:pastebin.com "target.com" password
site:pastebin.com "@target.com"
```
