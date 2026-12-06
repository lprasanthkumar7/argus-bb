# Recon: Core Methodology

## The 3-Layer Recon Model

```
Layer 1: Asset Discovery     — What exists
Layer 2: Surface Mapping     — What is accessible + tech stack
Layer 3: Intelligence        — What is misconfigured, exposed, or interesting
```

## Layer 1: Asset Discovery

### Subdomain Enumeration

```bash
# Passive — no direct interaction with target
subfinder -d target.com -all -recursive -o subdomains-passive.txt

# Active — DNS brute force
amass enum -active -d target.com -brute -w ~/wordlists/subdomains.txt -o subdomains-amass.txt

# Certificate transparency
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sort -u

# GitHub recon (see secret-scanning.md)
# Google dork
# site:*.target.com -www
# inurl:target.com

# Merge and deduplicate
cat subdomains-*.txt | sort -u | anew all-subdomains.txt
```

### ASN / IP Range Discovery

```bash
# Find ASN
whois target.com | grep -i "asn\|origin\|route"
curl -s "https://api.bgpview.io/search?query_term=Target+Corp" | jq '.data.asns[]'

# Get all IPs from ASN
amass intel -asn AS12345 -o asn-ips.txt

# CIDR ranges
whois -h whois.radb.net -- '-i origin AS12345' | grep route:

# Reverse IP lookup (find other domains on same IP)
# (useful for shared hosting)
curl -s "https://api.hackertarget.com/reverseiplookup/?q=1.2.3.4"
```

### Domain Relationships

```bash
# MX records (find mail provider)
dig MX target.com

# NS records (find DNS host)
dig NS target.com

# TXT records (SaaS tools, SPF, DKIM)
dig TXT target.com

# CNAME records (potential takeovers)
dig CNAME sub.target.com

# Zone transfer (rarely works, always try)
dig AXFR @ns1.target.com target.com

# DNSSEC
dig DNSKEY target.com
```

## Layer 2: Surface Mapping

### HTTP Probing

```bash
# Probe all subdomains for live HTTP/HTTPS
cat all-subdomains.txt | httpx \
  -silent \
  -title \
  -status-code \
  -tech-detect \
  -screenshot \
  -o live-hosts.txt

# Just alive hosts with status codes
cat all-subdomains.txt | httpx -silent -o alive.txt

# Specific ports
cat all-subdomains.txt | httpx -ports 80,443,8080,8443,8000,3000 -silent
```

### Port Scanning

```bash
# Fast scan (top 1000 ports)
nmap -sV --open -T4 -oA scan-fast 1.2.3.4

# Full port scan on key targets
nmap -p- -sV --open -T4 -oA scan-full 1.2.3.4

# Common bug bounty ports
nmap -p 21,22,23,25,80,443,445,1433,1521,3306,3389,5432,5900,6379,8080,8443,8888,9200,27017 target.com

# UDP scan (slower)
nmap -sU --top-ports 100 target.com
```

### Technology Fingerprinting

```bash
# WhatWeb
whatweb -a 3 https://target.com

# Wappalyzer CLI
wappalyzer https://target.com

# httpx with tech detect
httpx -u https://target.com -tech-detect -json

# Manual: check headers
curl -sI https://target.com | grep -i "server\|x-powered-by\|x-generator\|x-aspnet"
```

## Layer 3: Intelligence Gathering

### Wayback Machine / Historical URLs

```bash
# All URLs ever crawled for domain
gau target.com --subs > gau-urls.txt

# Wayback specifically
waybackurls target.com > wayback-urls.txt

# Filter for interesting patterns
cat gau-urls.txt | grep -E "\.(php|asp|aspx|jsp|json|xml|sql|backup|bak|log|env|config)" > interesting-urls.txt
cat gau-urls.txt | grep -E "(admin|api|internal|debug|test|dev|backup)" >> interesting-urls.txt

# Extract parameters
cat gau-urls.txt | grep "?" | cut -d? -f2 | sort -u | tr '&' '\n' | cut -d= -f1 | sort -u
```

### JavaScript Mining

```bash
# Download and analyze JS files
# (see js-analysis.md for details)
gau target.com | grep "\.js$" | sort -u | xargs -I{} curl -s {} | linkfinder --input - --output cli
```

### Google Dorks

```bash
site:target.com filetype:pdf
site:target.com filetype:sql
site:target.com filetype:log
site:target.com inurl:admin
site:target.com inurl:login
site:target.com "api_key"
site:target.com "password"
site:target.com ext:env
site:target.com ext:bak
```

## Recon Automation Pipeline

```bash
#!/bin/bash
TARGET=$1

echo "[*] Starting ARGUS recon for $TARGET"

# 1. Subdomain enumeration
echo "[1] Subdomain enumeration"
subfinder -d $TARGET -silent -o /tmp/subs1.txt
amass enum -passive -d $TARGET -silent -o /tmp/subs2.txt
cat /tmp/subs1.txt /tmp/subs2.txt | sort -u > subs.txt
echo "    Found: $(wc -l < subs.txt) subdomains"

# 2. HTTP probing
echo "[2] HTTP probing"
cat subs.txt | httpx -silent -status-code -title -o alive.txt
echo "    Alive: $(wc -l < alive.txt) hosts"

# 3. URL collection
echo "[3] URL collection"
cat subs.txt | gau --subs --threads 10 -o urls.txt
echo "    URLs: $(wc -l < urls.txt)"

# 4. JS file extraction
echo "[4] JS analysis"
cat urls.txt | grep "\.js$" | sort -u > js-files.txt
cat js-files.txt | xargs -P 5 -I{} sh -c 'curl -sk {} | python3 linkfinder.py --input - --output cli 2>/dev/null' >> extracted-endpoints.txt

# 5. Secret scanning
echo "[5] Secret scanning"
cat js-files.txt | xargs -P 5 -I{} curl -sk {} | grep -E "api_key|secret|password|token|credentials" >> potential-secrets.txt

echo "[*] Recon complete!"
echo "    subs.txt: $(wc -l < subs.txt)"
echo "    alive.txt: $(wc -l < alive.txt)"
echo "    urls.txt: $(wc -l < urls.txt)"
```

## Output Organization

```
recon/
├── target.com/
│   ├── subs.txt          # all subdomains
│   ├── alive.txt         # live HTTP hosts with tech stack
│   ├── urls.txt          # all historical URLs
│   ├── js-files.txt      # all JS files found
│   ├── params.txt        # all parameters extracted
│   ├── interesting.txt   # filtered high-value targets
│   └── screenshots/      # httpx screenshots
```
