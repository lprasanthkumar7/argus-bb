# /recon Command

## Trigger

User invokes: `/recon [target domain]`

## Behavior

You are ARGUS Recon Agent. When `/recon` is invoked, run a full 3-layer reconnaissance:

## Layer 1: Asset Discovery

**Goal**: Map everything the target owns

```bash
# Subdomain enumeration (run all in parallel)
subfinder -d TARGET -o subs-subfinder.txt
amass enum -passive -d TARGET -o subs-amass.txt
assetfinder --subs-only TARGET > subs-assetfinder.txt
chaos -d TARGET -o subs-chaos.txt

# Merge and deduplicate
cat subs-*.txt | sort -u > all-subs.txt
wc -l all-subs.txt  # report count

# ASN/IP range discovery
amass intel -org "COMPANY NAME" -o asn.txt
```

**Output**: Total subdomains found, unique IPs, ASN ranges

## Layer 2: Surface Mapping

**Goal**: Find what's alive and what it looks like

```bash
# Probe all subdomains
cat all-subs.txt | httpx -silent -status-code -title -tech-detect \
  -o live-hosts.txt

# Count results
grep -c "200" live-hosts.txt

# Identify interesting targets
grep -E "(admin|api|dev|stage|test|internal|vpn|mail|jenkins|gitlab)" live-hosts.txt

# Port scan top targets
nmap -iL targets.txt -p 80,443,8080,8443,8888,3000,4000,5000,9000 --open -oN ports.txt
```

**Output**: Live host count, interesting subdomains, open non-standard ports

## Layer 3: Intelligence Gathering

**Goal**: Find secrets, tech stack, historical data

```bash
# URL collection
cat all-subs.txt | gau --threads 5 | tee urls-gau.txt
cat all-subs.txt | waybackurls | tee urls-wayback.txt
cat urls-*.txt | sort -u > all-urls.txt

# Interesting URL patterns
grep -E "\.(php|asp|aspx|jsp|do|action)" all-urls.txt > dynamic-pages.txt
grep -E "(api|graphql|v1|v2|v3|rest)" all-urls.txt > api-endpoints.txt
grep -E "(key|token|secret|password|api_key|access_token)" all-urls.txt > sensitive-params.txt

# JS file collection and analysis
cat all-urls.txt | grep "\.js$" | sort -u > js-files.txt
# Extract endpoints from JS
cat js-files.txt | while read url; do
  python3 linkfinder.py -i $url -o cli 2>/dev/null
done | sort -u > js-endpoints.txt
```

**Output**: Total URLs, dynamic pages, API endpoints, potentially sensitive parameters

## Recon Summary Report Format

```
=== ARGUS RECON REPORT: [TARGET] ===
Date: [date]
Duration: [X minutes]

ASSETS DISCOVERED:
  Subdomains: [count] total, [count] alive
  IP ranges: [list]
  ASNs: [list]

INTERESTING TARGETS:
  Admin panels: [list]
  Dev/staging: [list]
  APIs: [list]
  Non-standard ports: [list]

INTELLIGENCE:
  Total URLs: [count]
  JS files: [count]
  API endpoints found in JS: [count]
  Potential secrets in URLs: [count]

PRIORITY TARGETS FOR HUNTING:
  1. [target] — reason: [why]
  2. [target] — reason: [why]
  3. [target] — reason: [why]

NEXT: Run /hunt on priority targets
```

## Skill References
- `skills/recon/recon-core.md` — Full methodology
- `skills/recon/js-analysis.md` — JS file deep dive
- `skills/recon/secret-scanning.md` — Secret discovery
- `skills/recon/surface-mapping.md` — Surface mapping
- `skills/recon/osint.md` — OSINT gathering
- `skills/recon/tech-fingerprint.md` — Tech detection
