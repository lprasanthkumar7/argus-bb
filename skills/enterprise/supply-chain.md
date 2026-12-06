# Supply Chain Recon

## What Is Supply Chain Attack Surface?

Bug bounty programs increasingly include supply chain vectors:
- NPM/PyPI/RubyGems packages they maintain
- GitHub Actions workflows they run
- Third-party services integrated into their product
- CDN assets they serve from external hosts
- Subdomain delegation to SaaS providers

## 1. Package Registry Recon

```bash
# Find NPM packages owned by target
# Method 1: npm.js search
curl "https://registry.npmjs.org/-/v1/search?text=maintainer:company_github_username&size=100" \
  | python3 -m json.tool | grep '"name"'

# Method 2: npm profile
curl "https://www.npmjs.com/~company_username" | grep "data-package"

# Check if package names are squattable
npm show target-core 2>&1 | grep -i "not found\|404"  # Namespace squatting opportunity

# PyPI packages
curl "https://pypi.org/pypi/target-sdk/json" 2>/dev/null | python3 -m json.tool | head -20
# Search: https://pypi.org/search/?q=target+company

# Gem packages (Ruby)
gem search --remote "target" | head -20
```

## 2. Dependency Confusion Attack

```bash
# Find internal package names from public sources:
# 1. package.json in public GitHub repos
# 2. Error messages in JS source ("Cannot find module 'internal-auth'")
# 3. Job postings mentioning internal tools

# Check if internal package name exists on public registry
npm install @company/internal-auth  # If 404 → potential squatting opportunity

# Classic dependency confusion:
# Target uses @company/internal-lib from internal npm registry
# Attacker publishes @company/internal-lib to public npm with higher version
# If registry resolution is not configured correctly → public package wins

# npm check for private package names from package-lock.json
cat package-lock.json | python3 -c "
import sys, json
data = json.load(sys.stdin)
for pkg in data.get('dependencies', {}):
    print(pkg)
" | grep "@company/"
```

## 3. GitHub Actions Supply Chain

```bash
# Find target's GitHub org
# Look for: https://github.com/company-name

# Enumerate public repositories
curl "https://api.github.com/orgs/COMPANY/repos?per_page=100&type=public" \
  | python3 -m json.tool | grep '"full_name"'

# Find GitHub Actions workflows
# Look for unpinned actions (sha vs tag)
# BAD (vulnerable to tag hijack):
# uses: actions/checkout@v3

# GOOD (safe):
# uses: actions/checkout@ac593985615ec2ede58e132d2e21d2b1cbd6127c

# Grep for unpinned actions
find .github/workflows -name "*.yml" -exec grep -l "uses:.*@v" {} \;

# Find self-hosted runners (sensitive)
grep -r "runs-on: self-hosted" .github/workflows/

# Check for secrets in workflow files
grep -r "password\|token\|secret\|key" .github/workflows/ -i
grep -r "\${{ secrets\." .github/workflows/

# GITHUB_TOKEN scope check
grep -r "permissions:" .github/workflows/
```

## 4. Third-Party Service Recon

```bash
# Find third-party services from JS files
grep -r "cdn\.\|\.cdn\.\|static\.\|assets\." js-files/ | grep "src=\|href=" | \
  grep -oP "https?://[^\"']+" | sort -u

# Check if CDN domains are still controlled by target
# (Subdomain takeover via CDN delegation)
host assets.target.com  # Does it resolve to unclaimed CDN?

# Common third-party integrations to check:
# Intercom, Zendesk, Drift, HubSpot widgets in frontend
# Check if their custom domains are configured correctly

# Identify analytics/tracking services
grep -rP "(segment|mixpanel|amplitude|heap|fullstory|hotjar|gainsight)" js-files/ -i | head

# S3 buckets serving assets
grep -r "s3\.amazonaws\.com\|s3-" js-files/ | grep -oP "https?://[^\"']+" | sort -u

# Check if S3 buckets are publicly accessible
for bucket_url in $(grep -r "s3\.amazonaws\.com" js-files/ | grep -oP "https://[^/\"']+"); do
    status=$(curl -s -o /dev/null -w "%{http_code}" "$bucket_url/")
    echo "$status $bucket_url"
done
```

## 5. Git History Mining

```bash
# Find exposed .git repositories
curl -s "https://target.com/.git/config"
curl -s "https://target.com/.git/HEAD"

# If .git is exposed, dump the full repo
git-dumper https://target.com/.git/ ./target-git-dump/

# Search git history for secrets
cd target-git-dump/
git log --all --oneline | head -50
git log --all --diff-filter=D --summary | grep "delete\|password\|secret\|key" | head -20

# trufflehog on git history
trufflehog git file://./target-git-dump/ --only-verified

# gitleaks on directory
gitleaks detect -s ./target-git-dump/ -v
```

## 6. Subdomain Delegation to SaaS

```bash
# Find subdomains pointing to SaaS platforms
# These can be taken over if service account is cancelled/deleted

SUBDOMAINS="all-subdomains.txt"

while IFS= read -r subdomain; do
    # Get CNAME chain
    cname=$(host -t CNAME "$subdomain" 2>/dev/null | grep "alias" | awk '{print $NF}')
    if [[ -n "$cname" ]]; then
        # Check against known SaaS fingerprints
        for saas in "github.io" "herokuapp.com" "azurewebsites.net" "shopify.com" "zendesk.com" \
                    "fastly.net" "cloudfront.net" "s3.amazonaws.com" "ghost.io" "netlify.app"; do
            if echo "$cname" | grep -q "$saas"; then
                # Check if the target resource still exists
                status=$(curl -s -o /dev/null -w "%{http_code}" "https://$subdomain" 2>/dev/null)
                echo "SaaS delegation: $subdomain → $cname (HTTP: $status)"
            fi
        done
    fi
done < "$SUBDOMAINS"
```

## 7. Source Code Intelligence

```bash
# GitHub code search for target's internal domains/packages
# (Must do manually via GitHub UI or API)

# Search for:
# "internal.target.com"           → Internal infrastructure exposure
# "@target-company/internal"      → Private package names
# "AKIA" "target.com"             → AWS keys near target references

# GitLab/Bitbucket search
# GitLab: https://gitlab.com/search?search=target.com&scope=blobs
# Bitbucket: https://bitbucket.org/repo/all?search=target.com

# Public Gists
curl "https://api.github.com/search/code?q=target.com+password&sort=indexed" \
  -H "Authorization: token GITHUB_TOKEN"
```

## Impact of Supply Chain Findings

| Finding | Severity | Impact |
|---------|----------|--------|
| Dependency confusion (high version) | Critical | RCE via build pipeline |
| Exposed .git with secrets | Critical | API key/password theft |
| Subdomain takeover via SaaS | High | Session hijacking, phishing |
| Unpinned GitHub Action hijack | High | Pipeline RCE, secret theft |
| CDN domain takeover | High | XSS, content hijacking |
| Leaked NPM token | Critical | Package publish access |
| Package squatting | High | Potential code execution |
| GitHub Actions GITHUB_TOKEN | Medium | Repo write access |

## Tools

```bash
confused     - Dependency confusion testing tool
git-dumper   - Dump exposed .git repos
trufflehog   - Secret scanning in git history
gitleaks     - Secret detection in git repos
subjack      - Subdomain takeover detection
subzy        - Subdomain takeover detection (fingerprints)
nuclei       - Template-based detection (uses takeover templates)
```
