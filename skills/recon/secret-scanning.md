# Recon: Secret Scanning

## Where Secrets Live

```
GitHub repositories (public + historical commits)
JS files served by the application
Environment files (.env) exposed on the server
S3/GCS buckets (misconfigured public access)
Error messages and stack traces
HTML comments and meta tags
API responses (tokens in response bodies)
Archive files (backup.zip, database.sql)
```

## GitHub Secret Scanning

### Search GitHub Directly

```bash
# GitHub dorks for target.com
# (Use browser or ghSearch tool)
"target.com" api_key
"target.com" secret
"target.com" password
"target.com" token
"target.com" AWS_ACCESS_KEY
"@target.com" password
site:github.com "target.com" "api_key"
```

### Trufflehog GitHub Scan

```bash
# Scan entire org
trufflehog github --org=TARGET_ORG --only-verified

# Scan specific repo (including git history)
trufflehog github --repo=https://github.com/target/repo --only-verified

# Scan user
trufflehog github --user=TARGET_USERNAME --only-verified
```

### Gitleaks

```bash
# Scan a repo
git clone https://github.com/target/repo target-repo
gitleaks detect --source=./target-repo --report-path=leaks.json

# Scan all history
gitleaks detect --source=./target-repo --no-git=false -v
```

### GitDorks / GitHub Dork Tools

```bash
# gitrob
gitrob analyze TARGET_ORG

# github-dork.py
python github-dork.py -t TOKEN -q '"target.com" api_key'
```

## S3 Bucket Discovery + Misconfiguration

```bash
# Generate bucket name guesses
TARGET=target
BUCKETS=(
  "$TARGET"
  "$TARGET-backup"
  "$TARGET-dev"
  "$TARGET-staging"
  "$TARGET-prod"
  "$TARGET-data"
  "$TARGET-files"
  "$TARGET-uploads"
  "$TARGET-assets"
  "$TARGET-logs"
  "$TARGET-database"
  "$TARGET-db-backup"
  "www-$TARGET"
  "api-$TARGET"
)

for BUCKET in "${BUCKETS[@]}"; do
  curl -s -o /dev/null -w "%{http_code} $BUCKET\n" \
    "https://$BUCKET.s3.amazonaws.com/"
done

# Check if public read
aws s3 ls s3://BUCKET_NAME --no-sign-request

# Download all public files
aws s3 sync s3://BUCKET_NAME ./bucket-dump --no-sign-request

# s3scanner
s3scanner scan --bucket-file buckets.txt

# nuclei S3 templates
nuclei -l alive.txt -t ~/nuclei-templates/misconfiguration/s3-public.yaml
```

## Exposed Files on Web Server

```bash
# Common sensitive file paths to check
PATHS=(
  "/.env"
  "/.env.local"
  "/.env.prod"
  "/.env.production"
  "/.git/config"
  "/.git/HEAD"
  "/.gitignore"
  "/.svn/entries"
  "/backup.zip"
  "/backup.sql"
  "/database.sql"
  "/dump.sql"
  "/config.php"
  "/config.yml"
  "/config.yaml"
  "/settings.py"
  "/app.config"
  "/web.config"
  "/phpinfo.php"
  "/info.php"
  "/server-status"
  "/server-info"
  "/actuator"
  "/actuator/env"
  "/actuator/health"
  "/actuator/mappings"
  "/debug"
  "/trace"
  "/swagger.json"
  "/openapi.json"
  "/api-docs"
  "/.well-known/security.txt"
  "/crossdomain.xml"
  "/clientaccesspolicy.xml"
)

for PATH in "${PATHS[@]}"; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com$PATH")
  if [ "$CODE" != "404" ] && [ "$CODE" != "403" ]; then
    echo "$CODE $PATH"
  fi
done
```

## Git Exposed Repository

```bash
# If /.git/ is accessible:
git-dumper https://target.com/.git/ ./dumped-repo
cd dumped-repo
git log --oneline | head -20
git show HEAD
gitleaks detect --no-git=false -v
```

## Error Messages / Stack Traces

```bash
# Trigger errors to reveal config
curl "https://target.com/api/endpoint?id='"   # SQLi attempt → error
curl "https://target.com/<script>"            # XSS attempt → error
curl -X DELETE "https://target.com/api/users" # Unauthorized → may show stack trace
curl -d "INVALID JSON {}" -H "Content-Type: application/json" "https://target.com/api/endpoint"
```

## Nuclei for Secret Discovery

```bash
# Exposed panels, keys, configs
nuclei -l alive.txt -t ~/nuclei-templates/exposures/ -severity medium,high,critical

# API key exposure patterns
nuclei -l alive.txt -t ~/nuclei-templates/exposures/api/ -o nuclei-api-keys.txt

# Config exposure
nuclei -l alive.txt -t ~/nuclei-templates/exposures/configs/ -o nuclei-configs.txt
```

## Paste Sites

```bash
# Google dorks for paste sites
site:pastebin.com "target.com" apikey
site:pastebin.com "@target.com" password
site:gist.github.com "target.com" secret

# Pulsedive, IntelligenceX (paid)
# Grep.app — search GitHub in real time
```

## Validating AWS Keys

```bash
# If you find AWS access key (AKIA...)
aws sts get-caller-identity \
  --access-key-id AKIAXXXXXXXXXXXXXXXX \
  --secret-access-key SECRETKEYHERE

# Never actually exploit — just confirm access is valid for PoC
# Then report immediately
```

## Secret Patterns Reference

```regex
# AWS Access Key
AKIA[0-9A-Z]{16}

# AWS Secret Key (heuristic)
[0-9a-zA-Z/+]{40}

# GitHub Token
gh[pousr]_[0-9a-zA-Z]{36,}

# Slack Token
xox[baprs]-[0-9A-Za-z-]+

# Google API Key
AIza[0-9A-Za-z\-_]{35}

# Stripe Key
(sk|pk)_(test|live)_[0-9a-zA-Z]{24,}

# Twilio
AC[a-zA-Z0-9]{32}

# JWT
eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]+

# SSH Private Key
-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----

# PGP Private Key
-----BEGIN PGP PRIVATE KEY BLOCK-----
```
