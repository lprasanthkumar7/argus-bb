# Enterprise: Cloud IAM Security Testing

## AWS IAM

### Recon (External)

```bash
# Check for public AWS resources
# 1. S3 buckets (see secret-scanning.md)
# 2. EC2 public instances (Shodan)
# 3. API Gateway endpoints
# 4. Lambda function URLs

# AWS resource exposure via DNS
dig target.com | grep "amazonaws"
dig CNAME _dmarc.target.com

# AWS service detection
curl -sI https://target.com | grep -i "x-amz\|cloudfront\|awselb"
```

### Credential Discovery

```bash
# If you find AWS credentials anywhere:
# 1. Keys in JS files
# 2. Keys in GitHub history
# 3. Keys in exposed .env files
# 4. Keys from SSRF → instance metadata

# Instance metadata (via SSRF)
http://169.254.169.254/latest/meta-data/
http://169.254.169.254/latest/meta-data/iam/security-credentials/
http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE_NAME

# IMDSv2 (newer — requires token)
# Token request:
curl -sX PUT "http://169.254.169.254/latest/api/token" \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 21600"
# Then use token in header

# GCP metadata (via SSRF)
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
# Requires header: Metadata-Flavor: Google
```

### Credential Validation (PoC Only)

```bash
# Validate found AWS credentials (read-only, don't exploit further)
aws sts get-caller-identity \
  --access-key-id AKIAXXXXXXXXXXXXXXXX \
  --secret-access-key SECRET

# Returns: Account ID, User ID, ARN
# This confirms the creds are valid → report as Critical
```

### IAM Privilege Escalation Patterns

```bash
# Common paths (if you have IAM access)
# 1. iam:CreatePolicyVersion → attach new policy with *:*
# 2. iam:SetDefaultPolicyVersion → roll back to permissive version
# 3. iam:CreateAccessKey → create keys for another user
# 4. iam:AttachUserPolicy → attach admin policy to self
# 5. iam:PassRole + lambda:CreateFunction → execute code as privileged role
# 6. sts:AssumeRole → impersonate another role
# 7. ssm:PutParameter → inject commands into Parameter Store

# Enumerate permissions (if authenticated)
aws iam get-policy-version --policy-arn ARN --version-id v1
aws iam list-attached-user-policies --user-name USERNAME
aws iam simulate-principal-policy --policy-source-arn ARN --action-names "*"

# Enumerate roles
aws iam list-roles | jq '.Roles[] | .RoleName + " - " + .Arn'

# Check trust policies (cross-account access)
aws iam get-role --role-name ROLENAME | jq '.Role.AssumeRolePolicyDocument'
```

## GCP IAM

### Recon (External)

```bash
# GCP resource discovery
# Firebase exposed: https://target.firebaseio.com/.json
curl -s "https://target.firebaseio.com/.json" | head -20

# Google Cloud Storage public buckets
curl -s "https://storage.googleapis.com/TARGET_BUCKET/
curl -sI "https://TARGET_BUCKET.storage.googleapis.com/"

# GCR (Container Registry) — check for public images
curl -s "https://gcr.io/v2/TARGET_PROJECT/tags/list"
```

### Service Account Key Exposure

```bash
# Service account keys (.json) are common in repos/configs
# Look for files containing:
"type": "service_account"
"private_key_id"
"client_email"

# Validate
gcloud auth activate-service-account --key-file=found-key.json
gcloud projects list
gcloud iam service-accounts list
```

## Azure IAM

```bash
# Check for overprivileged service principals
# Managed identity misconfigurations
# See m365-entra.md for Azure-specific testing

# From SSRF → Azure IMDS
http://169.254.169.254/metadata/instance?api-version=2021-02-01
# Header: Metadata: true

# Azure IMDS for managed identity token
http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/
# Header: Metadata: true
```

## Common Cloud Misconfigurations Checklist

```
AWS:
□ Public S3 buckets with sensitive data
□ EC2 instance metadata service v1 enabled (no-auth SSRF to get credentials)
□ IAM access keys hardcoded in code/config
□ Overprivileged IAM roles
□ Lambda with overprivileged execution role
□ RDS/DynamoDB publicly accessible
□ Security groups with 0.0.0.0/0 on sensitive ports
□ CloudTrail logging disabled
□ KMS keys with overprivileged key policies

GCP:
□ Public Cloud Storage buckets
□ Firebase real-time DB with public read/write
□ GCR container registry with public images
□ Service account keys checked into code
□ Project-level service account with owner role
□ Cloud Functions without authentication

Azure:
□ Blob containers with public access
□ Storage accounts with public access enabled
□ App Service with authentication disabled
□ Azure Functions without key/auth
□ Azure AD B2C misconfigurations
□ Overprivileged managed identities
```

## Tools

```bash
# prowler — AWS security auditing
prowler aws --region us-east-1

# ScoutSuite — multi-cloud
python3 scout.py aws --region us-east-1
python3 scout.py gcp --project TARGET_PROJECT
python3 scout.py azure

# CloudSploit — continuous cloud monitoring
# Steampipe — SQL queries against cloud APIs

# AWS-specific
# CloudMapper — visualize AWS environments
# PMapper — IAM privilege escalation paths
python3 -m principalmapper --profile PROFILE graph create
python3 -m principalmapper --profile PROFILE analysis find_paths --dst arn:aws:iam::123456789012:root
```
