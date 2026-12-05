# Skill: PII Exposure (Mass Data Leaks)

## Why This Is The Golden Goose
PII leaks are:
- **Easier to find** than RCE or SQLi
- **Paid as Critical** at most programs following platform standards
- **Undeniable impact** — you show real user data, game over
- Programs MUST fix them (regulatory risk: GDPR, CCPA)

A mass PII leak (names + emails + phone numbers of thousands of users)
= Critical severity = $5,000 to $50,000+ at major programs.

## What Counts as PII

### Critical PII (always critical severity)
- Full name + email + phone number (combination)
- Government IDs (SSN, passport, driver's license)
- Payment card data (even partial)
- Medical/health records
- Private messages / conversations
- Location history
- Biometric data

### High PII
- Email addresses (mass, belonging to other users)
- Phone numbers of other users
- Home addresses
- Date of birth
- IP address history

### Medium PII (context-dependent)
- Username of private accounts
- Profile data the user set to private

## Where to Hunt PII Leaks

### API Endpoints
```bash
# Try IDOR on user IDs — change your ID to someone else's
GET /api/v1/users/1337        # Try sequential IDs
GET /api/v1/profile/OTHERUSERID
GET /api/v1/account/details

# Admin endpoints accessible without auth
GET /api/admin/users
GET /api/admin/export
GET /api/internal/users/list
GET /api/v1/users?limit=10000   # Broken pagination
GET /api/v1/members/all

# Export features
GET /api/export/users.csv
GET /api/reports/users
POST /api/export { "type": "users", "format": "csv" }
```

### Broken Object Level Auth (BOLA/IDOR)
```bash
# Your account ID: 12345
# Try: 12344, 12346, 1, 2, 3, 100, 99999
GET /users/12344/profile
GET /orders/OTHER_ORDER_ID
GET /invoices/SEQUENTIAL_ID
GET /tickets/GUESSABLE_ID

# UUID IDORs — try other UUIDs from public pages
GET /api/users/550e8400-e29b-41d4-a716-446655440000
```

### GraphQL
```graphql
# Introspection to find user data types
{ __schema { types { name fields { name } } } }

# Query other users
{ user(id: 2) { email phone address privateData } }

# Batch IDOR
{ user1: user(id:1){email} user2: user(id:2){email} user3: user(id:3){email} }
```

### Misconfigured S3 / Cloud Storage
```bash
# Try company-related bucket names
aws s3 ls s3://companyname-users --no-sign-request
aws s3 ls s3://companyname-backup --no-sign-request
aws s3 ls s3://companyname-exports --no-sign-request
aws s3 ls s3://companyname-prod --no-sign-request

# Check public access
curl https://companyname.s3.amazonaws.com/
curl https://companyname-users.s3.amazonaws.com/users.csv
```

### Response Leakage
```bash
# Check if API returns extra fields beyond what UI shows
# Compare raw API response vs what the app displays
# Look for: ssn, dob, full_name, phone, address in JSON

# Autocomplete endpoints often leak user emails
GET /api/search/users?q=a
GET /api/autocomplete?term=john&type=user

# Admin-level data returned to regular users
GET /api/v1/me   # Does it return other users' data in related fields?
```

### GraphQL & REST Verbose Errors
```bash
# Error messages sometimes include user data
POST /graphql with malformed query
# Check if stack traces reveal DB structure with real data
```

## Exploitation — Proving Mass Impact

### Step 1: Find one user's data exposed
### Step 2: Prove it's not just your own data
```bash
# Create two accounts, check if account A can see account B's PII
# Or: use a disclosed email from the app's own marketing/footer
```
### Step 3: Estimate scale
```bash
# Check pagination / total count in response
{ "total": 2847593, "data": [...] }  # This tells you scale
# Try: ?limit=100 or &per_page=1000
```
### Step 4: Show 3-5 real examples (blur in report, unblur in private attachment)

## Impact Statement Template
> "An unauthenticated/authenticated attacker can enumerate the full user database
> via the /api/v1/users endpoint, retrieving names, email addresses, and phone
> numbers of all [X] registered users. This represents a mass PII leak affecting
> all users of the platform, with significant GDPR/CCPA regulatory exposure."

## Real Paid Reports
- HackerOne #962850 — Mass PII via IDOR → $10,000
- HackerOne #798707 — S3 bucket user data → $6,000
- HackerOne #125980 — GraphQL mass user enumeration → $7,500
