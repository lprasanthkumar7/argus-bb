# Skill: PII Exposure (The Golden Goose)

## Why This Is Tier 1
Mass PII exposure pays the same as RCE at Critical but is 10x easier to find.
If you can extract bulk user records, you have a Critical. Period.

## Where PII Hides

### 1. Broken Object Level Authorization (BOLA/IDOR)
```bash
# Change your user ID to other IDs
GET /api/users/12345/profile  → try /api/users/12344, /12346
GET /api/account?id=abc-123   → enumerate other UUIDs

# Admin endpoints often forgotten
GET /api/admin/users          → list all users?
GET /api/admin/export         → CSV of all users?
GET /api/v1/users?page=1&limit=100  → pagination attack
```

### 2. GraphQL Mass Extraction
```graphql
{
  users(first: 1000) {
    nodes {
      id email firstName lastName phone address dateOfBirth
    }
  }
}

# Or try allUsers, listUsers, searchUsers
```

### 3. Autocomplete/Search Endpoints
```bash
# User search leaking full objects
GET /api/search/users?q=a    → returns 50 full user objects?
GET /api/users/suggest?name= → empty search = all users?
```

### 4. Export Features
```bash
GET /api/export/users.csv
GET /api/reports/members
POST /api/data-export {"type": "users", "format": "json"}
```

### 5. S3 Buckets
```bash
# Guess S3 bucket names
aws s3 ls s3://company-users --no-sign-request
aws s3 ls s3://company-backup --no-sign-request
aws s3 ls s3://companyname-data --no-sign-request
```

## Proving Mass Impact (Critical)
1. Show you accessed ANOTHER user's data (not your own)
2. Prove it's scalable: show page 1 AND page 10 of results
3. Count the records: "I confirmed access to 50,000+ user records"
4. Show data sensitivity: "Records include: name, email, phone, DOB, home address"

## Impact Statement Template
"An authenticated attacker can extract full PII records for all [N] users by iterating the `/api/users` endpoint with sequential IDs. Each record contains: name, email, phone, address, date of birth. This constitutes a GDPR/CCPA data breach. I demonstrated access to [X] records before stopping."

## Report Structure for PII
1. Title: [Critical] BOLA in /api/users/{id} allows extraction of all user PII
2. Impact: Show number of affected users, data types, regulatory implications
3. PoC: Request/response showing YOUR token accessing OTHER user's data
4. Scale proof: Show it works on IDs 1 through 10 (not just your own)