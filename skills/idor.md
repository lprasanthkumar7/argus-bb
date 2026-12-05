# Skill: IDOR (Insecure Direct Object Reference) / BOLA

## Why It Pays
IDOR is the #1 most reported vulnerability class on HackerOne.
When it touches sensitive data or actions → High/Critical.
When it's just your own data → Not worth reporting.

**Key rule:** IDOR only matters if you can access/modify ANOTHER user's resources.

## IDOR Types

### Read IDOR (data exposure)
Access another user's private data: messages, orders, PII, files

### Write IDOR (action on behalf of another user)
Modify/delete another user's data, change their settings, take over their account

### Blind IDOR
You can trigger an action on another user's resource but can't see the response
(still pays if the action has impact — e.g., delete their account, modify their settings)

## Finding IDORs — Methodology

### Step 1: Create Two Test Accounts
```
Account A: attacker (you)
Account B: victim (second email)
```

### Step 2: Map All Object References
Intercept ALL requests and note every ID in:
- URL paths: `/users/ID`, `/orders/ID`, `/files/ID`
- Query params: `?user_id=ID&invoice=ID`
- POST body: `{"account_id": ID, "report_id": ID}`
- Headers: `X-User-ID: ID`
- Cookies: `user_session=...` (decode JWT, check user_id claim)
- GraphQL: `user(id: ID)`, `order(uuid: ID)`

### Step 3: Test Each ID
Using Account A's session, try to access Account B's resources:
```bash
# Original (Account A's data)
GET /api/invoices/10045

# IDOR attempt (Account B's invoice)
GET /api/invoices/10046
GET /api/invoices/10044
```

### Step 4: Check Response
- 200 + Account B's data = **confirmed IDOR**
- 403/401 = properly protected
- 200 + empty = look harder, might be a blind IDOR
- 500 error = investigate further, may be a code path issue

## High-Value IDOR Targets

### Financial
```
GET /api/v1/invoices/{id}        # Invoice data
GET /api/v1/payments/{id}        # Payment details
GET /api/v1/transactions/{id}    # Transaction history
GET /api/v1/payout/{id}          # Payout info
POST /api/v1/refund/{id}         # Trigger refund on other's order
```

### Account / Identity
```
GET /api/v1/users/{id}           # Full user profile
PUT /api/v1/users/{id}           # Modify another user's profile
GET /api/v1/sessions/{id}        # Active sessions
DELETE /api/v1/sessions/{id}     # Log out another user
POST /api/v1/users/{id}/verify   # Verify another's email
```

### Private Content
```
GET /api/v1/messages/{id}        # Private messages
GET /api/v1/files/{id}           # Private files
GET /api/v1/documents/{id}       # Private documents
GET /api/v1/notes/{id}           # Private notes
```

### Admin-Level
```
GET /api/v1/admin/users/{id}     # Admin endpoints
PUT /api/v1/admin/users/{id}/role  # Change user role
DELETE /api/v1/users/{id}        # Delete another user
POST /api/v1/users/{id}/ban      # Ban another user
```

## UUID / Hash IDORs
Don't give up just because IDs are UUIDs or hashes.
```bash
# 1. Find the UUID from public-facing pages
#    (profile URLs, shared links, emails, sitemap.xml)
# 2. Try that UUID in protected endpoints
# 3. Check API responses for other users' UUIDs in your own data
#    (e.g., your order response mentions seller's UUID → try it)

# Hash IDORs: check if the hash is predictable
# MD5(user_id) or SHA1(email) → compute it
echo -n "victim@email.com" | md5sum
```

## IDOR via HTTP Method Switching
```bash
# If GET is blocked, try:
POST /api/users/OTHER_ID
PUT /api/users/OTHER_ID
PATCH /api/users/OTHER_ID
DELETE /api/users/OTHER_ID
HEAD /api/users/OTHER_ID
```

## Mass Assignment IDOR
```bash
# Add extra fields to your own update request
PATCH /api/v1/profile
{"name": "attacker", "user_id": 999, "role": "admin", "account_id": OTHER_ID}

# Some backends will process the extra fields
```

## Tools
```bash
# Autorize (Burp extension) — automatically tests every request with victim's cookies
# Automate IDOR testing:
ffuf -u https://target.com/api/users/FUZZ \
  -H "Cookie: session=ATTACKER_SESSION" \
  -w ids.txt \
  -mc 200

# Generate sequential IDs wordlist
python3 -c "print('\n'.join(str(i) for i in range(1,10000)))" > ids.txt
```

## Impact Statement Template
> "An authenticated attacker can access/modify any other user's [resource] by 
> changing the [parameter] in the request. Using Account A's session, we accessed
> Account B's [private data/invoices/messages], confirming this is not limited
> to the attacker's own objects. All [N] users on the platform are affected."
