# HackerOne Report Writing

## HackerOne-Specific Guidelines

H1 triagers see thousands of reports. The difference between a fast high payout and a week-long back-and-forth is report quality. These rules reflect patterns from disclosed H1 reports.

## H1 Report Structure

### Title (Rendered as H1 in report)

**Formula**: `[Vuln type] in [feature/endpoint] [allows/leads to/enables] [specific impact]`

**Good examples**:
- `IDOR in /api/v2/orders/{id} allows reading other users' full order history including payment details`
- `Stored XSS in company name field triggers for all admins viewing the user list`
- `SSRF via webhook URL reaches AWS metadata and returns IAM credentials`
- `Account takeover via OAuth authorization code theft using open redirect on login.example.com`

**Bad examples** (H1 auto-triages these lower):
- `XSS vulnerability found`
- `SQL Injection`
- `Security issue in API`

### Severity Field

H1 uses CVSS 3.0. Set it accurately — inflated severity is a red flag for triagers.

For anything Critical or High, include the CVSS vector string in the report body:
`CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (9.1)`

### Weakness

Pick the most accurate CWE:
- XSS → CWE-79
- SQLi → CWE-89
- SSRF → CWE-918
- IDOR → CWE-639 (broken authorization)
- Path traversal → CWE-22
- Hardcoded creds → CWE-798
- RCE via deserialization → CWE-502
- Open redirect → CWE-601
- CSRF → CWE-352
- XXE → CWE-611

## H1 Markdown Template

```markdown
## Summary

[2-3 sentences: what is the vulnerability, where is it, what can an attacker do]

An attacker with [no account / a standard account / access to X] can [specific 
action] via [specific mechanism] resulting in [specific impact such as: 
reading all user emails, taking over accounts, executing code on the server].

## Vulnerability Details

**Endpoint**: `https://www.target.com/api/v2/resource`
**Parameter**: `user_id`  
**Method**: `GET`
**Auth required**: Yes (any authenticated user)

## Steps To Reproduce

1. Create Account A (attacker) and Account B (victim) using the registration 
   flow at `https://target.com/register`
2. Log into Account A. Note your session token from browser DevTools → 
   Application → Cookies
3. Log into Account B. Navigate to your profile and note your `user_id` from 
   the URL: `https://target.com/profile/12345`
4. Using Account A's session, send the following request:

```http
GET /api/v2/users/12345/private-data HTTP/1.1
Host: target.com
Authorization: Bearer ACCOUNT_A_SESSION_TOKEN
```

5. Observe the response returns Account B's private data:

```json
{
  "email": "victim@example.com",
  "phone_number": "+1-555-XXXX",
  "home_address": "123 Victim Street"
}
```

## Proof of Concept

**curl command** (replace tokens and IDs):

```bash
# Get Account B's private data using Account A's credentials
curl -s \
  -H "Authorization: Bearer ACCOUNT_A_TOKEN" \
  "https://target.com/api/v2/users/ACCOUNT_B_ID/private-data" \
  | python3 -m json.tool
```

**Expected response**:
```json
{
  "email": "[victim email - redacted]",
  "phone_number": "[victim phone - redacted]",  
  "home_address": "[victim address - redacted]"
}
```

[Attach screenshot: Burp Repeater showing Account A's token in request and Account B's data in response]

## Impact

An authenticated attacker can enumerate all user IDs (they are sequential integers starting at 1) and mass-exfiltrate private data for all users on the platform.

Specifically, the attacker can retrieve:
- Email addresses
- Phone numbers  
- Home addresses
- [Any other sensitive fields visible in response]

**Affected users**: All registered users (~500k based on the highest user ID observed)
**Attack complexity**: Low — simple script iterating user IDs 1 to N
**Rate limiting**: None observed during testing

## Suggested Fix

The `/api/v2/users/{id}/private-data` endpoint should verify that the authenticated user's ID matches the requested resource ID before returning data:

```python
# Example fix (pseudocode)
if request.user.id != requested_user_id:
    return 403 Forbidden
```

Alternatively, derive the user ID from the session token rather than accepting it as a URL parameter.
```

## Common H1 Triager Rejections and How to Avoid Them

| Rejection Reason | Prevention |
|-----------------|------------|
| "Self-XSS" | Show JS executes in victim's context, not your own |
| "Need steps to reproduce" | Write steps as if for a stranger — be specific |
| "Informational only" | Add concrete impact section with attacker capability |
| "Known issue" | Check H1 program's public reports first |
| "Out of scope" | Verify scope before submitting |
| "Missing CVSS" | Add CVSS vector for critical/high |
| "Duplicate" | Search program's disclosed reports for similar issues |
| "Cannot reproduce" | Test from clean browser before submitting |

## Post-Submission Etiquette

**Wait time by program**: 
- Public programs: 7-30 days typical
- Private programs: 3-15 days typical

**When to follow up**: Only after stated SLA has passed

**Good follow-up**:
> "Following up as the SLA for initial triage has passed. Happy to provide 
> additional information if that would be helpful."

**Bad follow-up** (damages your reputation):
> "Why haven't you responded?? This is critical!!!"

**Responding to triager questions**:
- Answer within 24 hours
- Be polite even if assessment seems wrong
- If closed incorrectly, provide additional evidence calmly

## H1 Program Signals

Good signals in a program:
- Average time to bounty < 30 days
- Hall of fame with many hunters
- Disclosed reports showing variety of vuln types
- Active program with recent activity
- Quick first response SLA

Red flags:
- Many "informational" or "N/A" resolutions
- Low reward amounts relative to scope
- No disclosed reports
- Last active > 6 months ago
