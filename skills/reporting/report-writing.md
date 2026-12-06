# Reporting: Writing Bug Reports That Get Paid

## The Anatomy of a Great Report

A great report answers five questions instantly:
1. **What is the bug?** (clear, specific title)
2. **How bad is it?** (severity with justification)
3. **How do I reproduce it?** (exact steps)
4. **Why does it matter?** (business impact)
5. **How do I fix it?** (actionable remediation)

## Report Structure

```
Title: [Vuln Type] in [Component] allows [Impact]

Severity: Critical / High / Medium / Low

Summary:
One paragraph. What the bug is, where it exists, what an attacker
can do with it, and the worst-case impact.

CVSS Score: (optional but adds credibility)
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H

Steps to Reproduce:
1. Navigate to https://target.com/endpoint
2. Intercept the request with Burp Suite
3. Modify parameter X to: ...
4. Observe: response contains...
5. Confirm: access to Y is now possible

Proof of Concept:
[Request/response, screenshots, video]

Impact:
Specific, business-relevant consequences:
- An unauthenticated attacker can...
- This allows access to [X customer records / PII / financial data]
- Estimated [N] users / accounts are affected

Affected URL/Endpoint:
https://target.com/api/v1/resource

Affected Parameter/Component:
The 'id' parameter in the GET /api/v1/resource?id=X endpoint

Remediation:
1. [Short-term fix]: Validate that [user X can only access their own resources]
2. [Long-term fix]: Implement proper authorization middleware that checks...

References:
- OWASP IDOR: https://owasp.org/www-project-web-security-testing-guide/...
- CWE-284: Improper Access Control
```

## Title Formulas

```
[IDOR] Accessing Other Users' Account Data via /api/v1/users/:id
[Stored XSS] in Profile Bio Field Allows Session Hijacking
[SSRF] via PDF Generator Exposes AWS Metadata Endpoint
[SQLi] in Search Endpoint Allows Full Database Dump
[Auth Bypass] in Password Reset Flow Allows Account Takeover
[Mass Assignment] via /api/user/update Allows Privilege Escalation to Admin
[Race Condition] in Coupon Code Redemption Allows Infinite Uses
[CORS Misconfiguration] on api.target.com Allows Cross-Origin Data Theft
```

## Impact Statement Templates

```
# IDOR
An authenticated attacker can access, modify, or delete the data of any
user account by enumerating the [id] parameter. This exposes [PII / payment
data / API keys] for all [N] registered users.

# XSS (Stored)
A malicious user can inject JavaScript that executes in the browsers of
all users who view the [component]. This can be used to steal session
cookies, perform actions as the victim, or redirect to phishing pages.

# SSRF
An unauthenticated attacker can make the application server issue HTTP
requests to internal infrastructure. This exposed the AWS metadata endpoint
at 169.254.169.254, which returned [IAM role credentials / instance data].

# RCE
An attacker can execute arbitrary OS commands as the [user] process on the
server. This provides full access to the underlying host, including all data,
credentials, and the ability to pivot to internal infrastructure.

# SQLi
An attacker can extract the entire contents of the database, including
user credentials, payment card data, and all business data. This may also
allow write operations, potentially modifying or destroying data.
```

## Evidence Hygiene

```
Screenshots:
- Full-page screenshots showing the vulnerable state
- Annotate what to look at (red arrows/boxes)
- Include both the request and response

Burp Suite:
- Include full raw request and response (use "Copy as curl" for easy repro)
- Highlight the injected parameter and the malicious response

Video PoC:
- 1-3 minute screen recording
- Narrate what you're doing
- Show the full attack chain
- Good for complex multi-step exploits

Network Traffic:
- For XSS: show the exfiltration request arriving at attacker.com
- For SSRF: show the collaborator callback
- For XXE: show the OOB DNS lookup
```

## Common Report Mistakes to Avoid

```
✗ "This endpoint might be vulnerable" → ✓ Confirm it IS vulnerable
✗ "An attacker could..." → ✓ "An attacker with no special access CAN..."
✗ No reproduction steps → ✓ Exact numbered steps, reproducible by anyone
✗ Vague impact ("sensitive data exposed") → ✓ Specific ("user passwords, DOB, phone numbers")
✗ Sending before fully testing → ✓ Test completely first; don't update 5 times
✗ Over-scoped (testing outside boundaries) → ✓ Stay strictly in scope
✗ Testing destructive payloads (drop table) → ✓ Use read-only PoC only
✗ Generic title → ✓ Specific title explaining what, where, impact
✗ No remediation → ✓ Always include fix suggestion
```

## Severity Justification

ALWAYS explain why you chose your severity:

```
# Good severity reasoning
Severity: Critical

CVSS Base Score: 9.8
AV:N (network-accessible)
AC:L (no special conditions)
PR:N (unauthenticated)
UI:N (no victim interaction)
S:C (scope changed, all users affected)
C:H (complete confidentiality breach)
I:H (write access to all data)
A:H (can destroy all data)

This is Critical because:
1. No authentication required
2. All user data is accessible
3. The attacker needs only network access
4. Impact affects the confidentiality of all users' PII

# Not this:
Severity: Critical
"I think this is critical because it looks bad"
```
