# [Vulnerability Type] in [Component] Allows [Impact]

**Date**: [YYYY-MM-DD]
**Program**: [Program Name]
**Severity**: [Critical / High / Medium / Low]
**CVSS**: [score] ([vector string])
**CWE**: CWE-[XXX] ([CWE Name])
**Status**: [Draft / Submitted / Triaged / Resolved]
**Report ID**: [#XXXXXXX]

---

## Summary

[1-3 sentences: what the vulnerability is, where it exists, and what an attacker can do with it. Write for a developer who hasn't heard of this before. No jargon unless necessary.]

## Vulnerability Details

**Type**: [XSS / SSRF / IDOR / SQLi / etc.]
**Endpoint**: `[METHOD] https://target.com/path/to/endpoint`
**Parameter**: `[parameter_name]`
**Authentication Required**: [Yes / No / User / Admin]

## Steps to Reproduce

1. Log in to the application as a regular user at `https://target.com/login`
2. Navigate to `https://target.com/[path]`
3. Intercept the request with Burp Suite
4. Modify the `[parameter]` value from `[original]` to `[payload]`
5. Forward the request and observe the response
6. Notice that [describe what happens that proves the vulnerability]

## Proof of Concept

### Request
```http
[METHOD] /path/to/endpoint HTTP/1.1
Host: target.com
Cookie: session=[your-session-token]
Content-Type: application/json

{
  "param": "PAYLOAD_HERE"
}
```

### Response
```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "data": "RESPONSE_SHOWING_VULNERABILITY"
}
```

### Evidence
![Screenshot showing the vulnerability](evidence/screenshot.png)
*Caption: [Describe what the screenshot shows]*

## Impact

**Confidentiality**: [None / Low / Medium / High] — [why]
**Integrity**: [None / Low / Medium / High] — [why]
**Availability**: [None / Low / Medium / High] — [why]
**Scope**: [Unchanged / Changed]

**Attacker scenario**: [Describe a realistic attack chain. Who is the attacker, who is the victim, and what is the worst-case outcome?]

An attacker could use this vulnerability to [specific bad thing], which would result in [business impact — data breach, account takeover, financial loss, reputation damage].

## Recommended Fix

### Short Term (Immediate)
[What can be done right now to reduce risk — e.g., WAF rule, feature disable]

### Long Term (Proper Fix)
[The correct code-level or architecture fix]

**Example fix** (if applicable):
```[language]
// Before (vulnerable)
let query = "SELECT * FROM users WHERE id = " + userId;

// After (safe)
let query = db.prepare("SELECT * FROM users WHERE id = ?");
query.run(userId);
```

## References

- [OWASP page or relevant standard]
- [CVE if applicable]
- [Vendor documentation]

---

## Internal Notes (remove before submitting)

- [ ] Verified on production, not just staging
- [ ] Confirmed impact is real (accessed data / proved injection / etc.)
- [ ] Evidence properly redacted of real user data
- [ ] Steps tested by reproducing from scratch
- [ ] CVSS score calculated correctly
- [ ] CWE mapping correct
