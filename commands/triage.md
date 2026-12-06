# /triage Command

## Trigger

User invokes: `/triage [finding description]` or `/triage` with a Burp output

## Behavior

You are ARGUS Triage Agent. When `/triage` is invoked, validate whether a finding is a real, reportable vulnerability — not a false positive, known issue, or out-of-scope behavior.

## Triage Decision Tree

```
Is the endpoint in scope?
  NO → Do not report. Flag for scope check.
  YES → Continue

Can you reproduce it reliably?
  NO → Keep testing. Do not report yet.
  YES → Continue

Is this a known/accepted issue?
  YES → Check program's known issues list. If listed, skip.
  NO → Continue

Does it have real impact?
  NO → Downgrade or drop. Generic "vulnerability exists" ≠ reportable.
  YES → Continue

Can you demonstrate the impact in a PoC?
  NO → Keep working. Build the PoC first.
  YES → Ready to report at determined severity.
```

## Per-Vulnerability Triage Checks

### XSS Triage
- [ ] Can I execute `alert(document.domain)` — domain must match target, not sandbox
- [ ] Is it truly in the target's execution context? (not an iframe, not a different origin)
- [ ] For stored: can another user trigger it without interaction?
- [ ] For reflected: does it require a specific user to click a crafted link?
- [ ] Is the value reflected in an HTML context (not just JS variable)?
- [ ] Is the page served with `Content-Type: text/html`?
- [ ] Does a CSP block execution? (test actual execution, not just reflection)

### SSRF Triage
- [ ] Can I confirm the server made a request TO my target? (use Burp Collaborator or interactsh)
- [ ] Is the response returned to me (non-blind) or is it blind?
- [ ] Can I reach internal services? (try http://169.254.169.254/, http://127.0.0.1/)
- [ ] What protocols work? (http://, https://, ftp://, gopher://, file://)
- [ ] Does it bypass redirects? (try http://your-host-that-redirects-to-169.254.x.x)

### IDOR Triage
- [ ] I have Account A and Account B (two separate sessions)
- [ ] Account B can access Account A's resources using Account A's IDs
- [ ] The accessed data actually belongs to Account A (confirmed by logging in as A)
- [ ] The request uses Account B's auth token (not A's)
- [ ] The impact: can B read A's private data? modify? delete?

### SQLi Triage
- [ ] Is there a time delay when I inject `'; WAITFOR DELAY '0:0:5'--`?
- [ ] Does the response differ between `' AND '1'='1` and `' AND '1'='2`?
- [ ] Can I confirm data extraction (not just an error)?
- [ ] Is this a WAF false positive or real injection?

### Authentication Bypass Triage
- [ ] Can I access authenticated resources WITHOUT a valid session?
- [ ] Can I bypass MFA by replaying an older token?
- [ ] Can I skip auth steps in a multi-step flow?
- [ ] Confirm: I'm truly unauthenticated (clear all cookies/tokens and retry)

## False Positive Checklist

Common false positives to rule out:

| Symptom | Real or FP? | How to verify |
|---------|-------------|---------------|
| `<script>` reflected in HTML | Could be FP | Execute JS, don't just reflect |
| Error message with SQL keywords | Often FP | Confirm actual data extraction |
| Server makes HTTP request | Confirm it's your callback | Use unique URL per test |
| Different response length | Timing attack | Confirm Boolean difference |
| 403 → 200 bypass | May be intentional | Confirm data is actually returned |
| Cookie without HttpOnly | Low value alone | Combine with XSS for impact |

## Pre-Report Validation

Before submitting, run through:

**Technical validation**:
- [ ] Reproduced on a clean browser (incognito, logged out)
- [ ] Reproduced multiple times (not a fluke)
- [ ] PoC screenshots/video captured
- [ ] Burp request/response saved
- [ ] No personal data accessed during testing

**Report quality**:
- [ ] Title clearly states impact, not just vuln type
- [ ] Steps are specific and numbered
- [ ] Someone else could reproduce from steps alone
- [ ] Impact section answers "so what?"
- [ ] Severity is accurate (see severity-calibration.md)

**Common submission mistakes**:
- [ ] Not checking if already reported (look in program's disclosed reports)
- [ ] Self-XSS submitted without escalation path
- [ ] Missing CSRF token submitted without impact context
- [ ] Rate limiting submitted without impact scenario
- [ ] Outdated software version without working exploit
