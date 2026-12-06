# Reporting: Triage & Validation Checklist

## Pre-Submission Checklist

Before hitting submit, verify every item:

```
SCOPE
□ Target URL/domain is explicitly in scope
□ Functionality is not excluded (e.g., "third-party features out of scope")
□ I have not tested any out-of-scope asset
□ The vulnerability is in the target's code/config (not a third-party)

CONFIRMATION
□ I reproduced the vulnerability at least twice
□ It still works now (not a transient bug)
□ I have NOT touched or tested production data belonging to other users
□ My PoC uses only test accounts or dummy data

IMPACT CLARITY
□ I can describe the worst-case scenario in one sentence
□ The impact is real, not theoretical
□ I have not over-scoped the impact
□ Severity rating matches the actual exploitability + impact

EVIDENCE
□ Full request and response captured (Burp)
□ Screenshot(s) show the vulnerable state clearly
□ PoC is reproducible by someone else following my steps
□ For blind vulns (SSRF, XXE): collaborator/interactsh callback shown

REPORT QUALITY
□ Title is specific: [Type] in [Component] allows [Impact]
□ Steps are numbered and unambiguous
□ I've included the affected URL and parameter
□ I've included a remediation suggestion
□ Report is free of typos and formatting issues
```

## Validation by Vulnerability Type

### XSS Validation

```bash
# NOT enough:
# - Alert box in your own browser
# - Self-XSS only (you attack yourself)

# IS required:
# - Stored XSS: show it executing in a DIFFERENT browser/session
# - Reflected XSS: show the payload in URL, delivered to victim
# - Blind XSS: show callback to XSS Hunter / Burp Collaborator

# Check:
□ Does payload work without URL encoding?
□ Does it work from a fresh browser with no special session?
□ For stored: does it persist after clearing cache?
□ Have you tried common filters to confirm bypass?
```

### SSRF Validation

```bash
# NOT enough:
# - Error message change
# - Response time difference

# IS required:
# - OOB callback to collaborator/interactsh
# - Or: reflected data from internal service (verbose SSRF)

# Check:
□ Confirmed OOB DNS lookup from target server
□ Or confirmed HTTP callback to collaborator
□ For cloud metadata: actual metadata retrieved
□ For blind: interactsh/Burp Collaborator interaction shown
```

### IDOR Validation

```bash
# IS required:
# - Two separate accounts (Account A and Account B)
# - Using A's credentials to access B's data

# Check:
□ Created two distinct test accounts
□ Found B's resource ID while logged in as B
□ Switched to A's session
□ Confirmed A can access B's resource
□ The accessed data belongs to B, not A
□ Confirmed A cannot see this resource through normal UI
```

### SQLi Validation

```bash
# NOT enough:
# - Database error message
# - Slight response variation

# IS required:
# - Boolean-based: two requests, one true/one false, different responses
# - Time-based: demonstrable delay (sleep 5)
# - Error-based: actual DB output visible
# - Union: actual data extracted

# Check:
□ Confirmed with time delay (not just error change)
□ Extracted at least: database version or username
□ Identified DB type (MySQL/PostgreSQL/MSSQL/Oracle)
□ PoC is minimal and clean (not sqlmap dump, unless necessary)
```

### Auth Bypass / IDOR Validation

```bash
# Check:
□ Tested with completely separate accounts (different browsers/incognito)
□ Logged out between tests
□ Confirmed the bypass is not a feature
□ Checked if admin access was intended for your role
□ Confirmed in-scope endpoint
```

## False Positive Check

Before submitting, ask yourself:

```
1. Is this intended behavior?
   - Some apps intentionally expose user IDs (they're not secret)
   - Some apps intentionally show errors (dev mode on purpose)
   - Check if other resources are also "exposed" the same way

2. Am I actually in scope?
   - Re-read scope section
   - Check if subdomain is on allow list

3. Is the impact real?
   - Can I actually exfiltrate data?
   - Or just get an error message?

4. Am I seeing my own data?
   - IDOR might just show your own data back (not a vuln)
   - Create TWO accounts and test cross-account access

5. Is this a duplicate?
   - Check program's existing reports if visible
   - Some programs show "already known" issues

6. Have I checked all variations?
   - Different HTTP methods
   - Different content types
   - Authenticated vs unauthenticated
```

## Timing Considerations

```
Report immediately (don't wait):
- Critical/High vulns (RCE, mass data exposure)
- Anything that could be found by others simultaneously

Take time to build:
- Complex chains (understand full impact first)
- Medium/Low (optimize report quality)

Don't drag on:
- 48 hours max from discovery to report
- If you need to test more, do it within 24 hours
```

## After Submission

```
Day 1-7: Wait for initial triage
Day 7-14: If no response, politely ping: "Hi team, just following up on this report..."
Day 30: If resolved/no movement, ask for status update
Never:
  - Add unnecessary comments
  - Request the status multiple times in quick succession
  - Demand a bounty amount
  - Threaten disclosure within unreasonable timeframe
  - Test further after submitting (wait for guidance)
```
