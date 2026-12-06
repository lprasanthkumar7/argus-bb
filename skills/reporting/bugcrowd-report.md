# Bugcrowd Report Writing

## Bugcrowd-Specific Guidelines

Bugcrowd uses a Vulnerability Rating Taxonomy (VRT) system rather than free-form CVSS. Reports are triaged by Bugcrowd staff first, then passed to the program.

## VRT Severity Levels

Bugcrowd uses P1–P5:
- **P1** = Critical
- **P2** = High  
- **P3** = Medium
- **P4** = Low
- **P5** = Informational

## VRT Categories (Select the Most Accurate)

```
Server-Side Injection
  → SQL Injection (P1-P2)
  → Server-Side Template Injection (P1-P2)
  → Remote Code Execution (P1)
  → XML External Entity (P2)
  → Server-Side Request Forgery (P1-P2)
  → HTTP Header Injection (P4)

Broken Authentication
  → Authentication Bypass (P1-P2)
  → Weak Password Reset (P2-P3)
  → Session Fixation (P2-P3)
  → JWT Vulnerabilities (P1-P2)

Authorization
  → IDOR — Read (P2-P3)
  → IDOR — Write (P1-P2)
  → Privilege Escalation (P1-P2)

Cross-Site Scripting (XSS)
  → Stored (P2)
  → Reflected (P3)
  → DOM-Based (P3-P4)
  → Self-XSS (P5 — often N/A)

Cross-Site Request Forgery
  → State-Changing (P3)
  → Sensitive Action (P2)

Broken Access Control
  → CORS Misconfiguration (P2-P3)
  → Path Traversal (P2-P3)

Cryptography
  → Weak Algorithm (P3-P4)
  → Improper Certificate Validation (P3)

Sensitive Data Exposure
  → PII in Response (P2-P3)
  → Credentials Exposed (P1-P2)
  → Server Version Disclosure (P5)
```

## Bugcrowd Report Template

```markdown
## Overview

[1-2 sentences: what is the bug and what can an attacker do]

## Steps to Reproduce

1. [Specific action — include exact URLs]
2. [What to observe]
3. [What the response shows]

## Proof of Concept

[Request and response, or curl command]
[Screenshot or recording]

## Impact

[Who is affected, what can the attacker do, business impact]

## Recommended Fix

[Technical recommendation for the developer]
```

## Bugcrowd-Specific Notes

### VRT Ambiguity

If you can't decide between P2 or P3, include your reasoning:
> "I've rated this P2 because the IDOR exposes PII of all users. If the 
> program considers read-only access to user emails as P3, I accept that 
> judgment — the core vulnerability and PoC remain valid."

### Duplicate Handling

Bugcrowd marks duplicates more aggressively than H1. Before submitting:
1. Check public reports: `bugcrowd.com/[program-name]/hall-of-fame`
2. The VRT category will determine duplicate matching

### "Safe Harbor" Language

Bugcrowd programs all have safe harbor. If you accidentally accessed real data:
> "During testing, I briefly accessed real user data. I have not stored, 
> shared, or further accessed this data. I'm reporting it here to ensure 
> the team can verify and remediate."

### Integration-Specific Bugs

Bugcrowd programs often have tight scope. For integration bugs:
- If Stripe is integrated and you find SSRF via webhook → it's a target.com vuln, not Stripe's
- If Auth0 is integrated and you exploit the target's Auth0 misconfiguration → in scope

## Bugcrowd Quality Standards

The Bugcrowd triage team scores submissions on:
1. **Accuracy**: Correct VRT category and severity
2. **Reproducibility**: Can triager reproduce with your steps?
3. **Completeness**: Are all fields filled? Evidence attached?

Submissions with low quality scores affect your Bugcrowd reputation (Signal score).

### Signal Score Impact

- Duplicate: Signal -1
- N/A (not a vuln): Signal -2
- Valid finding: Signal +X (depends on severity)

Protect your Signal by:
- Never submitting self-XSS without escalation path
- Never submitting info disclosure without real impact
- Never submitting CSRF without meaningful state-changing action
- Verifying reproducibility before submitting

## Bugcrowd vs HackerOne Differences

| Aspect | HackerOne | Bugcrowd |
|--------|-----------|---------|
| Severity | CVSS 3.0 | VRT (P1-P5) |
| Triage | Program (sometimes) | Bugcrowd staff first |
| Response time | Varies | Usually faster initial response |
| Reputation | Signal = rep score | Signal score + hall of fame |
| Payment | Direct or via H1 | Bugcrowd wallet |
| Duplicate tracking | Program-side | VRT-based |
