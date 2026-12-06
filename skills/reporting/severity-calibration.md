# Reporting: Severity Calibration

## The Core Principle

Severity = Exploitability × Impact × Context

Over-rating gets you rejected. Under-rating leaves money on the table. Calibrate like a pro.

## Severity Tiers

### Critical (9.0–10.0 CVSS)

Requirements — typically ALL of these:
- Remotely exploitable without authentication
- No user interaction required
- Full system compromise OR mass data breach

```
Examples:
- Unauthenticated RCE on production server
- SQLi → full database dump (all user data, credentials)
- Auth bypass → admin access to all users
- SSRF → cloud metadata → credential exfil → account takeover chain
- Mass IDOR → all user PII/payment data accessible without auth
```

### High (7.0–8.9 CVSS)

Requirements — impactful but limited scope or needs some conditions:

```
Examples:
- Authenticated RCE (attacker needs an account)
- IDOR → access another user's data (authenticated, significant PII)
- Stored XSS → ATO chain
- SSRF → internal network access (no immediate cred theft)
- SQL injection (authenticated, limited data exposure)
- Password reset poisoning → ATO
- JWT → auth bypass
- CORS → credentialed cross-origin theft of sensitive data
```

### Medium (4.0–6.9 CVSS)

Meaningful impact, limited scope, or significant preconditions:

```
Examples:
- Self-XSS only (attacker attacks themselves)
- Reflected XSS in POST body (requires phishing for exploitation)
- CSRF on non-critical action (not ATO)
- Rate limiting missing on non-auth endpoints
- Information disclosure (server version, stack trace, non-sensitive config)
- Open redirect (no chaining possible)
- Brute force on API without lockout
- Insecure direct object reference (IDs are GUIDs, not easily guessable)
```

### Low (0.1–3.9 CVSS)

Minimal impact or requires significant attacker privilege:

```
Examples:
- Cookie missing Secure/HttpOnly flags (no actual exploitability shown)
- SPF/DMARC misconfiguration (email spoofing possible)
- Mixed content (HTTP resources on HTTPS page)
- Username enumeration (login doesn't distinguish valid/invalid)
- Directory listing (no sensitive files exposed)
- Missing security headers (CSP, X-Frame-Options)
- Clickjacking on non-sensitive pages
```

### Informational / N/A

```
Examples:
- Self-XSS requiring zero victim interaction (attacker harms only themselves)
- Password policy too weak (no actual password exposure)
- Best practice recommendation without exploitability
- SSL/TLS config (supported deprecated ciphers, no attack shown)
- Login CSRF on page that doesn't expose data after login
```

## Downgrading Factors

```
↓ Requires authentication → down one severity
↓ Requires victim interaction (phishing) → down half a tier
↓ Requires attacker privilege (admin) → down significantly
↓ Self-only impact → down to Low or Informational
↓ Testing/staging environment → down one tier
↓ Partial access only (can't see PII) → down
↓ Already public information → Informational
↓ Needs chaining with another vuln → note the chain, rate accordingly
```

## Upgrading Factors

```
↑ Unauthenticated access → up one tier
↑ Mass exploitation (affects all users) → up
↑ Financial data/payment cards → up
↑ Healthcare data (HIPAA applicable) → up
↑ Corporate/government target → up
↑ Direct ATO without other steps → up
↑ Exfiltration via OOB DNS confirmed → up
↑ Pivot possible to internal infrastructure → up
```

## Common Misjudgments

| Bug | Common (Wrong) Rating | Correct Rating |
|-----|----------------------|----------------|
| SQLi (can only read own data) | High | Medium |
| XSS (reflected, in URL) | High | Medium (needs phishing) |
| XSS (stored, executes for all users) | Medium | High-Critical |
| SSRF (blind, no data exfil) | High | Medium |
| SSRF → AWS metadata → IAM keys | Medium | Critical |
| IDOR (UUID-based, hard to enumerate) | High | Medium-High |
| IDOR (sequential int, all user data) | Medium | High-Critical |
| Insecure cookie flags | High | Low |
| Rate limit missing on login | High | Medium |
| Rate limit missing on 2FA code | High | High (actual account takeover risk) |
| Open redirect (standalone) | High | Low-Medium |
| Open redirect → OAuth code theft | Low | Critical |
| CORS (no credentials) | High | Low (no exploitability) |
| CORS (with credentials, sensitive data) | Medium | High-Critical |

## Program-Specific Context

Different programs have different severity baselines. Always check:

1. **Scope** — Only in-scope assets count
2. **Business impact** — Financial services = higher impact for financial data
3. **Program guidelines** — Some define their own severity matrix
4. **Target environment** — Production vs staging vs sandbox

Always read the program policy before rating. HackerOne and Bugcrowd have their own CVSS-adjusted severity matrices.
