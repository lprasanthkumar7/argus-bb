# Red Team Mindset for Bug Bounty

## Think in Attack Chains

Single vulnerabilities rarely win big bounties anymore. The payouts go to hunters who chain:

```
Info Disclosure → Weak Auth → IDOR → Account Takeover
SSRF → Cloud Metadata → Credentials → RCE
XSS → Session Hijack → Privilege Escalation → Full Compromise
```

Always ask: "If I owned this bug, what's the NEXT step?"

## Attacker Mental Models

### The Trust Boundary Model
Every interesting bug lives at a trust boundary:
- Client ↔ Server
- User ↔ Admin
- Internal ↔ External
- Authenticated ↔ Unauthenticated
- Input ↔ Output

Find the boundaries. Test what happens when you cross them.

### The Developer Mistake Model
Developers make predictable mistakes:
- They sanitize input but forget output encoding
- They check auth on UI routes but forget API routes
- They validate on the frontend but forget the backend
- They secure the main endpoint but forget the mobile API
- They fix the reported bug but not the underlying pattern

Find the pattern, not just the instance.

### The Second-Order Model
Direct injection is obvious. Second-order is not:
- Store a payload → trigger later
- Inject via one endpoint → execute via another
- Create a malicious object → process via background job
- Upload a file → access via different context

## High-Value Target Areas

### Authentication
- Password reset flows (token predictability, host header injection, response manipulation)
- OAuth flows (state parameter, redirect_uri, implicit grant misuse)
- SSO integration (SAML, OIDC, JWT weaknesses)
- MFA bypass (backup codes, race conditions, response manipulation)
- Account enumeration (timing attacks, different error messages)

### API Surfaces
- Undocumented v1 endpoints still alive while v2 is documented
- Mobile app traffic (often less hardened than web)
- GraphQL introspection left enabled
- REST endpoints with mass assignment
- Batch endpoints that bypass rate limiting

### Business Logic
- Price manipulation (negative quantities, integer overflow)
- Race conditions (double-spend, concurrent requests)
- Workflow bypass (skip payment, skip verification)
- Role confusion (user acting as admin, tenant confusion)
- Feature flag abuse (access unreleased features)

### Infrastructure
- Cloud metadata endpoints (169.254.169.254, fd00:ec2::254)
- Internal services via SSRF
- Developer/staging endpoints still live in production
- S3 buckets with public read/write
- Misconfigured CORS policies

## Recon-to-Hypothesis Pipeline

For every new asset discovered:
1. What technology is it running? → Known CVEs? Default creds?
2. What does it do? → What's the worst thing that could go wrong?
3. Who uses it? → What data does it touch?
4. How does it communicate? → What APIs does it call?
5. When was it deployed? → Is it older/newer than main app?

## The "What If" Habit

Always ask "what if" before giving up on a surface:
- What if I change the HTTP method?
- What if I add a parameter the docs don't mention?
- What if I send this as XML instead of JSON?
- What if I use a different encoding?
- What if I bypass the WAF with Unicode normalization?
- What if the mobile app has a different endpoint?
- What if the admin panel is at /admin, /administrator, /manage, /dashboard?

## Competitive Mindset

- **Volume hunters** spray tools — mediocre results
- **Elite hunters** think deeply — fewer finds, bigger bounties
- The gap is in the bugs others skip because they look "already tested"
- Read disclosed reports — not to copy but to understand developer patterns
- One day on a target teaches you patterns that apply to 100 targets
