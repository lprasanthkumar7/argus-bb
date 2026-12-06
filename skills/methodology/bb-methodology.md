# Bug Bounty Methodology

## The ARGUS Hunting Loop

```
SCOPE → RECON → SURFACE MAP → HYPOTHESIS → HUNT → VALIDATE → REPORT
         ↑                                                        |
         └────────────────── LEARN + ITERATE ────────────────────┘
```

## Phase 1: Scope Triage

Before touching a target:
1. Read the full program policy — in scope, out of scope, special rules
2. Note reward ranges — focus on high/critical bounty areas
3. Identify asset types: web, API, mobile, cloud, hardware
4. Flag exclusions: rate limits, testing windows, banned techniques
5. Load `programmes/<slug>/scope.md` and populate it

## Phase 2: Recon

Run recon in layers — wide first, deep second:

**Layer 1 — Asset Discovery**
- Subdomain enumeration (`subfinder`, `amass`, `crt.sh`, `dnsx`)
- IP range discovery (ASN lookup, reverse IP, cloud ranges)
- Port scanning on discovered assets (`nmap -sV -top-ports 1000`)
- Technology fingerprinting (`whatweb`, `wappalyzer`, `httpx -tech-detect`)

**Layer 2 — Surface Mapping**
- URL discovery (`gau`, `waybackurls`, `katana`)
- JS file collection and analysis (`linkfinder`, `secretfinder`)
- API endpoint discovery (Swagger/OpenAPI, postman collections, JS parsing)
- Parameter extraction (`paramspider`, `arjun`)
- Cloud asset discovery (S3, GCS, Azure blobs)

**Layer 3 — Intelligence**
- Google dorks for exposed files, login panels, error pages
- GitHub recon for leaked secrets, internal endpoints, old code
- Shodan/Censys for exposed services
- LinkedIn for employee structure (helps with social engineering detection paths)

## Phase 3: Hypothesis Formation

For each surface area, form a specific hypothesis:
> "This endpoint [X] likely has [VULN] because [REASON]"

Examples:
- "The `/api/v1/users/{id}` endpoint likely has IDOR because there's no authorization header check in the JS code"
- "The search box on `/search` likely has reflected XSS because it reflects input unsanitized in the error message"
- "The file upload on `/upload` likely allows SSRF via URL-based uploads because the server fetches remote URLs"

**Prioritize hypotheses by:**
1. Impact if true (Critical > High > Medium)
2. Confidence (strong signal > gut feel)
3. Effort to verify (quick test > deep dive)

## Phase 4: Hunting

Work through hypotheses systematically:
1. Test the simplest proof first
2. Document every test — what you sent, what you got back
3. If confirmed → move to validation
4. If not → note why, update memory, next hypothesis

**Common High-Value Areas**
- Authentication/authorization flows
- File upload endpoints
- API endpoints that modify state
- Password reset / account recovery flows
- OAuth/SSO integration points
- Admin panels and internal paths
- Mobile app API traffic (via proxy)
- Webhooks and callback URLs

## Phase 5: Validation

Before reporting, validate:
- [ ] Is this actually exploitable? (not just a scan result)
- [ ] Can I reproduce it reliably?
- [ ] Is it in scope?
- [ ] What's the real-world impact?
- [ ] Is it a duplicate? (search H1/Bugcrowd disclosures)
- [ ] Do I have clean evidence (request/response, video/screenshot)?

## Phase 6: Reporting

A winning report has:
1. **Title** — specific, impact-first ("Reflected XSS on /search allows account takeover via cookie theft")
2. **Severity** — CVSS-calibrated with justification
3. **Summary** — 2-3 sentences: what, where, impact
4. **Steps to Reproduce** — numbered, copy-paste ready, works for the triage analyst
5. **Impact** — what an attacker can actually do
6. **Evidence** — screenshots, request/response, video PoC
7. **Remediation** — specific fix recommendation

## Hunter Mindset

- **Think like the developer** — where did they cut corners?
- **Think like the attacker** — what would I do if I owned this?
- **Be patient** — the bugs that pay are the ones others miss
- **Chain vulns** — a low + a low + a low = a critical
- **Document everything** — your notes are your edge

## Program Selection Strategy

**Maximize ROI:**
- New programs (less competition, more low-hanging fruit)
- Private programs (invitation-only = fewer hunters)
- Programs with broad scope (more surface area)
- Programs with fast triage (don't waste time waiting)
- VDP programs for practice, bounty programs for income
