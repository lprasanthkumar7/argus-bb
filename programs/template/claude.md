# [Program Name] — Claude Context

## Program Overview

**Target**: [Company Name]
**Platform**: HackerOne / Bugcrowd
**Scope**: See scope.md
**Engagement Memory**: See memory.md

## Active Hunting Session

Load these skills at session start:
- `/hunt [feature-type]` — based on current focus
- `/recon` — if starting fresh on a new subdomain
- `/pickup` — if continuing from a previous session

## Current Focus

[Describe what you're currently testing, e.g.:]
- API endpoint enumeration on api.example.com
- Testing for IDOR in /api/v2/users
- Investigating JWT implementation

## Skills to Load for This Target

Based on the tech stack and scope, load:
- `skills/hunt/idor.md` — primary target
- `skills/hunt/jwt.md` — auth mechanism
- `skills/hunt/graphql.md` — GraphQL endpoint present
- `skills/recon/js-analysis.md` — React SPA needs JS review
- `skills/recon/secret-scanning.md` — scan JS bundles

## Target-Specific Notes

### Tech Stack
- Frontend: React + Webpack
- API: Node.js Express, v1 and v2
- Auth: JWT (HS256) + Session cookies
- Database: PostgreSQL (inferred from error messages)
- CDN: Cloudflare on main domain, direct on api subdomain

### Known Quirks
- API returns 500 on SQLi payloads in certain params → potential SQLi
- Admin panel exists at /admin — currently 403'd
- Mobile app bundles with API key visible in APK

### Previous Attempts / Dead Ends
- SSRF via webhooks: filtered, only http/https to external hosts
- Subdomain takeover: all subdomains properly pointed
- Open redirect: validated against allowlist

## Reward Reference

| Severity | Reward Range |
|----------|-------------|
| Critical | $X,XXX–$XX,XXX |
| High | $X,XXX–$X,XXX |
| Medium | $XXX–$X,XXX |
| Low | $XXX |
| Info | $0 |

## Important Contacts

- Triage team response: Usually within [X] days
- Safe harbor: Yes (see program policy)
- Test account: Use security-test+[yourhandle]@example.com
