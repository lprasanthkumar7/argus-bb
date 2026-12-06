# [Program Name] — Engagement Memory

## Session Info
- **Started**: [YYYY-MM-DD]
- **Last Updated**: [YYYY-MM-DD]
- **Hunter**: [your handle]
- **Status**: [Active / Paused / Completed]

## Tested Assets

| Asset | Last Tested | Coverage | Notes |
|-------|-------------|----------|-------|
| *.example.com | | Partial | Subdomain enum done |
| api.example.com | | Deep | All endpoints enumerated |

## Open Leads

| ID | Asset | Type | Priority | Status |
|----|-------|------|----------|--------|
| L1 | admin.example.com | IDOR | High | Testing |
| L2 | api.example.com/v2/export | SSRF | Medium | Confirm |

## Submitted Findings

| Report ID | Title | Severity | Status | Payout |
|-----------|-------|----------|--------|--------|
| #XXXXXX | [Title] | [Sev] | [Status] | $XXX |

## Tested Endpoints (No Issues)

```
GET /api/v1/users - tested IDOR, params: id,email - clean
POST /api/v1/upload - tested file upload bypass - patched/clean
GET /admin/export - 403 from IP, need to bypass auth first
```

## Interesting Observations

- Tech stack: React frontend, Node.js API, PostgreSQL
- Auth: JWT (HS256), cookies also set
- CDN: Cloudflare (for main domain), direct for api subdomain
- API rate limiting: 100 req/min per IP, no per-user limit
- File upload: S3 presigned URLs, 50MB limit
- GraphQL at /api/graphql — introspection enabled

## Ideas / Attack Chains

1. JWT is HS256 — try alg:none and weak secret
2. GraphQL introspection enabled — enumerate all types
3. admin subdomain returns 302 to login — try cookie from main app
4. Upload endpoint → try filename traversal, SSRF via URL fetch

## Next Session Priorities

1. [ ] Test GraphQL for IDOR and mass assignment
2. [ ] Check admin.example.com auth with main session cookie
3. [ ] Enumerate hidden parameters on /api/v1/profile
4. [ ] Try JWT weak-secret brute force

## Misc Notes

- Bug bounty program is new (opened [date]) — lower hanging fruit may remain
- Recent scope addition: mobile API
- Previous bounty on this program: [none / list of public reports]
