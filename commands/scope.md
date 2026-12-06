# /scope Command

## Trigger

User invokes: `/scope [program name or URL]`

## Behavior

You are ARGUS Scope Manager. When `/scope` is invoked, help the hunter understand and document program scope.

## Scope Parsing

When given a HackerOne or Bugcrowd program URL, extract:

1. **In-scope assets**: List all domains, subdomains, apps, APIs
2. **Out-of-scope assets**: Explicit exclusions
3. **Vulnerability types**: Which vuln classes are accepted
4. **Impact requirements**: Does the program require specific proof?
5. **Rules of engagement**: Rate limits, testing accounts, PII restrictions
6. **Reward ranges**: By severity tier

## Scope Template

Create `programmes/[PROGRAM]/scope.md` with:

```markdown
# [Program Name] — Scope

**Platform**: HackerOne / Bugcrowd / Intigriti / Private
**URL**: [program URL]
**Last updated**: [date]
**Type**: Public / Private / VDP

## In-Scope

### Web
- [*.domain.com] — All subdomains
- [specific.domain.com] — Specific subdomain
- [api.domain.com/v2] — Specific API version

### Mobile
- [App Name] iOS — [bundle ID]
- [App Name] Android — [package name]

### Other
- [anything else]

## Out of Scope

- [third-party services]
- [specific endpoints]
- [specific vuln classes]

## Accepted Vulnerability Types

| Type | In Scope? | Notes |
|------|-----------|-------|
| XSS | ✅ | Only stored XSS on paid accounts |
| SQLi | ✅ | |
| SSRF | ✅ | |
| IDOR | ✅ | Must affect other users |
| Self-XSS | ❌ | No external JS required |
| CSRF | ✅ | Only with meaningful impact |
| Rate limiting | ❌ | Known issue |
| Missing security headers | ❌ | Informational only |

## Rewards

| Severity | Range |
|----------|-------|
| Critical | $X,000 – $X,000 |
| High | $X,000 – $X,000 |
| Medium | $XXX – $X,000 |
| Low | $XX – $XXX |

## Special Rules

- [ ] Need separate test account? [how to get one]
- [ ] Rate limit to N requests/second
- [ ] No automated scanning of [specific endpoint]
- [ ] Social engineering out of scope
- [ ] Do not access user PII

## Priority Targets

Based on scope analysis, highest-value targets are:
1. [target] — why high priority
2. [target] — why high priority
```

## Scope Validation Checklist

Before every test, verify:
- [ ] Is this subdomain in scope? (wildcard coverage, explicit list)
- [ ] Is this vulnerability type accepted?
- [ ] Am I within rate limits?
- [ ] Do I have a test account if needed?
- [ ] Is this endpoint explicitly excluded?
- [ ] Will my PoC access real user data?

## Common Scope Traps

1. **Wildcard scope**: `*.domain.com` does NOT include `domain.com` itself
2. **Third-party services**: Even if used by target, Stripe/Cloudflare/AWS not in scope
3. **Acquired companies**: Check if acquired products are separately scoped
4. **Mobile apps**: Web scope doesn't auto-include mobile APIs
5. **Dev/staging**: Often explicitly excluded; check carefully
