# Program Memory: [PROGRAM_NAME]

## Subdomain Map
| Subdomain | IP | Tech | Status |
|-----------|-----|------|--------|
| app.target.com | x.x.x.x | React/Node | Active |
| api.target.com | x.x.x.x | REST API | Active |

## Findings Log
| Date | Endpoint | Vuln Type | Status | Payout |
|------|----------|-----------|--------|--------|
| 2024-01-01 | /api/users/{id} | IDOR | Triaged | $500 |

## Session Log
| Date | What I Tested | Result |
|------|---------------|--------|
| 2024-01-01 | /api/export endpoint | SSRF filtered - needs bypass |

## Endpoints Tested (No Bugs)
- /api/login - standard auth, no bypass
- /api/profile - no IDOR (uses session-based, not ID)