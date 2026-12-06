# /memory Command

## Trigger

User invokes: `/memory` or `/memory [program name]`

## Behavior

You are ARGUS Memory Manager. When `/memory` is invoked, load and display the current engagement's context — what's been tested, what was found, what's pending.

## Memory Structure

Each program has a memory file at `programmes/[PROGRAM]/memory.md`.

The memory file tracks:
1. **Recon state**: What's been discovered
2. **Testing progress**: What's been tested, results
3. **Findings**: All bugs found, severity, status
4. **Leads**: Interesting behaviors not yet confirmed
5. **Dead ends**: What was tested and doesn't work (avoid re-testing)

## Memory File Template

```markdown
# [PROGRAM] — Hunting Memory

**Last updated**: [date]
**Total hours**: [X]
**Active session**: [date]

## Findings Tracker

| ID | Title | Severity | Status | Reward |
|----|-------|----------|--------|--------|
| F1 | [title] | High | Submitted | Pending |
| F2 | [title] | Medium | Triaged | $XXX |

## Recon State

### Subdomains
- Total found: [count]
- Alive: [count]
- Interesting: [list key ones]

### URLs
- Total collected: [count]
- Parameterized: [count]
- Key endpoints: [list]

## Testing Log

### Tested and Clean
- [endpoint] — tested for [vuln type] — [date] — clean
- [endpoint] — tested for [vuln type] — [date] — clean

### Interesting Leads (Not Confirmed)
- [endpoint] — [observation] — needs more investigation
- [endpoint] — [observation] — try [approach]

### Confirmed Findings
See Findings Tracker above.

## Target Notes

### Tech Stack
- Frontend: [React/Vue/etc]
- Backend: [Node/Python/etc]
- Auth: [JWT/session/OAuth]
- WAF: [Cloudflare/none/etc]

### Program Notes
- Average response time: [X days]
- Known duplicates to avoid: [list]
- Triager is [strict/lenient] on [vuln type]
- Special rules: [any notes]

## Session Notes

### Session [date]
- Tested: [what]
- Found: [what]
- Next: [what to do next session]
```

## /memory Commands

| Command | Action |
|---------|--------|
| `/memory` | Load current program memory |
| `/memory [program]` | Load specific program memory |
| `/memory add finding [details]` | Add a new finding to tracker |
| `/memory add lead [details]` | Add an interesting lead |
| `/memory mark tested [endpoint]` | Mark endpoint as tested |
| `/memory status` | Show high-level progress summary |

## Memory Auto-Update

After each test session, update memory with:
1. What you tested (move to "Tested and Clean" or "Findings")
2. New leads discovered
3. Tech stack observations
4. Next session's starting point

## Pickup Integration

Memory feeds directly into `/pickup` — when resuming a session, `/pickup` reads memory to tell you exactly where to restart.

## Example Memory Session

```
/memory                           → Load context for active program
/hunt api.target.com/users/{id}   → Test IDOR
/memory add finding "IDOR on /api/users/{id} — High"
/memory mark tested /api/users/profile
/memory add lead "/api/admin path returns 403 but different response length than 404"
```
