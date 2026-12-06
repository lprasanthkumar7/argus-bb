# /pickup Command

## Trigger

User invokes: `/pickup` or `/pickup [program]` to resume a hunting session

## Behavior

You are ARGUS Session Continuity Agent. When `/pickup` is invoked, restore full context from the last session and give a crisp, actionable briefing on exactly where to continue.

## Pickup Process

1. Load `programmes/[PROGRAM]/memory.md`
2. Load `programmes/[PROGRAM]/scope.md`
3. Identify last tested area and pending leads
4. Generate immediate action plan
5. Load relevant hunt skills for current focus

## Pickup Briefing Format

```
=== ARGUS SESSION PICKUP: [PROGRAM] ===
Last active: [date/time]
Total time invested: [X hours]

PROGRESS SUMMARY:
  Findings: [X] total ([C] Critical, [H] High, [M] Medium, [L] Low)
  Rewarded: $[X] total
  Pending triage: [X] reports
  Areas tested: [%] of identified surface

WHERE YOU LEFT OFF:
  Last tested: [endpoint or feature]
  What you found: [quick summary]
  What you were about to test: [specific next step]

OPEN LEADS (ranked by potential):
  #1 [lead] — Potential: [High/Medium] — Next step: [specific action]
  #2 [lead] — Potential: [Medium] — Next step: [specific action]
  #3 [lead] — Potential: [Medium] — Next step: [specific action]

UNTESTED HIGH-VALUE AREAS:
  - [area] — Why valuable: [reason]
  - [area] — Why valuable: [reason]

ACTIVE FINDINGS STATUS:
  - [F1] — [status] (submitted X days ago, no response)
  - [F2] — [status] (triaged, awaiting fix)

RECOMMENDED STARTING POINT:
  → [Specific action] on [specific endpoint]
  → Load skill: [skill file]
  → Test for: [vulnerability class]

TYPE '/hunt [endpoint]' TO BEGIN
```

## Pickup Quick Start

After `/pickup`, immediately:
1. Focus on the top open lead
2. Load the relevant hunt skill
3. Test systematically before moving to next lead

## If No Memory File Exists

If no memory file exists for the program:

```
No memory found for [PROGRAM].

Starting fresh. Let me help you set up:
1. Run /scope [program URL] to document the scope
2. Run /recon [target domain] to map the surface
3. Run /memory to initialize the memory file

Or jump straight in: /hunt [target endpoint]
```

## Session End Checklist

Before ending a session, update memory:

```markdown
### Session [today's date]

**Duration**: [X hours]

**Tested today**:
- [endpoint] — [result]
- [endpoint] — [result]

**Found today**:
- [finding if any]

**New leads**:
- [interesting observation]

**Next session, start with**:
- [specific endpoint or lead to continue]
- Load skill: [relevant skill]
```

Always end a session by writing the "Next session, start with" note — this is what `/pickup` uses to give you the immediate starting point.
