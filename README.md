# Claude Bug Bounty Hunting System

> **A production-grade AI-powered bug bounty hunting framework built around Claude Code.**
> Clone it. Configure it. Start earning.

Inspired by Archangel's $40,000+ live hacking event methodology — the three-part system of a global agent file, skill library, and per-program memory — expanded into a complete, automated, self-improving hunting framework.

This repo blends TWO complete systems:
1. **Original `.claude/skills/` system** — advanced apex-hunter, bb-methodology, blf-hunter-agent, idor-ato-hunter skills 
2. **New `skills/` library** — SSRF, PII, IDOR, XSS, Auth, RCE, SQLi, JS Analysis, API Testing, XXE
3. **`CLAUDE.md`** — Master agent identity file (the new standard location)
4. **Automation tools** — recon.sh, hunt.sh, install.sh, update-skill.sh

## Quick Start
```bash
git clone https://github.com/lprasanthkumar7/claude-bug-bounty-hunting.git
cd claude-bug-bounty-hunting
bash tools/install.sh
cp -r programs/template programs/my-target
nano programs/my-target/scope.md
bash tools/hunt.sh my-target target.com
```

## The Three-Part System (Archangel's Method)

### Part 1: `CLAUDE.md` / `claude.md` (Identity)
Tells Claude it's a bug bounty hunter, not a pentester. Sets priority: PII > SSRF > ATO > IDOR > RCE > SQLi > XSS. Authorization line prevents refusals.

### Part 2: Skills Library (Knowledge)
Two skill systems merged:
- **`.claude/skills/`** — Claude-native skills (apex-hunter, bb-methodology, blf-hunter-agent, idor-ato-hunter)
- **`skills/`** — Detailed playbooks for each vuln class

### Part 3: `programs/` Directory (Memory)
Per-program memory: scope, what was tested, what paid, session logs.

## Vulnerability Priority

| Tier | Vulns | Why |
|------|-------|-----|
| **Tier 1 (Hunt These First)** | PII Exposure, SSRF, ATO, IDOR | Easier to find, pays same as RCE |
| **Tier 2** | RCE, SQLi, Stored XSS, SSTI | High impact, harder to find |
| **Tier 3** | JWT vulns, XXE, Deserialization | Situational |
| **Don't Bother** | Self-XSS, Clickjacking, SPF/DKIM | Won't pay |

## Auto-Updating Skills
When you find a new technique or disclosed report:
```bash
bash tools/update-skill.sh ssrf "New bypass: DNS rebinding via Regoogle" "https://hackerone.com/reports/XXXXX"
```
Or share the report with Claude and say "update the relevant skill."

## Legal
Authorized bug bounty hunting only. See `claude.md` for authorization statement.

---
*Happy hunting. Find bugs. Get paid. 🎯*