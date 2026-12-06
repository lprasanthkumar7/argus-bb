<div align="center">

<img src="assets/banner.svg" alt="ARGUS — The All-Seeing Bug Bounty Hunter" width="100%"/>

<br/>

[![Version](https://img.shields.io/badge/version-3.0.0-00ff88?style=for-the-badge&labelColor=020408&color=00ff88)](#)
[![Skills](https://img.shields.io/badge/skills-32-00cc66?style=for-the-badge&labelColor=020408)](#skills)
[![Agents](https://img.shields.io/badge/agents-4_parallel-00aa44?style=for-the-badge&labelColor=020408)](#multi-agent-system)
[![Claude Code](https://img.shields.io/badge/Claude_Code-native-00ff88?style=for-the-badge&labelColor=020408&logo=anthropic)](#installation)
[![License](https://img.shields.io/badge/license-MIT-006633?style=for-the-badge&labelColor=020408)](#license)

<br/>

> **ARGUS** (*Argus Panoptes* — the hundred-eyed giant of Greek mythology who sees all and misses nothing)  
> *An AI-powered bug bounty hunting system built for precision, depth, and zero false positives.*  
> *Every target. Every surface. Every vulnerability. All at once.*

<br/>

</div>

---

## 👁 What is ARGUS?

ARGUS is a **Claude Code–native, multi-agent bug bounty hunting system** that hunts vulnerabilities the way a team of specialists would — except it runs in parallel, never sleeps, and never misses a scope boundary.

You give it a target. It spawns **four specialized AI agents simultaneously**:

```
                        ┌─────────────────┐
                        │  YOU: /hunt      │
                        │  target.com      │
                        └────────┬────────┘
                                 │
                        ┌────────▼────────┐
                        │  RECON AGENT    │  Subdomain enum · httpx · JS secrets
                        │  🔍 Phase 1     │  Tech fingerprint · ffuf · arjun
                        └────────┬────────┘
                                 │ attack surface
                   ┌─────────────┼─────────────┐
                   │             │             │
          ┌────────▼──┐  ┌───────▼───┐  ┌─────▼──────┐
          │ HUNTER #1 │  │ HUNTER #2 │  │ HUNTER #N  │
          │ XSS·SQLi  │  │ SSRF·IDOR │  │ 26 classes │
          │ 🎯 Phase 2│  │ 🎯 Phase 2│  │ 🎯 Phase 2 │
          └────────┬──┘  └───────┬───┘  └─────┬──────┘
                   └─────────────┼─────────────┘
                                 │ raw findings
                        ┌────────▼────────┐
                        │ VERIFIER AGENT  │  Re-tests each finding
                        │ 🛡 Phase 3     │  Scope guard · FP removal
                        └────────┬────────┘
                                 │ confirmed findings only
                        ┌────────▼────────┐
                        │ REPORTER AGENT  │  memory.md + report.md
                        │ 📄 Phase 4     │  Per-target folder
                        └─────────────────┘
```
