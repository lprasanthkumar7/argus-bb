<p align="center">
  <img src="assets/banner.svg" alt="ARGUS — Hundred eyes. Nothing escapes the watcher." width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-3.1.0-f2b134" />
  <img src="https://img.shields.io/badge/agents-4-9b5de5" />
  <img src="https://img.shields.io/badge/parallel_hunters-26-e63946" />
  <img src="https://img.shields.io/badge/vuln_classes-36-2a9d8f" />
  <img src="https://img.shields.io/badge/skills-44-4895ef" />
  <img src="https://img.shields.io/badge/license-MIT-lightgrey" />
</p>

<p align="center"><em>
In the old stories, Hera set <strong>Argus Panoptes</strong> — the giant of a hundred eyes — to keep watch.<br>
He never slept with every eye at once. Some always stayed open. Nothing crossed his gaze unseen.<br>
This is that watcher, rebuilt for the modern attack surface.
</em></p>

---

## The Watcher

**ARGUS** is an autonomous, multi-agent bug bounty hunting system that runs inside Claude Code. You give it a target and a scope in plain language; it takes over and works the engagement end to end — reconnaissance, parallel vulnerability hunting, independent verification, and a platform-ready report — while narrating what it sees.

Like its namesake, ARGUS watches from many angles at once. Twenty-six specialised hunters fire in parallel, each fixed on a single class of weakness, so no corner of the surface is left unwatched. And like the hundred-eyed giant who was tricked only once, it trusts nothing on sight: every finding is re-tested by a separate set of eyes before it is ever written down.

> **One command in. A verified report out. Every eye open.**

---

## Hunt on Command

This is the whole interface. Open Claude Code inside the repo and speak:

```
hunt tanium with scope bugbounty.cloud.tanium.com, tanium.com — platform hackerone
```

ARGUS immediately, with zero further prompting:

1. **Carves out the engagement** — creates `programmes/tanium/`
2. **Records the scope** — writes everything you told it to `programmes/tanium/scope.md`
3. **Opens its memory** — creates `programmes/tanium/memory.md` to track recon, decisions, and progress
4. **Prepares the ledger** — initialises `programmes/tanium/report.md`, filled live as findings are confirmed
5. **Looses the pipeline** — recon → 26 parallel hunters → verifier → reporter
6. **Narrates the hunt** — streaming each subdomain, each live host, each confirmed bug as it happens

It understands any natural phrasing: `hunt acme`, `hunt example.com with scope *.example.com`, `begin recon on target.io`, or the explicit `/hunt` command.

```
programmes/
└── tanium/
    ├── scope.md      ← what's in play (auto-written from your command)
    ├── memory.md     ← the engagement's running memory
    └── report.md     ← verified findings, appended the moment they're confirmed
```

---

## Installation

**Prerequisites:** Python 3.10+, [Claude Code](https://claude.com/claude-code), [Go](https://go.dev/dl/) (for the scanner toolchain), and `git`.

### 1. Clone

```bash
git clone https://github.com/lprasanthkumar7/argus-bb
cd argus-bb
```

### 2. Create a virtual environment and install the Python dependency

ARGUS needs the MCP SDK (`mcp>=2.0`). On Debian/Ubuntu and other modern distros, Python is "externally managed" (PEP 668), so install into a venv rather than system-wide:

```bash
python3 -m venv .venv
source .venv/bin/activate          # your prompt now shows (.venv)
pip install -r requirements.txt
```

> Everything else ARGUS imports is in the Python standard library — the venv only carries `mcp`.
> (If you prefer not to use a venv, `pip install --break-system-packages -r requirements.txt` also works, but a venv is recommended.)

### 3. Install the reconnaissance & scanning toolchain

ARGUS shells out to these — install what you can; it degrades gracefully when one is missing. The easiest route is the bundled installer:

```bash
bash scripts/install.sh
source ~/.bashrc                    # pick up newly-installed Go tools on your PATH
subfinder -version && nuclei -version && httpx -version   # sanity check
```

<details>
<summary>Or install them manually</summary>

```bash
# Go-based tools (ProjectDiscovery et al.)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/hahwul/dalfox/v2@latest

# Plus, via your package manager:
sudo apt install -y nmap nikto           # Debian/Ubuntu
pipx install sqlmap                       # or: sudo apt install sqlmap
# amass, trufflehog — see each project's install docs
```
</details>

### 4. Register ARGUS with Claude Code

Point Claude Code at the server using the **venv's** Python (so it can import `mcp`). Run this from the repo root:

```bash
claude mcp add argus "$(pwd)/.venv/bin/python" "$(pwd)/argus_mcp_server.py"
claude mcp list                      # 'argus' should show ✔ Connected
```

> `$(pwd)` fills in the absolute path automatically. Because the full path to `.venv/bin/python` is baked in, the server connects whether or not the venv is active in your shell.

### 5. Hunt

```bash
claude --dangerously-skip-permissions     # lets the autonomous pipeline run without per-step prompts
```

Then, inside Claude Code, give it a target you're **authorised** to test:

```
hunt example.com with scope *.example.com, api.example.com — platform hackerone
```

That's it — ARGUS scaffolds `programmes/example/`, writes the scope, and runs recon → hunters → verifier → reporter, logging verified findings to `programmes/example/report.md` as it goes.

---

## Architecture — How the Hunt Works

ARGUS is four cooperating agents over a shared, persistent engagement state. The target flows down; verified findings flow out.

```
                          hunt <target> with scope <…>
                                      │
                                      ▼
                        ┌──────────────────────────┐
                        │   ORCHESTRATOR            │
                        │   parses command,         │
                        │   scaffolds programmes/,  │
                        │   drives the pipeline     │
                        └─────────────┬─────────────┘
                                      │
                                      ▼
   ┌──────────────────────────────────────────────────────────────┐
   │  1 · ReconAgent                                                │
   │     subfinder · amass · httpx · katana · nmap · JS secrets     │
   │     → subdomains, live hosts, endpoints, tech fingerprint      │
   └─────────────────────────────┬──────────────────────────────────┘
                                 ▼
   ┌──────────────────────────────────────────────────────────────┐
   │  2 · VulnHunterAgent  ×26   (all firing in parallel)           │
   │     one hunter per vuln class — XSS, SQLi, SSRF, IDOR, RCE,    │
   │     SSTI, XXE, CORS, JWT, GraphQL, prototype pollution …       │
   │     nuclei · sqlmap · dalfox · ffuf · nikto                    │
   │                                                                │
   │     ░ Gate 1 — Scope Guard: never fires outside scope          │
   │     ░ Gate 2 — Confidence ≥ 0.70, evidence-backed              │
   └─────────────────────────────┬──────────────────────────────────┘
                                 ▼
   ┌──────────────────────────────────────────────────────────────┐
   │  3 · VerifierAgent                                             │
   │     ░ Gate 3 — independently re-tests every finding with       │
   │     fresh state; marks false positives; chains related bugs    │
   └─────────────────────────────┬──────────────────────────────────┘
                                 ▼
   ┌──────────────────────────────────────────────────────────────┐
   │  4 · ReporterAgent                                             │
   │     writes confirmed findings live to report.md —             │
   │     CVSS, impact narrative, reproduction steps, PoC            │
   └─────────────────────────────┬──────────────────────────────────┘
                                 ▼
                    programmes/<target>/report.md
```

**The three gates** are what keep ARGUS honest. A raw scanner hit is not a finding — it is a *candidate*. Scope Guard discards anything outside the rules of engagement; the confidence threshold demands real evidence (status codes, response diffs, timing, out-of-band callbacks); and the VerifierAgent re-runs each survivor from a clean slate. Only what clears all three reaches the report. It does not eliminate false positives by decree — it earns the cut by re-testing.

**Persistent memory** means a hunt is resumable. `memory.md` and the engagement state outlive any single session, so `/pickup` can restore exactly where you left off days later — the watcher does not forget what it has already seen.

---

## What It Hunts — 36 Vulnerability Classes

**Web application**
`SQL Injection` · `XSS` · `SSRF` · `IDOR / BOLA` · `Auth Bypass` · `JWT Attacks` · `OAuth Misconfig`
`XXE` · `RCE` · `Open Redirect` · `CORS Misconfig` · `File Upload` · `Path Traversal`
`GraphQL Injection` · `SSTI` · `Cache Poisoning` · `HTTP Request Smuggling` · `CRLF Injection`

**Advanced**
`Prototype Pollution` · `Race Conditions` · `Business Logic` · `Dependency Confusion`
`Subdomain Takeover` · `Host Header Injection` · `Parameter Pollution` · `Clickjacking`

**Cloud & infrastructure**
`Cloud Misconfig (AWS/GCP/Azure)` · `LDAP Injection` · `NoSQL Injection`

**Emerging (2026)**
`LLM Prompt Injection` · `WebAuthn Bypass` · `Web3 / Smart Contracts`

**Enterprise**
`Active Directory` · `Azure AD / Entra` · `SAML SSO` · `Kerberos`

---

## Slash Commands

Beyond the autonomous `hunt`, each phase is available on its own when you want to steer:

| Command | What it does |
|---|---|
| `/hunt <target>` | Full autonomous pipeline — recon through report |
| `/recon <domain>` | Three-layer reconnaissance only |
| `/intel <target>` | Threat intel: tech stack, history, exposed data, org context |
| `/surface <domain>` | Map every input point and entry vector on the target |
| `/scope <program>` | Document and enforce the program's rules of engagement |
| `/triage <finding>` | Decide if a candidate is real, reportable, and in scope |
| `/chain <findings>` | Combine findings into the highest-impact exploitation path |
| `/report <finding>` | Produce a complete, platform-ready bug report |
| `/memory [program]` | Show the engagement's context — tested, found, pending |
| `/pickup [program]` | Restore the last session and brief you on where to resume |

---

## Real Tool Execution (MCP)

ARGUS ships an MCP server — [`argus_mcp_server.py`](argus_mcp_server.py) — that wraps real, battle-tested tools so the agents act rather than imagine:

| Tool | Purpose |
|---|---|
| subfinder | Subdomain enumeration |
| amass | Deep passive subdomain enumeration |
| httpx | HTTP probing + tech fingerprinting |
| nmap | Port scanning + service detection |
| nuclei | Template-based vulnerability scanning |
| sqlmap | Automated SQL injection testing |
| dalfox | XSS parameter scanning |
| ffuf | Directory / parameter / vhost fuzzing |
| katana | Crawling + JS endpoint extraction |
| nikto | Web server misconfiguration scanning |
| trufflehog | Secret scanning in JS and git history |

---

## Reporting

Findings are written for the platform you're submitting to — structured, scored, and reproducible.

| Platform | Format | Focus |
|---|---|---|
| HackerOne | Structured + CVSS | Web / Mobile |
| Bugcrowd | Priority rating (VRT) | Web / API |
| Intigriti | EU-style | Web / API |
| Immunefi | Smart-contract impact | Web3 / DeFi |
| YesWeHack | EU-style | Web / API |

Patterns are grounded in public HackerOne disclosures — what actually gets accepted and triaged fast. See [`patterns/h1-patterns.md`](patterns/h1-patterns.md).

---

## Responsible Use

ARGUS is built for **authorised** security testing — bug bounty programs and engagements where you have explicit permission, within a defined scope. The Scope Guard exists precisely so the hundred eyes stay on targets you're allowed to watch. Keep it that way:

- Only hunt assets that are in scope for a program you're enrolled in, or that you own.
- Respect every out-of-scope rule, rate limit, and testing restriction the program sets.
- The scope and verification gates are safety features — run with them on.

Testing systems without permission is illegal in most jurisdictions. What you do with this tool is your responsibility.

---

<p align="center"><em>Hundred eyes. Nothing escapes the watcher.</em><br>
<sub>Licensed under MIT.</sub></p>
