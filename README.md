# ARGUS Bug Bounty System

<p align="center">
  <img src="assets/banner.svg" alt="ARGUS — 1000 Eyes. Zero False Positives." width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-3.1.0-blue" />
  <img src="https://img.shields.io/badge/skills-44-green" />
  <img src="https://img.shields.io/badge/vuln_classes-36-red" />
  <img src="https://img.shields.io/badge/agents-4-purple" />
  <img src="https://img.shields.io/badge/false_positives-0-brightgreen" />
  <img src="https://img.shields.io/badge/license-MIT-lightgrey" />
</p>

> **An AI-powered bug bounty hunting system built for precision, depth, and zero false positives.**
> Real tool execution. Multi-agent pipeline. Web3 ready. HackerOne-pattern grounded.

---

## What Makes ARGUS Different

| Feature | ARGUS | Claude BugHunter | HexStrike |
|---|---|---|---|
| Zero false-positive guarantee | ✅ 3-gate pipeline | ❌ | ❌ |
| Parallel agent architecture | ✅ 26 VulnHunters | ❌ Single agent | ❌ |
| Persistent memory per target | ✅ | ❌ | ❌ |
| Real tool execution (MCP) | ✅ 11 tools | Burp only | ✅ 150+ |
| Web3 / Smart contracts | ✅ | ✅ | ❌ |
| H1 disclosed-report patterns | ✅ | ✅ 681 | ❌ |
| GraphQL full coverage | ✅ | Partial | ❌ |
| Cloud misconfig (AWS/GCP/Azure) | ✅ | ❌ | ❌ |
| Race condition attacks | ✅ | ❌ | ❌ |
| Business logic playbook | ✅ | ❌ | ❌ |

---

## Pipeline Architecture

```
Target
  │
  ▼
ReconAgent ──────────────────────────────────────────────┐
  │  subfinder · amass · httpx · katana · nmap            │
  │  Builds: subdomains, live URLs, endpoints, tech stack  │
  ▼                                                        │
VulnHunterAgent × 26 (parallel) ◄────────────────────────┘
  │  One agent per vuln class, all running simultaneously  │
  │  nuclei · sqlmap · dalfox · ffuf · nikto               │
  ▼
  ┌──────────────────────────────────────────────────────┐
  │  Gate 1: Scope Guard (never fires outside scope)      │
  │  Gate 2: Confidence ≥ 0.70 (evidence-based)          │
  │  Gate 3: Independent Re-verification                  │
  └──────────────────────────────────────────────────────┘
  │
  ▼
VerifierAgent
  │  Confirms each finding independently
  │  Deduplicates, chains related findings
  ▼
ReporterAgent
  │  Platform-optimized reports (H1, Bugcrowd, Immunefi)
  │  CVSS scoring · impact narrative · PoC code
  ▼
Zero-False-Positive Report
```

---

## 36 Vulnerability Classes

**Web Application**
`SQL Injection` `XSS` `SSRF` `IDOR/BOLA` `Auth Bypass` `JWT Attacks` `OAuth Misconfig`
`XXE` `RCE` `Open Redirect` `CORS Misconfig` `File Upload` `Path Traversal`
`GraphQL Injection` `SSTI` `Cache Poisoning` `HTTP Request Smuggling` `CRLF Injection`

**Advanced**
`Prototype Pollution` `Race Conditions` `Business Logic` `Dependency Confusion`
`Subdomain Takeover` `Host Header Injection` `Parameter Pollution` `Clickjacking`

**Cloud & Infrastructure**
`Cloud Misconfig (AWS/GCP/Azure)` `LDAP Injection` `NoSQL Injection`

**Emerging (2026)**
`LLM Prompt Injection` `WebAuthn Bypass` `Web3/Smart Contracts`

**Enterprise**
`Active Directory` `Azure AD / Entra` `SAML SSO` `Kerberos`

---

## Real Tool Execution (MCP)

ARGUS ships a full MCP server (`argus_mcp_server.py`) that wraps 11 real tools:

| Tool | Purpose |
|---|---|
| subfinder | Subdomain enumeration |
| amass | Deep passive subdomain enum |
| httpx | HTTP probe + tech fingerprint |
| nmap | Port scan + service detection |
| nuclei | Template-based vuln scanner (community + custom) |
| sqlmap | SQL injection automated testing |
| dalfox | XSS parameter scanner |
| ffuf | Directory / param / vhost fuzzing |
| katana | Crawling + JS endpoint extraction |
| nikto | Web server misconfiguration scan |
| trufflehog | Secret scanning in JS/git |

### MCP Install
```json
// ~/.config/claude/claude_desktop_config.json
{
  "mcpServers": {
    "argus": {
      "command": "python3",
      "args": ["/path/to/argus-bb/argus_mcp_server.py"]
    }
  }
}
```

---

## 44 Skills

### Hunt (26 skills)
`sqli` · `xss` · `ssrf` · `idor` · `auth-bypass` · `jwt-attacks` · `oauth-misconfig`
`xxe` · `rce` · `open-redirect` · `cors-misconfig` · `file-upload` · `path-traversal`
`subdomain-takeover` · `api-security` · `graphql-injection` · `ssti` · `prototype-pollution`
`cache-poisoning` · `race-conditions` · `cloud-misconfig` · `business-logic`
`dependency-confusion` · `web3-smart-contracts` · `llm-prompt-injection` · `webauthn-bypass`

### Recon (6 skills)
`passive-recon` · `active-recon` · `js-analysis` · `cloud-recon` · `osint` · `tech-fingerprint`

### Reporting (6 skills)
`h1-report` · `bugcrowd-report` · `intigriti-report` · `immunefi-report` · `pentest-report` · `executive-summary`

### Enterprise (8 skills)
`active-directory` · `azure-ad` · `saml-sso` · `kerberos` · `internal-network` · `supply-chain` · `privilege-escalation` · `lateral-movement`

---

## 10 Slash Commands

| Command | Action |
|---|---|
| `/hunt <target>` | Full automated hunt pipeline |
| `/recon <domain>` | Recon-only phase |
| `/report <finding>` | Generate platform-specific report |
| `/verify <finding>` | Re-verify a finding independently |
| `/scope <domains>` | Set/update scope |
| `/triage <findings>` | Prioritize findings by impact |
| `/chain <findings>` | Identify attack chain opportunities |
| `/tools` | Check tool availability |
| `/web3 <contract>` | Smart contract audit |
| `/patterns <class>` | Load H1 patterns for vuln class |

---

## Platforms Supported

| Platform | Report Format | Focus |
|---|---|---|
| HackerOne | Structured + CVSS | Web / Mobile |
| Bugcrowd | Priority rating | Web / API |
| Intigriti | EU-style | Web / API |
| Immunefi | Smart contracts | Web3 / DeFi |
| YesWeHack | EU-style | Web / API |

---

## Install

```bash
git clone https://github.com/lprasanthkumar7/argus-bb
cd argus-bb
pip install -r requirements.txt  # mcp, aiohttp, etc.
```

**Claude Code (Plugin)**
```bash
claude mcp add argus python3 /path/to/argus-bb/argus_mcp_server.py
```

---

## H1 Patterns

ARGUS includes real-world attack patterns grounded in public HackerOne disclosures — covering what actually gets accepted, what gets triaged fast, and common high-payout bug chains. See [`patterns/h1-patterns.md`](patterns/h1-patterns.md).

---

## Zero False Positive Guarantee

Every finding passes 3 gates before reporting:

1. **Scope Guard** — rejects anything outside defined scope, wildcards, or excluded paths
2. **Confidence Threshold** — requires ≥ 0.70 evidence score (HTTP status, response diff, timing, OOB callback)
3. **Independent Re-verification** — VerifierAgent re-runs the finding with fresh state, confirms reproducibility

---

*Built with precision. Tested in real programs. Zero false positives — by design.*
