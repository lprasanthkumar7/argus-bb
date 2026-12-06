# ARGUS — All-Seeing Bug Bounty System

> *"The hunter who sees everything wins everything."*

ARGUS is a Claude-powered bug bounty hunting system built for serious hunters. It blends 85+ skills, battle-tested methodology from 700+ disclosed HackerOne/Bugcrowd reports, a deterministic hunting engine, and elite recon scripts into one unified system.

---

## What ARGUS Does

- **Thinks like a hunter** — methodology-first, hypothesis-driven, not tool-spray
- **Hunts 25+ vuln classes** — XSS, SQLi, SSRF, IDOR, XXE, SSTI, auth bypass, CORS, OAuth, RCE, LFI, mass assignment, prototype pollution, GraphQL, WebSockets, cloud misconfig, and more
- **Covers enterprise targets** — M365/Entra, Okta, vCenter, SharePoint, enterprise VPNs, cloud IAM
- **Automates recon** — subdomain enum, live host detection, JS analysis, endpoint discovery, secret scanning
- **Generates winning reports** — severity-calibrated, evidence-clean, structured for triage acceptance

---

## Structure

```
argus-bb/
├── skills/
│   ├── hunt/           # 25+ vuln-class hunting skills
│   ├── methodology/    # mindset, bb-methodology, scope triage
│   ├── recon/          # recon, OSINT, JS analysis, surface mapping
│   ├── enterprise/     # M365, Okta, cloud IAM, vCenter, SharePoint
│   └── reporting/      # triage validation, evidence hygiene, report writing
├── commands/           # Slash commands: /hunt /recon /report /chain /scope
├── engine/             # Deterministic hunting engine (Python)
├── agents/             # Specialized sub-agents for recon, triage, reporting
├── scripts/            # Install, recon automation, secret scanning
├── wordlists/          # Curated parameter, path, header wordlists
├── programs/           # Per-engagement folders with memory + scope
├── reports/            # Finding templates
└── docs/               # Architecture, methodology, CVE coverage
```

---

## Quickstart

### Install as Claude Code Plugin
```
/plugin marketplace add lprasanthkumar7/argus-bb
```

### Manual Install
```bash
git clone https://github.com/lprasanthkumar7/argus-bb
cd argus-bb
bash scripts/install.sh
```

### Start Hunting
```
/scope add target.com
/recon target.com
/hunt --target target.com --vuln xss
/report --finding findings/xss-reflected-01.md
```

---

## Skills Catalog

| Category | Skills |
|----------|--------|
| **Hunt** | xss, sqli, ssrf, idor, xxe, ssti, lfi, rce, cors, oauth, csrf, mass-assignment, prototype-pollution, graphql, websocket, open-redirect, host-header, cache-poisoning, http-smuggling, jwt, api-testing, file-upload, auth-bypass, path-traversal, subdomain-takeover |
| **Recon** | recon-core, js-analysis, osint, surface-mapping, secret-scanning, tech-fingerprint |
| **Enterprise** | m365-entra, okta, cloud-iam, vcenter, sharepoint, enterprise-vpn, apk-redteam, supply-chain |
| **Reporting** | report-writing, triage-validation, evidence-hygiene, severity-calibration, bugcrowd-report, h1-report |
| **Methodology** | bb-methodology, redteam-mindset, scope-triage, recon-to-hunt, hypothesis-engine |

---

## Commands

| Command | Description |
|---------|-------------|
| `/hunt` | Start hunting a target with auto-skill routing |
| `/recon` | Full recon pass on a domain |
| `/scope` | Add/check program scope |
| `/report` | Generate a submission-ready report |
| `/chain` | Chain multiple vulns into an exploit path |
| `/triage` | Validate a finding before reporting |
| `/intel` | OSINT pass on a target |
| `/surface` | Map attack surface of a target |
| `/memory` | Recall what ARGUS knows about a target |
| `/pickup` | Resume a previous engagement |

---

## Scope

**In scope:** bug bounty, web + API pentesting, external red-team, cloud misconfiguration, recon and OSINT, mobile (Android APK), supply chain recon, enterprise platform testing, reporting.

**Out of scope:** internal Active Directory attacks, C2 frameworks, post-exploitation persistence, evasion, iOS, hardware, binary exploitation.

**Authorization:** Only test assets you own or are explicitly authorized to test.

---

## Credits

Built on methodology from 700+ disclosed HackerOne and Bugcrowd reports. Inspired by Archangel's $40,000+ live hacking methodology and the Claude-BugHunter project by Sachin Sharma.

---

## License

MIT — Code. CC BY 4.0 — Methodology and content.
