# /hunt — ARGUS Hunt-on-Command

Trigger the full ARGUS autonomous bug bounty hunting pipeline on a target.

## Usage

```
hunt [target]
hunt [target] with scope [domain1], [domain2], [domain3]
hunt [target] on [platform] scope [domains] oos [out-of-scope]
/hunt [domain] --platform hackerone --scope [domains]
```

## What ARGUS Does When You Say "hunt"

### 1. Parse Your Command
ARGUS extracts from natural language:
- Primary target domain/name
- All in-scope domains and IP ranges
- Out-of-scope items
- Platform (HackerOne, Bugcrowd, Intigriti, private)
- Program URL if mentioned

### 2. Create Programme Folder
```
programmes/[target-slug]/
├── scope.md    ← written from your command
├── memory.md   ← agent memory/progress
└── report.md   ← live finding log
```

### 3. Write scope.md Automatically
Everything you tell ARGUS about the scope is written to `programmes/[target-slug]/scope.md`. You don't have to touch it.

### 4. Launch All Agents Automatically

```
ReconAgent
  ├── subfinder (passive subdomain enum)
  ├── amass (active subdomain enum)  
  ├── httpx (live host probing + tech detection)
  ├── katana (web crawling)
  ├── gau + waybackurls (historical URLs)
  ├── ffuf (endpoint fuzzing)
  └── trufflehog (JS secret scanning)
         ↓
VulnHunterAgents (26 in parallel)
  ├── xss_hunter
  ├── sqli_hunter
  ├── ssrf_hunter
  ├── idor_hunter
  ├── lfi_hunter
  ├── rce_hunter
  ├── ssti_hunter
  ├── xxe_hunter
  ├── cors_hunter
  ├── csrf_hunter
  ├── jwt_hunter
  ├── open_redirect_hunter
  ├── host_header_hunter
  ├── cache_poisoning_hunter
  ├── http_smuggling_hunter
  ├── prototype_pollution_hunter
  ├── mass_assignment_hunter
  ├── graphql_hunter
  ├── api_testing_hunter
  ├── file_upload_hunter
  ├── subdomain_takeover_hunter
  ├── auth_bypass_hunter
  ├── path_traversal_hunter
  ├── websocket_hunter
  ├── llm_prompt_injection_hunter
  └── webauthn_bypass_hunter
         ↓
VerifierAgent
  └── re-tests each finding independently, marks FPs
         ↓
ReporterAgent
  └── writes verified findings live to report.md
```

### 5. Live Progress Updates
You'll see real-time status as ARGUS works:
```
🔍 Starting recon on tanium.com...
📡 subfinder found 23 subdomains
🌐 httpx: 15 live hosts
🔍 Crawling with katana...
🎯 Launching 26 vuln hunters in parallel...
🚨 FINDING [MEDIUM] Reflected XSS — portal.bugbounty.cloud.tanium.com
✅ Verified — logged to programmes/tanium/report.md
🎯 Testing subdomain takeover candidates...
✅ No takeover vulnerabilities confirmed
📊 Recon complete. 2 verified findings logged.
```

### 6. Auto-Logged Findings
Every verified finding is immediately appended to `programmes/[target-slug]/report.md`:
```markdown
## [P3] Reflected XSS on Search Parameter
**URL**: https://portal.bugbounty.cloud.tanium.com/search?q=FUZZ
**Parameter**: q
**Payload**: `<img src=x onerror=alert(1)>`
**Evidence**: Response reflects payload unencoded
**Reproduction**:
  1. Navigate to https://portal.bugbounty.cloud.tanium.com/search
  2. Set q parameter to: <img src=x onerror=alert(1)>
  3. Observe JavaScript execution in browser
**Impact**: Attacker can execute arbitrary JS in victim's browser session
**CVSS**: 6.1 (Medium)
**Verified**: Yes
```

---

## Examples

### Minimal (ARGUS infers scope from domain)
```
hunt tanium.com
```

### With full scope (from your HackerOne programme page)
```
hunt tanium with scope bugbounty.cloud.tanium.com, bugbounty-api.cloud.tanium.com, portal.bugbounty.cloud.tanium.com, tanium.com, developer.tanium.com, docs.tanium.com on HackerOne
```

### With out-of-scope
```
hunt acme with scope *.acme.com out of scope legacy.acme.com, admin.acme.com
```

### Private programme
```
hunt internal-app scope app.internal.company.com, api.internal.company.com platform private
```

---

## Scope Enforcement

ARGUS enforces scope in every single agent. Before any finding is logged:
1. The target URL is checked against `scope_domains` and `scope_ips`
2. If not in scope → finding is DROPPED silently
3. If in scope → finding proceeds to VerifierAgent

**You will never accidentally report an out-of-scope finding.**

---

## Resuming a Hunt

If ARGUS was interrupted or you want to continue:
```
continue hunting tanium
resume the tanium engagement
```

ARGUS reads `programmes/tanium/memory.md` and picks up from where it left off.

---

## Getting the Report

When you're ready to submit findings:
```
report on tanium
generate final report for tanium
show me what we found on tanium
```

ARGUS formats everything in `programmes/tanium/report.md` as a professional submission ready for HackerOne/Bugcrowd.
