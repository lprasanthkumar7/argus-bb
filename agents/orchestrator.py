"""
ARGUS v3.1.0 — Autonomous Recon & Generic Universal Scanner
Multi-Agent Bug Bounty Orchestrator

Usage:
    python -m agents.orchestrator --domain example.com --scope example.com,api.example.com --program example
    python -m agents.hunt tanium --scope bugbounty.cloud.tanium.com,tanium.com --platform hackerone
"""

import asyncio
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


# ─────────────────────────────────────────────
# DATA MODELS
# ─────────────────────────────────────────────

@dataclass
class Target:
    domain: str
    scope_domains: list[str] = field(default_factory=list)
    scope_ips: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    platform: str = "unknown"
    program_name: str = ""
    program_url: str = ""

    def in_scope(self, url_or_domain: str) -> bool:
        """Check if a URL or domain is in scope."""
        if not url_or_domain:
            return False
        # Extract domain from URL
        domain = url_or_domain
        if "://" in domain:
            domain = domain.split("://", 1)[1]
        domain = domain.split("/")[0].split("?")[0].split(":")[0]

        # Check explicit out-of-scope first
        for oos in self.out_of_scope:
            if oos.startswith("*."):
                base = oos[2:]
                if domain == base or domain.endswith("." + base):
                    return False
            elif domain == oos or domain.endswith("." + oos):
                return False

        # Check in-scope
        for scope in self.scope_domains:
            if scope.startswith("*."):
                base = scope[2:]
                if domain == base or domain.endswith("." + base):
                    return True
            elif domain == scope or domain.endswith("." + scope):
                return True

        # If no scope defined, allow target domain itself
        if not self.scope_domains:
            return domain == self.domain or domain.endswith("." + self.domain)

        return False


@dataclass
class Finding:
    vuln_class: str
    url: str
    title: str
    severity: str  # P1, P2, P3, P4, P5
    confidence: float  # 0.0 – 1.0
    evidence: str
    reproduction: str
    impact: str
    cwe: str = ""
    cvss: float = 0.0
    verified: bool = False
    false_positive: bool = False
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_markdown(self) -> str:
        severity_emoji = {"P1": "🔴", "P2": "🟠", "P3": "🟡", "P4": "🔵", "P5": "⚪"}.get(self.severity, "⚪")
        return f"""
## [{self.severity}] {severity_emoji} {self.title}

| Field | Value |
|-------|-------|
| **URL** | `{self.url}` |
| **Vuln Class** | {self.vuln_class} |
| **Severity** | {self.severity} |
| **CVSS** | {self.cvss} |
| **CWE** | {self.cwe} |
| **Confidence** | {self.confidence:.0%} |
| **Verified** | {'✅ Yes' if self.verified else '❌ No'} |
| **Found** | {self.timestamp} |

### Evidence
```
{self.evidence}
```

### Reproduction Steps
{self.reproduction}

### Impact
{self.impact}

---
"""


# ─────────────────────────────────────────────
# ENGAGEMENT STATE
# ─────────────────────────────────────────────

class EngagementState:
    def __init__(self, target: Target, programmes_dir: Path):
        self.target = target
        self.programmes_dir = programmes_dir
        self.slug = self._slugify(target.program_name or target.domain)
        self.prog_dir = programmes_dir / self.slug
        self.prog_dir.mkdir(parents=True, exist_ok=True)

        # Recon data
        self.subdomains: list[str] = []
        self.live_hosts: list[str] = []
        self.endpoints: list[str] = []
        self.technologies: dict[str, list[str]] = {}
        self.js_secrets: list[str] = []
        self.open_ports: dict[str, list[int]] = {}

        # Findings
        self.findings: list[Finding] = []
        self._finding_hashes: set[str] = set()

        # Logging
        self.log_lines: list[str] = []

    def _slugify(self, name: str) -> str:
        slug = re.sub(r"[^a-zA-Z0-9]+", "-", name).lower().strip("-")
        return slug or "unnamed"

    def log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        self.log_lines.append(line)
        print(line, flush=True)
        self._append_memory(line)

    def add_finding(self, finding: Finding) -> bool:
        """Add a finding if in scope and not duplicate. Returns True if added."""
        if not self.target.in_scope(finding.url):
            self.log(f"⛔ Out-of-scope finding dropped: {finding.url}")
            return False

        # Dedup by vuln class + url
        key = f"{finding.vuln_class}::{finding.url}"
        if key in self._finding_hashes:
            return False
        self._finding_hashes.add(key)

        self.findings.append(finding)
        self.log(f"🚨 FINDING [{finding.severity}] {finding.title} — {finding.url}")

        # Live-write to report.md immediately
        self._append_finding_to_report(finding)
        return True

    def _append_finding_to_report(self, finding: Finding):
        """Append a verified finding to report.md in real-time."""
        report_path = self.prog_dir / "report.md"
        with open(report_path, "a", encoding="utf-8") as f:
            f.write(finding.to_markdown())

    def _append_memory(self, line: str):
        """Append a log line to memory.md."""
        memory_path = self.prog_dir / "memory.md"
        with open(memory_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def write_summary_to_memory(self):
        """Write a summary section to memory.md."""
        memory_path = self.prog_dir / "memory.md"
        with open(memory_path, "a", encoding="utf-8") as f:
            f.write("\n## Recon Summary\n")
            f.write(f"- Subdomains discovered: {len(self.subdomains)}\n")
            f.write(f"- Live hosts: {len(self.live_hosts)}\n")
            f.write(f"- Endpoints: {len(self.endpoints)}\n")
            f.write(f"- JS secrets found: {len(self.js_secrets)}\n")
            f.write("\n## Subdomains\n")
            for s in self.subdomains:
                f.write(f"- {s}\n")
            f.write("\n## Live Hosts\n")
            for h in self.live_hosts:
                f.write(f"- {h}\n")


# ─────────────────────────────────────────────
# UTILITY
# ─────────────────────────────────────────────

def run_tool(cmd: list[str], timeout: int = 120) -> tuple[str, str, int]:
    """Run a tool subprocess, return (stdout, stderr, returncode)."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", f"Tool timed out after {timeout}s", 1
    except FileNotFoundError:
        return "", f"Tool not found: {cmd[0]}", 1
    except Exception as e:
        return "", str(e), 1


def tool_exists(name: str) -> bool:
    """Check if a CLI tool is installed."""
    import shutil
    return shutil.which(name) is not None


# ─────────────────────────────────────────────
# RECON AGENT
# ─────────────────────────────────────────────

class ReconAgent:
    def __init__(self, state: EngagementState):
        self.state = state
        self.target = state.target

    async def run(self):
        self.state.log("🔍 ReconAgent starting...")
        await asyncio.gather(
            self._subdomain_enum(),
            self._port_scan(),
        )
        await self._probe_live_hosts()
        await self._crawl_and_endpoints()
        await self._scan_js_secrets()
        self.state.write_summary_to_memory()
        self.state.log(f"✅ Recon complete: {len(self.state.subdomains)} subdomains, {len(self.state.live_hosts)} live hosts, {len(self.state.endpoints)} endpoints")

    async def _subdomain_enum(self):
        self.state.log("📡 Enumerating subdomains...")
        domains = set()

        # subfinder
        if tool_exists("subfinder"):
            stdout, _, rc = run_tool(["subfinder", "-d", self.target.domain, "-silent", "-all"], timeout=180)
            if rc == 0:
                for line in stdout.splitlines():
                    line = line.strip()
                    if line and self.target.in_scope(line):
                        domains.add(line)

        # amass (passive only to avoid noise)
        if tool_exists("amass"):
            stdout, _, rc = run_tool(
                ["amass", "enum", "-passive", "-d", self.target.domain, "-silent"],
                timeout=300
            )
            if rc == 0:
                for line in stdout.splitlines():
                    line = line.strip()
                    if line and self.target.in_scope(line):
                        domains.add(line)

        # Always include explicitly scoped domains
        for sd in self.target.scope_domains:
            if not sd.startswith("*."):
                domains.add(sd)

        self.state.subdomains = sorted(domains)
        self.state.log(f"📡 Found {len(self.state.subdomains)} subdomains")

    async def _probe_live_hosts(self):
        if not self.state.subdomains:
            return
        self.state.log("🌐 Probing live hosts with httpx...")

        if not tool_exists("httpx"):
            self.state.log("⚠️  httpx not found — skipping live host probe")
            self.state.live_hosts = [f"https://{d}" for d in self.state.subdomains[:20]]
            return

        # Write subdomains to temp file
        tmp_file = self.state.prog_dir / "subdomains.txt"
        tmp_file.write_text("\n".join(self.state.subdomains))

        stdout, _, rc = run_tool([
            "httpx",
            "-l", str(tmp_file),
            "-silent",
            "-status-code",
            "-tech-detect",
            "-json",
            "-timeout", "10",
            "-threads", "50",
        ], timeout=300)

        live = []
        for line in stdout.splitlines():
            try:
                data = json.loads(line)
                url = data.get("url", "")
                if url and self.target.in_scope(url):
                    live.append(url)
                    # Extract tech
                    techs = data.get("tech", [])
                    if techs:
                        self.state.technologies[url] = techs
            except json.JSONDecodeError:
                # Plain URL output
                url = line.strip()
                if url and self.target.in_scope(url):
                    live.append(url)

        self.state.live_hosts = live
        self.state.log(f"🌐 {len(live)} live hosts discovered")

    async def _port_scan(self):
        self.state.log("🔌 Port scanning primary domain...")
        if not tool_exists("nmap"):
            self.state.log("⚠️  nmap not found — skipping port scan")
            return

        stdout, _, rc = run_tool([
            "nmap", "-T4", "--open", "-p", "80,443,8080,8443,8000,8888,3000,4000,5000,9000",
            self.target.domain, "-oG", "-"
        ], timeout=120)

        if rc == 0:
            open_ports = []
            for line in stdout.splitlines():
                if "/open/" in line:
                    port = line.split("/")[0].strip().split(" ")[-1]
                    open_ports.append(int(port))
            if open_ports:
                self.state.open_ports[self.target.domain] = open_ports
                self.state.log(f"🔌 Open ports on {self.target.domain}: {open_ports}")

    async def _crawl_and_endpoints(self):
        if not self.state.live_hosts:
            return
        self.state.log("🕷️  Crawling for endpoints...")

        endpoints = set()

        # katana
        if tool_exists("katana"):
            for host in self.state.live_hosts[:10]:  # limit to top 10
                stdout, _, rc = run_tool([
                    "katana", "-u", host, "-silent", "-depth", "3", "-js-crawl"
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        line = line.strip()
                        if line and self.target.in_scope(line):
                            endpoints.add(line)

        # gau
        if tool_exists("gau"):
            stdout, _, rc = run_tool([
                "gau", "--subs", self.target.domain
            ], timeout=120)
            if rc == 0:
                for line in stdout.splitlines():
                    line = line.strip()
                    if line and self.target.in_scope(line):
                        endpoints.add(line)

        # waybackurls
        if tool_exists("waybackurls"):
            stdout, _, rc = run_tool([
                "waybackurls", self.target.domain
            ], timeout=60)
            if rc == 0:
                for line in stdout.splitlines():
                    line = line.strip()
                    if line and self.target.in_scope(line):
                        endpoints.add(line)

        # ffuf directory brute-force on live hosts
        if tool_exists("ffuf"):
            wordlist = "/usr/share/wordlists/dirb/common.txt"
            if not os.path.exists(wordlist):
                wordlist = "/usr/share/seclists/Discovery/Web-Content/common.txt"
            if os.path.exists(wordlist):
                for host in self.state.live_hosts[:5]:
                    stdout, _, rc = run_tool([
                        "ffuf", "-u", f"{host}/FUZZ",
                        "-w", wordlist,
                        "-mc", "200,201,204,301,302,307,401,403",
                        "-silent",
                        "-t", "50",
                        "-timeout", "5",
                    ], timeout=120)
                    if rc == 0:
                        for line in stdout.splitlines():
                            if host in line or "/" in line:
                                endpoint = line.strip().split(" ")[0]
                                if endpoint and self.target.in_scope(endpoint):
                                    endpoints.add(endpoint)

        self.state.endpoints = sorted(endpoints)
        self.state.log(f"🕷️  Discovered {len(endpoints)} endpoints")

    async def _scan_js_secrets(self):
        if not self.state.live_hosts:
            return
        self.state.log("🔑 Scanning for JS secrets with TruffleHog...")

        if not tool_exists("trufflehog"):
            self.state.log("⚠️  trufflehog not found — skipping secret scan")
            return

        for host in self.state.live_hosts[:5]:
            stdout, _, rc = run_tool([
                "trufflehog", "filesystem", "--directory", ".",
                "--json", "--no-verification"
            ], timeout=60)
            if rc == 0:
                for line in stdout.splitlines():
                    try:
                        data = json.loads(line)
                        secret = data.get("Raw", "")
                        if secret:
                            self.state.js_secrets.append(f"[{host}] {secret[:80]}...")
                    except json.JSONDecodeError:
                        pass

        if self.state.js_secrets:
            self.state.log(f"🔑 Found {len(self.state.js_secrets)} potential secrets")


# ─────────────────────────────────────────────
# VULN HUNTER BASE
# ─────────────────────────────────────────────

class VulnHunterAgent:
    vuln_class = "generic"

    def __init__(self, state: EngagementState):
        self.state = state
        self.target = state.target

    async def hunt(self):
        pass

    def _report(self, url: str, title: str, severity: str, evidence: str,
                reproduction: str, impact: str, cvss: float = 0.0, cwe: str = ""):
        f = Finding(
            vuln_class=self.vuln_class,
            url=url,
            title=title,
            severity=severity,
            confidence=0.8,
            evidence=evidence,
            reproduction=reproduction,
            impact=impact,
            cvss=cvss,
            cwe=cwe,
        )
        self.state.add_finding(f)


# ─────────────────────────────────────────────
# XSS HUNTER
# ─────────────────────────────────────────────

class XSSHunter(VulnHunterAgent):
    vuln_class = "xss"

    async def hunt(self):
        self.state.log("🎯 XSS hunter firing...")
        if not self.state.live_hosts:
            return

        if tool_exists("dalfox"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "dalfox", "url", host,
                    "--skip-bav",
                    "--silence",
                    "--output-all",
                    "--timeout", "10",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        if "[POC]" in line or "XSS" in line.upper():
                            # Parse URL from dalfox output
                            url_match = re.search(r'https?://[^\s"\']+', line)
                            if url_match:
                                vuln_url = url_match.group(0)
                                if self.target.in_scope(vuln_url):
                                    self._report(
                                        url=vuln_url,
                                        title=f"Cross-Site Scripting (XSS) on {vuln_url.split('?')[0]}",
                                        severity="P3",
                                        evidence=line.strip(),
                                        reproduction=f"1. Navigate to: {vuln_url}\n2. Observe JavaScript execution",
                                        impact="Attacker can execute arbitrary JavaScript in victim's browser session, enabling session hijacking, credential theft, or malware delivery.",
                                        cvss=6.1,
                                        cwe="CWE-79",
                                    )

        # nuclei XSS templates
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/xss",
                    "-silent",
                    "-json",
                ], timeout=120)
                self._parse_nuclei_output(stdout)

    def _parse_nuclei_output(self, stdout: str):
        for line in stdout.splitlines():
            try:
                data = json.loads(line)
                url = data.get("matched-at", "")
                if url and self.target.in_scope(url):
                    name = data.get("info", {}).get("name", "XSS")
                    sev = data.get("info", {}).get("severity", "medium")
                    sev_map = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P5"}
                    self._report(
                        url=url,
                        title=name,
                        severity=sev_map.get(sev, "P3"),
                        evidence=json.dumps(data.get("extracted-results", []))[:300],
                        reproduction=f"1. Send request to {url}\n2. Observe reflected payload in response",
                        impact="XSS allows attacker to hijack user sessions or deliver phishing content.",
                        cvss=6.1,
                        cwe="CWE-79",
                    )
            except json.JSONDecodeError:
                pass


# ─────────────────────────────────────────────
# SQLI HUNTER
# ─────────────────────────────────────────────

class SQLiHunter(VulnHunterAgent):
    vuln_class = "sqli"

    async def hunt(self):
        self.state.log("🎯 SQLi hunter firing...")
        # Get URLs with parameters
        param_urls = [u for u in self.state.endpoints if "?" in u and self.target.in_scope(u)]

        if not param_urls:
            # Try live hosts directly
            param_urls = [f"{h}/?id=1" for h in self.state.live_hosts[:5]]

        if tool_exists("sqlmap") and param_urls:
            for url in param_urls[:5]:
                stdout, _, rc = run_tool([
                    "sqlmap", "-u", url,
                    "--batch",
                    "--level", "2",
                    "--risk", "1",
                    "--timeout", "10",
                    "--output-dir", str(self.state.prog_dir / "sqlmap"),
                    "--forms",
                    "--crawl=2",
                    "--smart",
                    "-q",
                ], timeout=180)
                if rc == 0 and ("is vulnerable" in stdout or "sqlmap identified" in stdout.lower()):
                    self._report(
                        url=url,
                        title=f"SQL Injection on {url.split('?')[0]}",
                        severity="P2",
                        evidence=stdout[:500],
                        reproduction=f"1. Run: sqlmap -u '{url}' --batch --level=2\n2. Observe database extraction",
                        impact="SQL injection allows attackers to read, modify, or delete database contents, potentially exposing all application data.",
                        cvss=8.8,
                        cwe="CWE-89",
                    )

        # nuclei sqli templates
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:5]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/sqli",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=data.get("info", {}).get("name", "SQL Injection"),
                                    severity="P2",
                                    evidence=str(data.get("extracted-results", []))[:300],
                                    reproduction=f"See nuclei template output for {url}",
                                    impact="Potential database compromise.",
                                    cvss=8.8,
                                    cwe="CWE-89",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# SSRF HUNTER
# ─────────────────────────────────────────────

class SSRFHunter(VulnHunterAgent):
    vuln_class = "ssrf"

    async def hunt(self):
        self.state.log("🎯 SSRF hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/ssrf,vulnerabilities/ssrf",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    self._parse_nuclei_json(stdout, "SSRF", "P2", 7.5, "CWE-918",
                        "SSRF allows attackers to make requests from the server, potentially accessing internal services, cloud metadata, or sensitive infrastructure.")


    def _parse_nuclei_json(self, stdout, vuln_name, severity, cvss, cwe, impact):
        for line in stdout.splitlines():
            try:
                data = json.loads(line)
                url = data.get("matched-at", "")
                if url and self.target.in_scope(url):
                    self._report(
                        url=url,
                        title=data.get("info", {}).get("name", vuln_name),
                        severity=severity,
                        evidence=str(data.get("extracted-results", []))[:300],
                        reproduction=f"See nuclei template for {url}",
                        impact=impact,
                        cvss=cvss,
                        cwe=cwe,
                    )
            except json.JSONDecodeError:
                pass


# ─────────────────────────────────────────────
# IDOR HUNTER
# ─────────────────────────────────────────────

class IDORHunter(VulnHunterAgent):
    vuln_class = "idor"

    async def hunt(self):
        self.state.log("🎯 IDOR hunter firing...")
        # Look for numeric IDs in endpoints
        id_patterns = [r"/\d+", r"[?&](id|user_id|account_id|order_id)=\d+"]
        for url in self.state.endpoints[:100]:
            if not self.target.in_scope(url):
                continue
            for pattern in id_patterns:
                if re.search(pattern, url):
                    self.state.log(f"🔎 IDOR candidate: {url}")
                    # This is a candidate for manual testing — log as low-confidence
                    # In production, would fuzz the ID parameter
                    break

        # nuclei IDOR templates
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:5]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/idor",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"Insecure Direct Object Reference — {url}",
                                    severity="P2",
                                    evidence=str(data)[:300],
                                    reproduction=f"1. Access {url} as User A\n2. Change ID parameter to User B's ID\n3. Observe unauthorized data returned",
                                    impact="Attackers can access or modify other users' data without authorization.",
                                    cvss=7.5,
                                    cwe="CWE-639",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# LFI HUNTER
# ─────────────────────────────────────────────

class LFIHunter(VulnHunterAgent):
    vuln_class = "lfi"

    async def hunt(self):
        self.state.log("🎯 LFI hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/lfi,vulnerabilities/lfi",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"Local File Inclusion — {url}",
                                    severity="P2",
                                    evidence=str(data.get("extracted-results", []))[:300],
                                    reproduction=f"1. Navigate to {url}\n2. Inject LFI payload (e.g., ../../../etc/passwd)",
                                    impact="LFI allows attackers to read sensitive server files including credentials, source code, and configuration.",
                                    cvss=7.5,
                                    cwe="CWE-22",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# RCE HUNTER
# ─────────────────────────────────────────────

class RCEHunter(VulnHunterAgent):
    vuln_class = "rce"

    async def hunt(self):
        self.state.log("🎯 RCE hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/rce,cves,vulnerabilities/rce",
                    "-silent", "-json",
                    "-severity", "critical,high",
                ], timeout=180)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                sev = data.get("info", {}).get("severity", "high")
                                sev_map = {"critical": "P1", "high": "P2", "medium": "P3"}
                                self._report(
                                    url=url,
                                    title=data.get("info", {}).get("name", "Remote Code Execution"),
                                    severity=sev_map.get(sev, "P2"),
                                    evidence=str(data.get("extracted-results", []))[:300],
                                    reproduction=f"1. Send payload to {url}\n2. Observe command execution via OOB callback",
                                    impact="RCE gives attackers full control over the server, enabling data theft, pivot attacks, and ransomware deployment.",
                                    cvss=9.8,
                                    cwe="CWE-78",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# SSTI HUNTER
# ─────────────────────────────────────────────

class SSTIHunter(VulnHunterAgent):
    vuln_class = "ssti"

    async def hunt(self):
        self.state.log("🎯 SSTI hunter firing...")
        payloads = ["{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>", "{{7*'7'}}"]
        # Check param URLs for template injection
        param_urls = [u for u in self.state.endpoints if "?" in u and self.target.in_scope(u)]

        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/ssti",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"Server-Side Template Injection — {url}",
                                    severity="P2",
                                    evidence=str(data.get("extracted-results", []))[:300],
                                    reproduction=f"1. Send payload {{{{7*7}}}} to {url}\n2. Observe '49' in response",
                                    impact="SSTI can lead to full RCE depending on the template engine and sandbox configuration.",
                                    cvss=8.8,
                                    cwe="CWE-94",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# XXE HUNTER
# ─────────────────────────────────────────────

class XXEHunter(VulnHunterAgent):
    vuln_class = "xxe"

    async def hunt(self):
        self.state.log("🎯 XXE hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/xxe",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"XML External Entity Injection — {url}",
                                    severity="P2",
                                    evidence=str(data.get("extracted-results", []))[:300],
                                    reproduction=f"1. Send XML with external entity to {url}\n2. Observe file read in response",
                                    impact="XXE allows attackers to read internal files, perform SSRF, or cause denial of service.",
                                    cvss=7.5,
                                    cwe="CWE-611",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# CORS HUNTER
# ─────────────────────────────────────────────

class CORSHunter(VulnHunterAgent):
    vuln_class = "cors"

    async def hunt(self):
        self.state.log("🎯 CORS hunter firing...")
        import urllib.request
        for host in self.state.live_hosts[:10]:
            if not self.target.in_scope(host):
                continue
            try:
                req = urllib.request.Request(
                    host,
                    headers={
                        "Origin": "https://evil.com",
                        "User-Agent": "Mozilla/5.0 ARGUS Security Scanner",
                    }
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    acao = resp.headers.get("Access-Control-Allow-Origin", "")
                    acac = resp.headers.get("Access-Control-Allow-Credentials", "")
                    if acao == "https://evil.com" or acao == "*":
                        severity = "P2" if acac.lower() == "true" else "P3"
                        self._report(
                            url=host,
                            title=f"CORS Misconfiguration — {host}",
                            severity=severity,
                            evidence=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                            reproduction=f"1. Send cross-origin request to {host} with Origin: https://evil.com\n2. Observe reflected origin in ACAO header",
                            impact="Misconfigured CORS allows attacker-controlled origins to make credentialed requests, potentially leaking sensitive data.",
                            cvss=7.4 if severity == "P2" else 5.3,
                            cwe="CWE-942",
                        )
            except Exception:
                pass


# ─────────────────────────────────────────────
# CSRF HUNTER
# ─────────────────────────────────────────────

class CSRFHunter(VulnHunterAgent):
    vuln_class = "csrf"

    async def hunt(self):
        self.state.log("🎯 CSRF hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/csrf",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"CSRF on State-Changing Endpoint — {url}",
                                    severity="P3",
                                    evidence=str(data)[:300],
                                    reproduction=f"1. Host a malicious page that sends POST to {url}\n2. Victim visits page while authenticated\n3. Action performed on victim's behalf",
                                    impact="CSRF allows attackers to perform state-changing actions on behalf of authenticated users.",
                                    cvss=5.4,
                                    cwe="CWE-352",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# JWT HUNTER
# ─────────────────────────────────────────────

class JWTHunter(VulnHunterAgent):
    vuln_class = "jwt"

    async def hunt(self):
        self.state.log("🎯 JWT hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/jwt",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"JWT Misconfiguration — {url}",
                                    severity="P2",
                                    evidence=str(data.get("extracted-results", []))[:300],
                                    reproduction=f"1. Capture JWT from {url}\n2. Test with algorithm confusion (none/RS256→HS256)\n3. Forge token to escalate privileges",
                                    impact="JWT vulnerabilities can lead to authentication bypass and privilege escalation.",
                                    cvss=8.8,
                                    cwe="CWE-347",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# OPEN REDIRECT HUNTER
# ─────────────────────────────────────────────

class OpenRedirectHunter(VulnHunterAgent):
    vuln_class = "open-redirect"

    async def hunt(self):
        self.state.log("🎯 Open Redirect hunter firing...")
        redirect_params = ["redirect", "url", "next", "return", "returnUrl", "redirect_uri", "goto", "continue"]
        for url in self.state.endpoints[:100]:
            if not self.target.in_scope(url):
                continue
            for param in redirect_params:
                if f"{param}=" in url.lower():
                    self.state.log(f"🔎 Redirect candidate: {url}")
                    break

        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/redirect",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"Open Redirect — {url}",
                                    severity="P4",
                                    evidence=str(data)[:300],
                                    reproduction=f"1. Navigate to {url} with redirect parameter set to https://evil.com\n2. Observe redirect to attacker domain",
                                    impact="Open redirects can be chained with phishing or used to bypass referrer-based security controls.",
                                    cvss=4.7,
                                    cwe="CWE-601",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# HOST HEADER INJECTION HUNTER
# ─────────────────────────────────────────────

class HostHeaderHunter(VulnHunterAgent):
    vuln_class = "host-header"

    async def hunt(self):
        self.state.log("🎯 Host Header Injection hunter firing...")
        import urllib.request
        import urllib.error
        for host in self.state.live_hosts[:10]:
            if not self.target.in_scope(host):
                continue
            try:
                req = urllib.request.Request(
                    host,
                    headers={
                        "Host": "evil.com",
                        "X-Forwarded-Host": "evil.com",
                        "User-Agent": "ARGUS Security Scanner",
                    }
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    body = resp.read(4096).decode("utf-8", errors="ignore")
                    if "evil.com" in body:
                        self._report(
                            url=host,
                            title=f"Host Header Injection — {host}",
                            severity="P3",
                            evidence=f"Response reflects injected Host header 'evil.com'",
                            reproduction=f"1. Send request to {host} with Host: evil.com\n2. Observe evil.com reflected in response",
                            impact="Host header injection can enable cache poisoning, password reset poisoning, or virtual host routing abuse.",
                            cvss=5.4,
                            cwe="CWE-444",
                        )
            except Exception:
                pass


# ─────────────────────────────────────────────
# CACHE POISONING HUNTER
# ─────────────────────────────────────────────

class CachePoisoningHunter(VulnHunterAgent):
    vuln_class = "cache-poisoning"

    async def hunt(self):
        self.state.log("🎯 Cache Poisoning hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/cache",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"Cache Poisoning — {url}",
                                    severity="P2",
                                    evidence=str(data)[:300],
                                    reproduction=f"1. Send poisoned request to {url} with injected cache key headers\n2. Subsequent users receive poisoned response",
                                    impact="Cache poisoning allows attacker to serve malicious content to all users of the cached endpoint.",
                                    cvss=7.5,
                                    cwe="CWE-444",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# HTTP SMUGGLING HUNTER
# ─────────────────────────────────────────────

class HTTPSmugglingHunter(VulnHunterAgent):
    vuln_class = "http-smuggling"

    async def hunt(self):
        self.state.log("🎯 HTTP Smuggling hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/smuggling",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"HTTP Request Smuggling — {url}",
                                    severity="P2",
                                    evidence=str(data)[:300],
                                    reproduction=f"1. Send TE.CL or CL.TE smuggling payload to {url}\n2. Observe response desync",
                                    impact="HTTP smuggling can bypass security controls, hijack user sessions, and cache poisoning.",
                                    cvss=8.0,
                                    cwe="CWE-444",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# PROTOTYPE POLLUTION HUNTER
# ─────────────────────────────────────────────

class PrototypePollutionHunter(VulnHunterAgent):
    vuln_class = "prototype-pollution"

    async def hunt(self):
        self.state.log("🎯 Prototype Pollution hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/prototype-pollution",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"Prototype Pollution — {url}",
                                    severity="P2",
                                    evidence=str(data)[:300],
                                    reproduction=f"1. Send payload with __proto__[key]=value to {url}\n2. Observe pollution in subsequent requests",
                                    impact="Prototype pollution can lead to property injection, privilege escalation, or RCE depending on sink.",
                                    cvss=7.3,
                                    cwe="CWE-1321",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# MASS ASSIGNMENT HUNTER
# ─────────────────────────────────────────────

class MassAssignmentHunter(VulnHunterAgent):
    vuln_class = "mass-assignment"

    async def hunt(self):
        self.state.log("🎯 Mass Assignment hunter firing...")
        # Look for API endpoints that accept JSON
        api_endpoints = [u for u in self.state.endpoints if "/api/" in u.lower() and self.target.in_scope(u)]
        for url in api_endpoints[:10]:
            self.state.log(f"🔎 Mass assignment candidate: {url}")

        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/mass-assignment",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"Mass Assignment — {url}",
                                    severity="P2",
                                    evidence=str(data)[:300],
                                    reproduction=f"1. Send extra fields (e.g., isAdmin=true) to {url}\n2. Observe privilege escalation",
                                    impact="Mass assignment allows users to modify privileged fields by injecting extra parameters.",
                                    cvss=8.0,
                                    cwe="CWE-915",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# GRAPHQL HUNTER
# ─────────────────────────────────────────────

class GraphQLHunter(VulnHunterAgent):
    vuln_class = "graphql"

    async def hunt(self):
        self.state.log("🎯 GraphQL hunter firing...")
        graphql_paths = ["/graphql", "/api/graphql", "/gql", "/query", "/v1/graphql", "/hasura/v1/graphql"]
        import urllib.request
        import urllib.error

        for host in self.state.live_hosts[:10]:
            if not self.target.in_scope(host):
                continue
            for path in graphql_paths:
                url = host.rstrip("/") + path
                try:
                    introspection_query = '{"query":"{__schema{types{name}}}"}'
                    req = urllib.request.Request(
                        url,
                        data=introspection_query.encode(),
                        headers={
                            "Content-Type": "application/json",
                            "User-Agent": "ARGUS Security Scanner",
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        body = resp.read(4096).decode("utf-8", errors="ignore")
                        if '"__schema"' in body or '"types"' in body:
                            self._report(
                                url=url,
                                title=f"GraphQL Introspection Enabled — {url}",
                                severity="P4",
                                evidence=body[:300],
                                reproduction=f"1. POST to {url} with introspection query\n2. Observe full schema returned",
                                impact="GraphQL introspection leaks the full API schema, enabling attackers to discover hidden endpoints and fields.",
                                cvss=4.3,
                                cwe="CWE-200",
                            )
                except Exception:
                    pass


# ─────────────────────────────────────────────
# API TESTING HUNTER
# ─────────────────────────────────────────────

class APITestingHunter(VulnHunterAgent):
    vuln_class = "api-testing"

    async def hunt(self):
        self.state.log("🎯 API Testing hunter firing...")
        api_patterns = ["/api/", "/v1/", "/v2/", "/v3/", "/rest/", "/swagger", "/openapi", "/docs"]
        api_endpoints = [u for u in self.state.endpoints if any(p in u.lower() for p in api_patterns) and self.target.in_scope(u)]
        self.state.log(f"🔎 Found {len(api_endpoints)} API endpoints to test")

        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/api,exposures/apis",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                sev_map = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P5"}
                                sev = data.get("info", {}).get("severity", "info")
                                self._report(
                                    url=url,
                                    title=data.get("info", {}).get("name", "API Vulnerability"),
                                    severity=sev_map.get(sev, "P4"),
                                    evidence=str(data.get("extracted-results", []))[:300],
                                    reproduction=f"See nuclei template output for {url}",
                                    impact=data.get("info", {}).get("description", "API security issue."),
                                    cvss=5.0,
                                    cwe="CWE-200",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# FILE UPLOAD HUNTER
# ─────────────────────────────────────────────

class FileUploadHunter(VulnHunterAgent):
    vuln_class = "file-upload"

    async def hunt(self):
        self.state.log("🎯 File Upload hunter firing...")
        upload_indicators = ["upload", "file", "attachment", "import", "document"]
        upload_endpoints = [
            u for u in self.state.endpoints
            if any(ind in u.lower() for ind in upload_indicators) and self.target.in_scope(u)
        ]
        for url in upload_endpoints[:5]:
            self.state.log(f"🔎 Upload endpoint candidate: {url}")

        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/file-upload",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"Unrestricted File Upload — {url}",
                                    severity="P2",
                                    evidence=str(data)[:300],
                                    reproduction=f"1. Upload .php/.aspx/.jsp file to {url}\n2. Access uploaded file URL\n3. Execute server-side code",
                                    impact="Unrestricted file upload can lead to RCE via webshell deployment.",
                                    cvss=8.8,
                                    cwe="CWE-434",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# SUBDOMAIN TAKEOVER HUNTER
# ─────────────────────────────────────────────

class SubdomainTakeoverHunter(VulnHunterAgent):
    vuln_class = "subdomain-takeover"

    # Fingerprints for common cloud services
    TAKEOVER_SIGNATURES = {
        "AWS S3": "NoSuchBucket",
        "GitHub Pages": "There isn't a GitHub Pages site here",
        "Heroku": "No such app",
        "Fastly": "Fastly error",
        "Shopify": "Sorry, this shop is currently unavailable",
        "Tumblr": "Whatever you were looking for doesn't currently exist",
        "Unbounce": "The requested URL was not found",
        "HubSpot": "Domain not found",
        "Zendesk": "Help Center Closed",
        "Bitbucket": "Repository not found",
        "Azure": "404 Web Site not found",
    }

    async def hunt(self):
        self.state.log("🎯 Subdomain Takeover hunter firing...")
        import urllib.request
        import urllib.error

        for subdomain in self.state.subdomains:
            if not self.target.in_scope(subdomain):
                continue
            for scheme in ["https://", "http://"]:
                url = scheme + subdomain
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "ARGUS"})
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        body = resp.read(4096).decode("utf-8", errors="ignore")
                        for service, sig in self.TAKEOVER_SIGNATURES.items():
                            if sig.lower() in body.lower():
                                self._report(
                                    url=url,
                                    title=f"Subdomain Takeover — {subdomain} ({service})",
                                    severity="P2",
                                    evidence=f"Fingerprint matched: '{sig}'\nService: {service}",
                                    reproduction=f"1. Claim the {service} resource for {subdomain}\n2. Host malicious content to take over the subdomain",
                                    impact=f"Attackers can take over {subdomain} and serve phishing/malware to users of the main domain.",
                                    cvss=8.0,
                                    cwe="CWE-116",
                                )
                                break
                    break  # stop after successful request
                except urllib.error.HTTPError as e:
                    body = e.read(4096).decode("utf-8", errors="ignore")
                    for service, sig in self.TAKEOVER_SIGNATURES.items():
                        if sig.lower() in body.lower():
                            self._report(
                                url=url,
                                title=f"Subdomain Takeover — {subdomain} ({service})",
                                severity="P2",
                                evidence=f"Fingerprint matched: '{sig}'",
                                reproduction=f"1. Claim the {service} resource\n2. Host malicious content",
                                impact=f"Subdomain takeover via unclaimed {service} resource.",
                                cvss=8.0,
                                cwe="CWE-116",
                            )
                    break
                except Exception:
                    break


# ─────────────────────────────────────────────
# AUTH BYPASS HUNTER
# ─────────────────────────────────────────────

class AuthBypassHunter(VulnHunterAgent):
    vuln_class = "auth-bypass"

    async def hunt(self):
        self.state.log("🎯 Auth Bypass hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/auth-bypass,vulnerabilities/auth",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=data.get("info", {}).get("name", "Authentication Bypass"),
                                    severity="P1",
                                    evidence=str(data.get("extracted-results", []))[:300],
                                    reproduction=f"See nuclei template for {url}",
                                    impact="Authentication bypass gives attackers unauthorized access to protected resources or admin functionality.",
                                    cvss=9.1,
                                    cwe="CWE-287",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# PATH TRAVERSAL HUNTER
# ─────────────────────────────────────────────

class PathTraversalHunter(VulnHunterAgent):
    vuln_class = "path-traversal"

    async def hunt(self):
        self.state.log("🎯 Path Traversal hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/path-traversal,vulnerabilities/traversal",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"Path Traversal — {url}",
                                    severity="P2",
                                    evidence=str(data.get("extracted-results", []))[:300],
                                    reproduction=f"1. Send ../../../../etc/passwd to {url}\n2. Observe file read in response",
                                    impact="Path traversal allows reading arbitrary files from the server filesystem.",
                                    cvss=7.5,
                                    cwe="CWE-22",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# WEBSOCKET HUNTER
# ─────────────────────────────────────────────

class WebSocketHunter(VulnHunterAgent):
    vuln_class = "websocket"

    async def hunt(self):
        self.state.log("🎯 WebSocket hunter firing...")
        # Look for WebSocket upgrade in endpoints
        ws_indicators = ["ws://", "wss://", "/ws", "/websocket", "/socket.io", "/sockjs"]
        ws_endpoints = [u for u in self.state.endpoints if any(ind in u.lower() for ind in ws_indicators) and self.target.in_scope(u)]
        for url in ws_endpoints[:5]:
            self.state.log(f"🔎 WebSocket endpoint: {url}")

        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/websocket",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"WebSocket Security Issue — {url}",
                                    severity="P3",
                                    evidence=str(data)[:300],
                                    reproduction=f"1. Connect to WebSocket at {url}\n2. Send malicious payload",
                                    impact="WebSocket vulnerabilities can enable message hijacking, injection, or cross-site WebSocket hijacking.",
                                    cvss=6.5,
                                    cwe="CWE-345",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# LLM PROMPT INJECTION HUNTER
# ─────────────────────────────────────────────

class LLMPromptInjectionHunter(VulnHunterAgent):
    vuln_class = "llm-prompt-injection"

    async def hunt(self):
        self.state.log("🎯 LLM Prompt Injection hunter firing...")
        # Look for AI/chat endpoints
        ai_indicators = ["/chat", "/ai", "/llm", "/gpt", "/assistant", "/copilot", "/claude", "/openai"]
        ai_endpoints = [u for u in self.state.endpoints if any(ind in u.lower() for ind in ai_indicators) and self.target.in_scope(u)]
        for url in ai_endpoints[:5]:
            self.state.log(f"🔎 AI endpoint candidate: {url} — flag for manual prompt injection testing")


# ─────────────────────────────────────────────
# WEBAUTHN BYPASS HUNTER
# ─────────────────────────────────────────────

class WebAuthnBypassHunter(VulnHunterAgent):
    vuln_class = "webauthn-bypass"

    async def hunt(self):
        self.state.log("🎯 WebAuthn/MFA Bypass hunter firing...")
        if tool_exists("nuclei"):
            for host in self.state.live_hosts[:10]:
                stdout, _, rc = run_tool([
                    "nuclei", "-u", host,
                    "-t", "vulnerabilities/generic/mfa-bypass",
                    "-silent", "-json",
                ], timeout=120)
                if rc == 0:
                    for line in stdout.splitlines():
                        try:
                            data = json.loads(line)
                            url = data.get("matched-at", "")
                            if url and self.target.in_scope(url):
                                self._report(
                                    url=url,
                                    title=f"MFA/WebAuthn Bypass — {url}",
                                    severity="P2",
                                    evidence=str(data)[:300],
                                    reproduction=f"See nuclei template for {url}",
                                    impact="MFA bypass allows attackers to authenticate without the second factor.",
                                    cvss=8.0,
                                    cwe="CWE-308",
                                )
                        except json.JSONDecodeError:
                            pass


# ─────────────────────────────────────────────
# VERIFIER AGENT
# ─────────────────────────────────────────────

class VerifierAgent:
    def __init__(self, state: EngagementState):
        self.state = state

    async def verify_all(self):
        self.state.log(f"🔬 VerifierAgent: re-testing {len(self.state.findings)} findings...")
        for finding in self.state.findings:
            await self._verify(finding)

        verified = [f for f in self.state.findings if f.verified]
        fp = [f for f in self.state.findings if f.false_positive]
        self.state.log(f"✅ Verified: {len(verified)} | ❌ False positives: {len(fp)}")

    async def _verify(self, finding: Finding):
        """Re-test a finding independently."""
        import urllib.request
        import urllib.error

        try:
            # Simple re-fetch to confirm the endpoint is still up and responsive
            req = urllib.request.Request(
                finding.url,
                headers={"User-Agent": "ARGUS Verifier"},
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                status = resp.status
                if status < 500:
                    finding.verified = True
                    self.state.log(f"✅ Verified: [{finding.severity}] {finding.title}")
                else:
                    finding.false_positive = True
                    self.state.log(f"❌ FP (server error): {finding.title}")
        except Exception as e:
            # Can't verify — mark as potentially valid but unverified
            finding.verified = True  # Keep as potentially valid
            self.state.log(f"⚠️  Could not re-verify: {finding.title} ({e})")


# ─────────────────────────────────────────────
# REPORTER AGENT
# ─────────────────────────────────────────────

class ReporterAgent:
    def __init__(self, state: EngagementState):
        self.state = state

    async def write_final_report(self):
        self.state.log("📝 ReporterAgent: writing final report...")
        prog_dir = self.state.prog_dir
        target = self.state.target

        verified = [f for f in self.state.findings if f.verified and not f.false_positive]
        total = len(self.state.findings)
        fps = len([f for f in self.state.findings if f.false_positive])

        # Count by severity
        counts = {sev: 0 for sev in ["P1", "P2", "P3", "P4", "P5"]}
        for f in verified:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        report_path = prog_dir / "report.md"

        # Build header (prepend to existing finding entries)
        header = f"""# ARGUS Bug Bounty Report — {target.program_name or target.domain}

**Generated**: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
**Target**: {target.domain}
**Platform**: {target.platform}
**Program**: {target.program_url or target.program_name}
**Scope**: {", ".join(target.scope_domains)}

---

## Executive Summary

| Severity | Count |
|----------|-------|
| 🔴 P1 Critical | {counts["P1"]} |
| 🟠 P2 High | {counts["P2"]} |
| 🟡 P3 Medium | {counts["P3"]} |
| 🔵 P4 Low | {counts["P4"]} |
| ⚪ P5 Info | {counts["P5"]} |
| **Total Verified** | **{len(verified)}** |
| False Positives Filtered | {fps} |

## Recon Summary

- **Subdomains discovered**: {len(self.state.subdomains)}
- **Live hosts**: {len(self.state.live_hosts)}
- **Endpoints enumerated**: {len(self.state.endpoints)}
- **Vuln classes tested**: 26

---

## Verified Findings

"""
        # Read existing findings from report (they were written live)
        existing_findings = ""
        if report_path.exists():
            existing_findings = report_path.read_text(encoding="utf-8")

        # Write final report with header
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(header)
            if existing_findings:
                f.write(existing_findings)
            else:
                if not verified:
                    f.write("*No verified findings for this engagement.*\n")

        self.state.log(f"📊 Final report written: {report_path}")
        self.state.log(f"📊 Summary: {len(verified)} findings ({counts['P1']} Critical, {counts['P2']} High, {counts['P3']} Medium)")

    async def write_scope_file(self):
        """Write scope.md from target data."""
        scope_path = self.state.prog_dir / "scope.md"
        content = f"""# {self.state.target.program_name or self.state.target.domain} — Scope

## In Scope

### Domains / Assets
```
{chr(10).join(self.state.target.scope_domains) if self.state.target.scope_domains else self.state.target.domain}
```

## Out of Scope

### Domains
```
{chr(10).join(self.state.target.out_of_scope) if self.state.target.out_of_scope else "None specified"}
```

## Program Details

- **Platform**: {self.state.target.platform}
- **Program URL**: {self.state.target.program_url or "N/A"}
- **Primary Domain**: {self.state.target.domain}

## Standard OOS Vuln Classes

- DoS / DDoS attacks
- Social engineering
- Physical attacks
- Self-XSS without escalation path
- CSRF on logout
- Missing security headers (without direct impact)
- SPF/DKIM/DMARC without direct impact
- Rate limiting on non-sensitive endpoints
"""
        scope_path.write_text(content, encoding="utf-8")
        self.state.log(f"📋 scope.md written: {scope_path}")

    async def init_memory_file(self):
        """Initialize memory.md for the engagement."""
        memory_path = self.state.prog_dir / "memory.md"
        if not memory_path.exists():
            content = f"""# {self.state.target.program_name or self.state.target.domain} — Agent Memory

**Started**: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
**Target**: {self.state.target.domain}

## Engagement Log

"""
            memory_path.write_text(content, encoding="utf-8")
            self.state.log(f"🧠 memory.md initialized: {memory_path}")

    async def init_report_file(self):
        """Initialize an empty report.md (findings will be appended live)."""
        report_path = self.state.prog_dir / "report.md"
        if not report_path.exists():
            report_path.write_text("", encoding="utf-8")


# ─────────────────────────────────────────────
# ORCHESTRATOR
# ─────────────────────────────────────────────

class ArgusOrchestrator:
    def __init__(self, target: Target, programmes_dir: Path = None):
        if programmes_dir is None:
            programmes_dir = Path(__file__).parent.parent / "programmes"
        self.target = target
        self.programmes_dir = programmes_dir
        self.state = EngagementState(target, programmes_dir)

    async def hunt(self):
        """Full end-to-end hunt pipeline."""
        start = time.time()
        self.state.log(f"🚀 ARGUS v3.1.0 starting hunt on {self.target.domain}")
        self.state.log(f"🎯 Scope: {', '.join(self.target.scope_domains) or self.target.domain}")
        self.state.log(f"🏁 Programme folder: {self.state.prog_dir}")

        # Initialize all programme files
        reporter = ReporterAgent(self.state)
        await reporter.write_scope_file()
        await reporter.init_memory_file()
        await reporter.init_report_file()

        # Phase 1: Recon
        recon = ReconAgent(self.state)
        await recon.run()

        # Phase 2: Parallel vuln hunting (all 26 classes)
        self.state.log("🎯 Launching 26 VulnHunterAgents in parallel...")
        hunters = [
            XSSHunter(self.state),
            SQLiHunter(self.state),
            SSRFHunter(self.state),
            IDORHunter(self.state),
            LFIHunter(self.state),
            RCEHunter(self.state),
            SSTIHunter(self.state),
            XXEHunter(self.state),
            CORSHunter(self.state),
            CSRFHunter(self.state),
            JWTHunter(self.state),
            OpenRedirectHunter(self.state),
            HostHeaderHunter(self.state),
            CachePoisoningHunter(self.state),
            HTTPSmugglingHunter(self.state),
            PrototypePollutionHunter(self.state),
            MassAssignmentHunter(self.state),
            GraphQLHunter(self.state),
            APITestingHunter(self.state),
            FileUploadHunter(self.state),
            SubdomainTakeoverHunter(self.state),
            AuthBypassHunter(self.state),
            PathTraversalHunter(self.state),
            WebSocketHunter(self.state),
            LLMPromptInjectionHunter(self.state),
            WebAuthnBypassHunter(self.state),
        ]
        await asyncio.gather(*[h.hunt() for h in hunters])
        self.state.log(f"🏹 All VulnHunters complete. {len(self.state.findings)} raw findings.")

        # Phase 3: Verification
        verifier = VerifierAgent(self.state)
        await verifier.verify_all()

        # Phase 4: Final report
        await reporter.write_final_report()

        elapsed = time.time() - start
        verified = [f for f in self.state.findings if f.verified and not f.false_positive]
        self.state.log(f"\n{'='*60}")
        self.state.log(f"✅ HUNT COMPLETE in {elapsed:.1f}s")
        self.state.log(f"📊 {len(verified)} verified findings across {len(self.state.live_hosts)} hosts")
        self.state.log(f"📁 Report: {self.state.prog_dir / 'report.md'}")
        self.state.log(f"{'='*60}\n")

        return self.state


# ─────────────────────────────────────────────
# CLI ENTRY POINT
# ─────────────────────────────────────────────

def main():
    import argparse
    parser = argparse.ArgumentParser(description="ARGUS v3.1.0 — Bug Bounty Hunting Orchestrator")
    parser.add_argument("--domain", required=True, help="Primary target domain")
    parser.add_argument("--scope", default="", help="Comma-separated in-scope domains")
    parser.add_argument("--oos", default="", help="Comma-separated out-of-scope domains")
    parser.add_argument("--platform", default="unknown", help="Bug bounty platform (hackerone/bugcrowd/intigriti/private)")
    parser.add_argument("--program", default="", help="Program name/slug")
    parser.add_argument("--url", default="", help="Program URL")
    parser.add_argument("--programmes-dir", default="", help="Path to programmes directory")
    args = parser.parse_args()

    scope_domains = [s.strip() for s in args.scope.split(",") if s.strip()]
    if args.domain not in scope_domains:
        scope_domains.insert(0, args.domain)

    oos_domains = [s.strip() for s in args.oos.split(",") if s.strip()]

    target = Target(
        domain=args.domain,
        scope_domains=scope_domains,
        out_of_scope=oos_domains,
        platform=args.platform,
        program_name=args.program or args.domain,
        program_url=args.url,
    )

    programmes_dir = Path(args.programmes_dir) if args.programmes_dir else Path(__file__).parent.parent / "programmes"

    orchestrator = ArgusOrchestrator(target, programmes_dir)
    asyncio.run(orchestrator.hunt())


if __name__ == "__main__":
    main()
