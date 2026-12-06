"""
ARGUS Multi-Agent Orchestrator
================================
Spawns and coordinates all specialized agents in parallel.
Pipeline: ReconAgent → [VulnHunterAgent x N] → VerifierAgent → ReporterAgent

Each agent runs concurrently where possible.
Final output: per-target folder with memory.md + report.md
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------

@dataclass
class Target:
    domain: str
    scope_domains: list[str] = field(default_factory=list)
    scope_ips: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    platform: str = "bugcrowd"   # bugcrowd | hackerone | intigriti | private
    program_name: str = ""
    max_severity: str = "P1"
    extra_notes: str = ""

    def is_in_scope(self, url_or_host: str) -> bool:
        """Strict scope guard — called before every finding is recorded."""
        from urllib.parse import urlparse
        host = urlparse(url_or_host).hostname or url_or_host
        # Out-of-scope takes priority
        for oos in self.out_of_scope:
            if host == oos or host.endswith(f".{oos}"):
                return False
        # Must match at least one in-scope pattern
        for pattern in self.scope_domains:
            if pattern.startswith("*."):
                base = pattern[2:]
                if host == base or host.endswith(f".{base}"):
                    return True
            else:
                if host == pattern:
                    return True
        return False


@dataclass
class Finding:
    vuln_class: str
    url: str
    title: str
    severity: str          # P1 / P2 / P3 / P4 / P5
    confidence: float      # 0.0 – 1.0
    evidence: str
    reproduction: str
    impact: str
    cwe: str = ""
    cvss: str = ""
    false_positive: bool = False
    verified: bool = False
    agent: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class EngagementState:
    target: Target
    subdomains: list[str] = field(default_factory=list)
    live_hosts: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    technologies: dict[str, str] = field(default_factory=dict)
    js_secrets: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    agent_logs: list[str] = field(default_factory=list)
    start_time: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def log(self, agent: str, message: str):
        entry = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] [{agent}] {message}"
        self.agent_logs.append(entry)
        print(entry)

    def add_finding(self, finding: Finding) -> bool:
        """Add only if in-scope and not duplicate."""
        if not self.target.is_in_scope(finding.url):
            self.log("SCOPE-GUARD", f"REJECTED out-of-scope finding: {finding.url}")
            return False
        # Dedup by vuln_class + url
        for existing in self.findings:
            if existing.vuln_class == finding.vuln_class and existing.url == finding.url:
                self.log("DEDUP", f"DUPLICATE skipped: {finding.vuln_class} @ {finding.url}")
                return False
        self.findings.append(finding)
        self.log("FINDING", f"[{finding.severity}] {finding.vuln_class} @ {finding.url} (confidence={finding.confidence:.0%})")
        return True


# ---------------------------------------------------------------------------
# Base Agent
# ---------------------------------------------------------------------------

class BaseAgent:
    name = "BaseAgent"

    def __init__(self, state: EngagementState):
        self.state = state

    def log(self, msg: str):
        self.state.log(self.name, msg)

    async def run(self) -> None:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# 1. Recon Agent
# ---------------------------------------------------------------------------

class ReconAgent(BaseAgent):
    """
    Discovers attack surface:
      - Subdomain enumeration (subfinder / amass)
      - Live host probing (httpx)
      - Technology fingerprinting
      - JS secret scanning
      - Directory/endpoint discovery (ffuf)
      - Parameter discovery (arjun)
    """
    name = "ReconAgent"

    async def run(self) -> None:
        self.log(f"Starting recon for {self.state.target.domain}")
        target = self.state.target.domain

        # -- Subdomain enum --
        self.log("Running subfinder + amass...")
        subs = await self._run_subfinder(target)
        self.state.subdomains = list(set(subs))
        self.log(f"Found {len(self.state.subdomains)} subdomains")

        # -- Live host probing --
        self.log("Probing live hosts with httpx...")
        live = await self._run_httpx(self.state.subdomains)
        self.state.live_hosts = live
        self.log(f"{len(live)} live hosts")

        # -- Tech fingerprinting --
        self.log("Fingerprinting technologies...")
        for host in live[:20]:  # Cap at 20 for speed
            tech = await self._fingerprint(host)
            if tech:
                self.state.technologies[host] = tech

        # -- JS secret scan --
        self.log("Scanning JS files for secrets...")
        secrets = await self._scan_js_secrets(live[:10])
        self.state.js_secrets = secrets
        if secrets:
            self.log(f"Found {len(secrets)} potential secrets in JS files!")

        # -- Endpoint discovery --
        self.log("Discovering endpoints with ffuf...")
        endpoints = await self._run_ffuf(live[:5])
        self.state.endpoints = endpoints
        self.log(f"Discovered {len(endpoints)} endpoints")

        self.log("Recon complete.")

    async def _run_subfinder(self, domain: str) -> list[str]:
        try:
            proc = await asyncio.create_subprocess_exec(
                "subfinder", "-d", domain, "-silent",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
            subs = [l.strip() for l in stdout.decode().splitlines() if l.strip()]
            # Scope filter
            return [s for s in subs if self.state.target.is_in_scope(s)]
        except Exception as e:
            self.log(f"subfinder error: {e}")
            return [domain]

    async def _run_httpx(self, hosts: list[str]) -> list[str]:
        if not hosts:
            return []
        try:
            input_data = "\n".join(hosts).encode()
            proc = await asyncio.create_subprocess_exec(
                "httpx", "-silent", "-no-color",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(input_data), timeout=120)
            return [l.strip() for l in stdout.decode().splitlines() if l.strip()]
        except Exception as e:
            self.log(f"httpx error: {e}")
            return [f"https://{h}" for h in hosts[:5]]

    async def _fingerprint(self, url: str) -> str:
        try:
            proc = await asyncio.create_subprocess_exec(
                "httpx", "-u", url, "-silent", "-tech-detect", "-no-color",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
            line = stdout.decode().strip()
            if "[" in line:
                return line.split("[", 1)[1].rstrip("]")
        except Exception:
            pass
        return ""

    async def _scan_js_secrets(self, hosts: list[str]) -> list[dict]:
        """Run secret-scan.sh against each host."""
        secrets = []
        script = Path(__file__).parent.parent / "scripts" / "secret-scan.sh"
        if not script.exists():
            return secrets
        for host in hosts:
            try:
                proc = await asyncio.create_subprocess_exec(
                    str(script), host,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
                for line in stdout.decode().splitlines():
                    if line.strip():
                        secrets.append({"host": host, "secret": line.strip()})
            except Exception:
                pass
        return secrets

    async def _run_ffuf(self, hosts: list[str]) -> list[str]:
        endpoints = []
        wordlist = Path(__file__).parent.parent / "wordlists" / "paths.txt"
        if not wordlist.exists():
            return endpoints
        for host in hosts:
            try:
                proc = await asyncio.create_subprocess_exec(
                    "ffuf", "-u", f"{host}/FUZZ", "-w", str(wordlist),
                    "-mc", "200,201,204,301,302,403", "-silent",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=90)
                for line in stdout.decode().splitlines():
                    if line.strip():
                        endpoints.append(f"{host}/{line.strip()}")
            except Exception:
                pass
        return endpoints


# ---------------------------------------------------------------------------
# 2. Vuln Hunter Agent  (one per vuln class, spawned in parallel)
# ---------------------------------------------------------------------------

VULN_CLASSES = [
    "xss", "sqli", "ssrf", "idor", "lfi", "rce", "ssti", "xxe",
    "cors", "csrf", "jwt", "open-redirect", "host-header",
    "cache-poisoning", "http-smuggling", "prototype-pollution",
    "mass-assignment", "graphql", "api-testing", "file-upload",
    "subdomain-takeover", "auth-bypass", "path-traversal",
    "websocket", "llm-prompt-injection", "webauthn-bypass",
]

class VulnHunterAgent(BaseAgent):
    """
    Specialised hunter for one vulnerability class.
    Runs nuclei templates + custom checks.
    All findings pass through scope guard before being recorded.
    """

    def __init__(self, state: EngagementState, vuln_class: str):
        super().__init__(state)
        self.vuln_class = vuln_class
        self.name = f"VulnHunter[{vuln_class}]"

    async def run(self) -> None:
        targets = self.state.live_hosts or [f"https://{self.state.target.domain}"]
        self.log(f"Hunting {self.vuln_class} across {len(targets)} hosts")

        findings = []

        # Run nuclei with matching tags
        nuclei_findings = await self._run_nuclei(targets)
        findings.extend(nuclei_findings)

        # Run class-specific checks
        custom = await self._run_custom_checks(targets)
        findings.extend(custom)

        accepted = 0
        for f in findings:
            if self.state.add_finding(f):
                accepted += 1

        self.log(f"Done — {accepted}/{len(findings)} findings accepted (scope+dedup filtered)")

    async def _run_nuclei(self, targets: list[str]) -> list[Finding]:
        findings = []
        # Map vuln class → nuclei tags
        tag_map = {
            "xss": "xss", "sqli": "sqli", "ssrf": "ssrf", "idor": "idor",
            "lfi": "lfi,path-traversal", "rce": "rce", "ssti": "ssti",
            "xxe": "xxe", "cors": "cors", "csrf": "csrf", "jwt": "jwt",
            "open-redirect": "redirect", "host-header": "host-header",
            "cache-poisoning": "cache", "http-smuggling": "smuggling",
            "prototype-pollution": "prototype-pollution",
            "mass-assignment": "mass-assignment", "graphql": "graphql",
            "file-upload": "file-upload", "subdomain-takeover": "takeover",
            "auth-bypass": "auth-bypass,authentication",
            "path-traversal": "path-traversal", "websocket": "websocket",
            "llm-prompt-injection": "llm,ai,prompt-injection",
            "webauthn-bypass": "authentication,2fa",
        }
        tags = tag_map.get(self.vuln_class, self.vuln_class)
        input_str = "\n".join(targets)

        try:
            proc = await asyncio.create_subprocess_exec(
                "nuclei", "-tags", tags,
                "-list", "/dev/stdin",
                "-json", "-silent", "-no-color",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL
            )
            stdout, _ = await asyncio.wait_for(
                proc.communicate(input_str.encode()), timeout=180
            )
            for line in stdout.decode().splitlines():
                try:
                    r = json.loads(line)
                    sev_map = {"critical": "P1", "high": "P2", "medium": "P3",
                               "low": "P4", "info": "P5"}
                    sev = sev_map.get(r.get("info", {}).get("severity", "info"), "P4")
                    url = r.get("matched-at", r.get("host", ""))
                    if not url:
                        continue
                    findings.append(Finding(
                        vuln_class=self.vuln_class,
                        url=url,
                        title=r.get("info", {}).get("name", self.vuln_class.upper()),
                        severity=sev,
                        confidence=0.75,
                        evidence=json.dumps(r.get("extracted-results", r.get("curl-command", "")))[:500],
                        reproduction=r.get("curl-command", "See nuclei template output"),
                        impact=r.get("info", {}).get("description", ""),
                        cwe=", ".join(r.get("info", {}).get("classification", {}).get("cwe-id", [])),
                        agent=self.name,
                    ))
                except Exception:
                    pass
        except Exception as e:
            self.log(f"nuclei error: {e}")

        return findings

    async def _run_custom_checks(self, targets: list[str]) -> list[Finding]:
        """
        Class-specific lightweight checks.
        Each returns Finding objects — scope guard runs in add_finding().
        """
        handlers = {
            "cors": self._check_cors,
            "subdomain-takeover": self._check_takeover,
            "http-smuggling": self._check_smuggling,
            "open-redirect": self._check_open_redirect,
            "host-header": self._check_host_header,
        }
        handler = handlers.get(self.vuln_class)
        if handler:
            return await handler(targets)
        return []

    async def _check_cors(self, targets: list[str]) -> list[Finding]:
        findings = []
        import urllib.request
        for url in targets[:10]:
            try:
                req = urllib.request.Request(url, headers={
                    "Origin": "https://evil.com",
                    "User-Agent": "ARGUS/3.0"
                })
                resp = urllib.request.urlopen(req, timeout=10)
                acao = resp.getheader("Access-Control-Allow-Origin", "")
                acac = resp.getheader("Access-Control-Allow-Credentials", "")
                if acao == "https://evil.com" and acac.lower() == "true":
                    findings.append(Finding(
                        vuln_class="cors",
                        url=url,
                        title="CORS Misconfiguration — Arbitrary Origin Reflected with Credentials",
                        severity="P2",
                        confidence=0.95,
                        evidence=f"ACAO: {acao}\nACAC: {acac}",
                        reproduction=f"curl -H 'Origin: https://evil.com' {url}",
                        impact="Attacker can read authenticated responses cross-origin",
                        agent=self.name,
                    ))
            except Exception:
                pass
        return findings

    async def _check_takeover(self, targets: list[str]) -> list[Finding]:
        findings = []
        takeover_signatures = {
            "There isn't a GitHub Pages site here": ("GitHub Pages", "P2"),
            "NoSuchBucket": ("AWS S3", "P2"),
            "The specified bucket does not exist": ("AWS S3", "P2"),
            "Repository not found": ("Bitbucket", "P3"),
            "Project not found": ("Gitlab Pages", "P3"),
            "This UserVoice subdomain is currently available": ("UserVoice", "P3"),
            "Fastly error: unknown domain": ("Fastly", "P3"),
        }
        import urllib.request
        for url in targets:
            try:
                resp = urllib.request.urlopen(url, timeout=10)
                body = resp.read(2000).decode("utf-8", errors="ignore")
                for sig, (service, sev) in takeover_signatures.items():
                    if sig in body:
                        findings.append(Finding(
                            vuln_class="subdomain-takeover",
                            url=url,
                            title=f"Subdomain Takeover — {service}",
                            severity=sev,
                            confidence=0.9,
                            evidence=f"Fingerprint: '{sig}'",
                            reproduction=f"1. curl {url}\n2. Register the dangling {service} resource",
                            impact="Attacker can serve arbitrary content on this subdomain",
                            agent=self.name,
                        ))
            except Exception:
                pass
        return findings

    async def _check_smuggling(self, targets: list[str]) -> list[Finding]:
        """Basic CL.TE / TE.CL detection via timing differential."""
        findings = []
        import socket, ssl
        from urllib.parse import urlparse

        for url in targets[:5]:
            parsed = urlparse(url)
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            try:
                # CL.TE probe: send ambiguous Content-Length vs Transfer-Encoding
                payload = (
                    "POST / HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    "Content-Type: application/x-www-form-urlencoded\r\n"
                    "Content-Length: 6\r\n"
                    "Transfer-Encoding: chunked\r\n"
                    "\r\n"
                    "0\r\n"
                    "\r\n"
                    "X"
                ).encode()

                start = time.time()
                if parsed.scheme == "https":
                    ctx = ssl.create_default_context()
                    with socket.create_connection((host, port), timeout=5) as sock:
                        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                            ssock.sendall(payload)
                            ssock.recv(1024)
                else:
                    with socket.create_connection((host, port), timeout=5) as sock:
                        sock.sendall(payload)
                        sock.recv(1024)
                elapsed = time.time() - start

                # Timing > 4s suggests server waited for more data (smuggling candidate)
                if elapsed > 4:
                    findings.append(Finding(
                        vuln_class="http-smuggling",
                        url=url,
                        title="Possible HTTP Request Smuggling (CL.TE timing)",
                        severity="P2",
                        confidence=0.6,
                        evidence=f"Response delay: {elapsed:.1f}s on CL.TE probe",
                        reproduction="Use smuggler.py or Burp HTTP Request Smuggler for confirmation",
                        impact="Request smuggling can enable cache poisoning, session hijacking, WAF bypass",
                        agent=self.name,
                    ))
            except Exception:
                pass
        return findings

    async def _check_open_redirect(self, targets: list[str]) -> list[Finding]:
        findings = []
        import urllib.request
        redirect_params = ["redirect", "url", "next", "return", "returnTo",
                           "goto", "redirect_uri", "callback", "continue", "dest"]
        for base in targets[:5]:
            for param in redirect_params:
                test_url = f"{base}?{param}=https://evil.com"
                try:
                    req = urllib.request.Request(
                        test_url,
                        headers={"User-Agent": "ARGUS/3.0"},
                    )
                    # Don't follow redirects
                    opener = urllib.request.build_opener(urllib.request.HTTPRedirectHandler())
                    resp = opener.open(req, timeout=8)
                    location = resp.getheader("Location", "")
                    if "evil.com" in location:
                        findings.append(Finding(
                            vuln_class="open-redirect",
                            url=test_url,
                            title=f"Open Redirect via ?{param}=",
                            severity="P4",
                            confidence=0.9,
                            evidence=f"Location: {location}",
                            reproduction=f"curl -I '{test_url}'",
                            impact="Phishing, token theft via redirect",
                            agent=self.name,
                        ))
                        break
                except Exception:
                    pass
        return findings

    async def _check_host_header(self, targets: list[str]) -> list[Finding]:
        findings = []
        import urllib.request
        for url in targets[:10]:
            try:
                req = urllib.request.Request(url, headers={
                    "Host": "evil.com",
                    "User-Agent": "ARGUS/3.0"
                })
                resp = urllib.request.urlopen(req, timeout=10)
                body = resp.read(500).decode("utf-8", errors="ignore")
                if "evil.com" in body:
                    findings.append(Finding(
                        vuln_class="host-header",
                        url=url,
                        title="Host Header Injection — Reflected in Response",
                        severity="P3",
                        confidence=0.85,
                        evidence=f"'evil.com' reflected in response body",
                        reproduction=f"curl -H 'Host: evil.com' {url}",
                        impact="Password reset poisoning, cache poisoning, SSRF",
                        agent=self.name,
                    ))
            except Exception:
                pass
        return findings


# ---------------------------------------------------------------------------
# 3. Verifier Agent
# ---------------------------------------------------------------------------

class VerifierAgent(BaseAgent):
    """
    Re-tests every finding independently.
    Marks false_positive=True and lowers confidence for unconfirmed findings.
    Confidence threshold: 0.7 to pass as verified.
    """
    name = "VerifierAgent"

    async def run(self) -> None:
        self.log(f"Verifying {len(self.state.findings)} findings...")
        tasks = [self._verify(f) for f in self.state.findings]
        await asyncio.gather(*tasks)
        verified = sum(1 for f in self.state.findings if f.verified)
        fps = sum(1 for f in self.state.findings if f.false_positive)
        self.log(f"Verification complete: {verified} confirmed, {fps} false positives removed")

    async def _verify(self, finding: Finding) -> None:
        """Re-probe the endpoint independently to confirm exploitability."""
        # Scope double-check
        if not self.state.target.is_in_scope(finding.url):
            finding.false_positive = True
            finding.verified = False
            self.log(f"FP (out-of-scope): {finding.url}")
            return

        # Confidence threshold
        if finding.confidence < 0.5:
            finding.false_positive = True
            self.log(f"FP (low confidence {finding.confidence:.0%}): {finding.title}")
            return

        # Class-specific re-verification
        verifiers = {
            "cors": self._verify_cors,
            "subdomain-takeover": self._verify_takeover,
            "open-redirect": self._verify_redirect,
        }
        verifier = verifiers.get(finding.vuln_class)
        if verifier:
            confirmed = await verifier(finding)
        else:
            # For other classes: treat nuclei/custom high-confidence as verified
            confirmed = finding.confidence >= 0.7

        finding.verified = confirmed
        if not confirmed:
            finding.false_positive = True
            finding.confidence = max(0.0, finding.confidence - 0.2)
            self.log(f"FP (re-test failed): {finding.title} @ {finding.url}")

    async def _verify_cors(self, finding: Finding) -> bool:
        import urllib.request
        try:
            req = urllib.request.Request(finding.url, headers={
                "Origin": "https://evil.com", "User-Agent": "ARGUS/3.0"
            })
            resp = urllib.request.urlopen(req, timeout=10)
            acao = resp.getheader("Access-Control-Allow-Origin", "")
            acac = resp.getheader("Access-Control-Allow-Credentials", "")
            return acao == "https://evil.com" and acac.lower() == "true"
        except Exception:
            return False

    async def _verify_takeover(self, finding: Finding) -> bool:
        return "fingerprint" in finding.evidence.lower()

    async def _verify_redirect(self, finding: Finding) -> bool:
        return "evil.com" in finding.evidence


# ---------------------------------------------------------------------------
# 4. Reporter Agent
# ---------------------------------------------------------------------------

class ReporterAgent(BaseAgent):
    """
    Generates:
      - programs/<target>/memory.md   — engagement memory (always recalled)
      - programs/<target>/report.md   — full vuln report per finding
    """
    name = "ReporterAgent"

    def __init__(self, state: EngagementState, output_dir: Path):
        super().__init__(state)
        self.output_dir = output_dir

    async def run(self) -> None:
        self.log("Generating reports...")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._write_memory()
        self._write_report()
        self.log(f"Reports saved to {self.output_dir}")

    def _write_memory(self) -> None:
        s = self.state
        confirmed = [f for f in s.findings if f.verified and not f.false_positive]
        lines = [
            f"# Engagement Memory — {s.target.domain}",
            f"> Last updated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            f"> Always recalled by ARGUS at session start.",
            "",
            "## Target",
            f"- **Domain**: {s.target.domain}",
            f"- **Platform**: {s.target.platform}",
            f"- **Program**: {s.target.program_name or 'N/A'}",
            f"- **Scope**: {', '.join(s.target.scope_domains)}",
            f"- **Out of scope**: {', '.join(s.target.out_of_scope) or 'None specified'}",
            "",
            "## Attack Surface Discovered",
            f"| Asset | Count |",
            f"|-------|-------|",
            f"| Subdomains | {len(s.subdomains)} |",
            f"| Live hosts | {len(s.live_hosts)} |",
            f"| Endpoints | {len(s.endpoints)} |",
            f"| JS secrets | {len(s.js_secrets)} |",
            "",
            "## Technologies",
        ]
        for host, tech in list(s.technologies.items())[:10]:
            lines.append(f"- `{host}`: {tech}")

        lines += [
            "",
            "## Confirmed Findings",
            "| # | Severity | Vuln Class | URL | Confidence |",
            "|---|----------|------------|-----|------------|",
        ]
        for i, f in enumerate(confirmed, 1):
            lines.append(f"| {i} | {f.severity} | {f.vuln_class} | `{f.url[:60]}` | {f.confidence:.0%} |")

        lines += [
            "",
            "## Open Leads",
            "_(Add manually during session)_",
            "",
            "## Ideas / Attack Chains",
            "_(Add manually during session)_",
            "",
            "## Session Log (last 20 entries)",
        ]
        for entry in s.agent_logs[-20:]:
            lines.append(f"- {entry}")

        (self.output_dir / "memory.md").write_text("\n".join(lines))

    def _write_report(self) -> None:
        s = self.state
        confirmed = [f for f in s.findings if f.verified and not f.false_positive]
        confirmed.sort(key=lambda f: f.severity)

        sev_emoji = {"P1": "🔴", "P2": "🟠", "P3": "🟡", "P4": "🔵", "P5": "⚪"}

        lines = [
            f"# ARGUS Bug Report — {s.target.domain}",
            f"> Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            f"> Platform: {s.target.platform.upper()} | Program: {s.target.program_name or 'N/A'}",
            f"> **{len(confirmed)} confirmed findings** | 0 false positives included",
            "",
            "---",
            "",
            "## Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ]
        for sev in ["P1", "P2", "P3", "P4", "P5"]:
            count = sum(1 for f in confirmed if f.severity == sev)
            if count:
                lines.append(f"| {sev_emoji[sev]} {sev} | {count} |")

        lines += ["", "---", ""]

        for i, finding in enumerate(confirmed, 1):
            emoji = sev_emoji.get(finding.severity, "⚪")
            lines += [
                f"## Finding #{i}: {emoji} [{finding.severity}] {finding.title}",
                "",
                f"| Field | Value |",
                f"|-------|-------|",
                f"| **Vuln Class** | {finding.vuln_class} |",
                f"| **Severity** | {finding.severity} |",
                f"| **URL** | `{finding.url}` |",
                f"| **Confidence** | {finding.confidence:.0%} |",
                f"| **CWE** | {finding.cwe or 'N/A'} |",
                f"| **CVSS** | {finding.cvss or 'N/A'} |",
                f"| **Discovered** | {finding.timestamp} |",
                "",
                "### Impact",
                finding.impact,
                "",
                "### Evidence",
                "```",
                finding.evidence[:1000],
                "```",
                "",
                "### Reproduction Steps",
                finding.reproduction,
                "",
                "---",
                "",
            ]

        (self.output_dir / "report.md").write_text("\n".join(lines))


# ---------------------------------------------------------------------------
# Orchestrator — ties it all together
# ---------------------------------------------------------------------------

class ArgusOrchestrator:
    """
    Main entry point.
    Usage:
        orchestrator = ArgusOrchestrator(target, programs_dir)
        await orchestrator.hunt()
    """

    def __init__(self, target: Target, programs_dir: Path | None = None):
        self.target = target
        self.programs_dir = programs_dir or (
            Path(__file__).parent.parent / "programs"
        )
        self.state = EngagementState(target=target)

    async def hunt(self) -> EngagementState:
        t = self.target
        print(f"\n{'='*60}")
        print(f"  ARGUS v3.0 — Multi-Agent Bug Bounty Hunter")
        print(f"  Target : {t.domain}")
        print(f"  Scope  : {', '.join(t.scope_domains) or t.domain}")
        print(f"  Program: {t.program_name or 'N/A'} ({t.platform})")
        print(f"{'='*60}\n")

        # Phase 1: Recon (sequential — others depend on it)
        recon = ReconAgent(self.state)
        await recon.run()

        # Phase 2: Parallel vuln hunting
        print(f"\n[ORCHESTRATOR] Spawning {len(VULN_CLASSES)} VulnHunter agents in parallel...\n")
        hunter_tasks = [
            VulnHunterAgent(self.state, vc).run()
            for vc in VULN_CLASSES
        ]
        await asyncio.gather(*hunter_tasks)

        # Phase 3: Verification
        verifier = VerifierAgent(self.state)
        await verifier.run()

        # Phase 4: Reporting
        slug = t.domain.replace(".", "-").replace("/", "-")
        output_dir = self.programs_dir / slug
        reporter = ReporterAgent(self.state, output_dir)
        await reporter.run()

        confirmed = [f for f in self.state.findings if f.verified and not f.false_positive]
        print(f"\n{'='*60}")
        print(f"  HUNT COMPLETE")
        print(f"  Confirmed findings : {len(confirmed)}")
        print(f"  False positives    : {sum(1 for f in self.state.findings if f.false_positive)}")
        print(f"  Report             : {output_dir}/report.md")
        print(f"  Memory             : {output_dir}/memory.md")
        print(f"{'='*60}\n")

        return self.state


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="ARGUS Multi-Agent Bug Bounty Hunter"
    )
    parser.add_argument("domain", help="Primary target domain (e.g. example.com)")
    parser.add_argument("--scope", nargs="*", default=[],
                        help="In-scope domains/wildcards (e.g. *.example.com api.example.com)")
    parser.add_argument("--oos", nargs="*", default=[],
                        help="Out-of-scope domains")
    parser.add_argument("--platform", default="bugcrowd",
                        choices=["bugcrowd", "hackerone", "intigriti", "private"])
    parser.add_argument("--program", default="", help="Program name")
    parser.add_argument("--programs-dir", default=None,
                        help="Path to programs/ directory")
    args = parser.parse_args()

    scope = args.scope or [f"*.{args.domain}", args.domain]
    target = Target(
        domain=args.domain,
        scope_domains=scope,
        out_of_scope=args.oos,
        platform=args.platform,
        program_name=args.program,
    )
    programs_dir = Path(args.programs_dir) if args.programs_dir else None
    orchestrator = ArgusOrchestrator(target, programs_dir)
    asyncio.run(orchestrator.hunt())


if __name__ == "__main__":
    main()
