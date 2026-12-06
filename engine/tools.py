"""
ARGUS Tool Execution Engine
Wraps real security tools via subprocess with timeout, output capture, and error handling.
All tool calls require explicit scope validation before execution.
"""
from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .scope import ScopeGuard


@dataclass
class ToolResult:
    tool: str
    target: str
    success: bool
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0
    findings: list[dict] = field(default_factory=list)
    raw_path: Path | None = None


class ToolNotFoundError(RuntimeError):
    pass


class OutOfScopeError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Base runner
# ---------------------------------------------------------------------------

async def _run(cmd: list[str], timeout: int = 300) -> tuple[str, str, int]:
    """Run a subprocess asynchronously with timeout."""
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return "", f"[ARGUS] Timed out after {timeout}s", 1
    return stdout.decode(errors="replace"), stderr.decode(errors="replace"), proc.returncode


def _require_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise ToolNotFoundError(
            f"Tool '{name}' not found in PATH. Install it or add to PATH."
        )
    return path


# ---------------------------------------------------------------------------
# Recon Tools
# ---------------------------------------------------------------------------

async def run_subfinder(domain: str, scope: ScopeGuard, output_dir: Path) -> ToolResult:
    """Subdomain enumeration with subfinder."""
    _require_tool("subfinder")
    if not scope.is_in_scope(domain):
        raise OutOfScopeError(f"{domain} is not in scope")

    out_file = output_dir / f"subfinder_{domain}.txt"
    cmd = ["subfinder", "-d", domain, "-o", str(out_file), "-silent"]
    stdout, stderr, rc = await _run(cmd, timeout=120)

    subdomains = []
    if out_file.exists():
        subdomains = [l.strip() for l in out_file.read_text().splitlines() if l.strip()]

    return ToolResult(
        tool="subfinder",
        target=domain,
        success=rc == 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=[{"type": "subdomain", "value": s} for s in subdomains],
        raw_path=out_file,
    )


async def run_amass(domain: str, scope: ScopeGuard, output_dir: Path) -> ToolResult:
    """Deep subdomain enumeration with amass."""
    _require_tool("amass")
    if not scope.is_in_scope(domain):
        raise OutOfScopeError(f"{domain} is not in scope")

    out_file = output_dir / f"amass_{domain}.txt"
    cmd = ["amass", "enum", "-passive", "-d", domain, "-o", str(out_file)]
    stdout, stderr, rc = await _run(cmd, timeout=300)

    subdomains = []
    if out_file.exists():
        subdomains = [l.strip() for l in out_file.read_text().splitlines() if l.strip()]

    return ToolResult(
        tool="amass",
        target=domain,
        success=rc == 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=[{"type": "subdomain", "value": s} for s in subdomains],
        raw_path=out_file,
    )


async def run_httpx(targets: list[str], scope: ScopeGuard, output_dir: Path) -> ToolResult:
    """HTTP probing — resolve live hosts, detect technologies."""
    _require_tool("httpx")
    in_scope = [t for t in targets if scope.is_in_scope(t)]
    if not in_scope:
        raise OutOfScopeError("No in-scope targets provided")

    in_file = output_dir / "httpx_input.txt"
    out_file = output_dir / "httpx_output.jsonl"
    in_file.write_text("\n".join(in_scope))

    cmd = [
        "httpx",
        "-l", str(in_file),
        "-o", str(out_file),
        "-json",
        "-tech-detect",
        "-status-code",
        "-title",
        "-silent",
    ]
    stdout, stderr, rc = await _run(cmd, timeout=180)

    findings = []
    if out_file.exists():
        for line in out_file.read_text().splitlines():
            if line.strip():
                try:
                    findings.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    return ToolResult(
        tool="httpx",
        target=",".join(in_scope[:5]) + ("..." if len(in_scope) > 5 else ""),
        success=rc == 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=findings,
        raw_path=out_file,
    )


async def run_nmap(target: str, scope: ScopeGuard, ports: str = "top1000") -> ToolResult:
    """Port scanning with Nmap."""
    _require_tool("nmap")
    if not scope.is_in_scope(target):
        raise OutOfScopeError(f"{target} is not in scope")

    port_flag = "--top-ports" if ports == "top1000" else "-p"
    port_val = "1000" if ports == "top1000" else ports

    cmd = [
        "nmap",
        "-sV",          # Service version detection
        "-sC",          # Default scripts
        "-T4",          # Aggressive timing
        port_flag, port_val,
        "--open",       # Only show open ports
        "-oX", "-",     # XML to stdout
        target,
    ]
    stdout, stderr, rc = await _run(cmd, timeout=300)

    # Parse basic open ports from XML
    findings = []
    import re
    for m in re.finditer(r'portid="(\d+)".*?state="open".*?name="([^"]*)".*?product="([^"]*)"', stdout, re.S):
        findings.append({"port": m.group(1), "service": m.group(2), "product": m.group(3)})

    return ToolResult(
        tool="nmap",
        target=target,
        success=rc == 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=findings,
    )


# ---------------------------------------------------------------------------
# Vulnerability Scanning Tools
# ---------------------------------------------------------------------------

async def run_nuclei(
    targets: list[str],
    scope: ScopeGuard,
    output_dir: Path,
    tags: list[str] | None = None,
    severity: str = "medium,high,critical",
) -> ToolResult:
    """Nuclei template-based vulnerability scanner."""
    _require_tool("nuclei")
    in_scope = [t for t in targets if scope.is_in_scope(t)]
    if not in_scope:
        raise OutOfScopeError("No in-scope targets")

    in_file = output_dir / "nuclei_targets.txt"
    out_file = output_dir / "nuclei_findings.jsonl"
    in_file.write_text("\n".join(in_scope))

    cmd = [
        "nuclei",
        "-l", str(in_file),
        "-o", str(out_file),
        "-json-export", str(out_file),
        "-severity", severity,
        "-silent",
        "-rate-limit", "50",    # Respectful rate limiting
    ]
    if tags:
        cmd += ["-tags", ",".join(tags)]

    stdout, stderr, rc = await _run(cmd, timeout=600)

    findings = []
    if out_file.exists():
        for line in out_file.read_text().splitlines():
            if line.strip():
                try:
                    findings.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    return ToolResult(
        tool="nuclei",
        target=",".join(in_scope[:3]),
        success=True,  # nuclei exits non-zero when it finds vulns
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=findings,
        raw_path=out_file,
    )


async def run_sqlmap(
    url: str,
    scope: ScopeGuard,
    output_dir: Path,
    params: dict[str, Any] | None = None,
) -> ToolResult:
    """SQLMap automated SQL injection testing."""
    _require_tool("sqlmap")
    if not scope.is_in_scope(url):
        raise OutOfScopeError(f"{url} is not in scope")

    result_dir = output_dir / "sqlmap"
    result_dir.mkdir(exist_ok=True)

    cmd = [
        "sqlmap",
        "-u", url,
        "--batch",          # Non-interactive
        "--level=3",        # Thorough but not excessive
        "--risk=2",         # Medium risk payloads
        "--output-dir", str(result_dir),
        "--forms",          # Test form parameters
        "--crawl=2",        # Shallow crawl
        "--random-agent",   # Randomize User-Agent
    ]
    if params:
        for k, v in params.items():
            cmd += [f"--{k}", str(v)]

    stdout, stderr, rc = await _run(cmd, timeout=600)

    # Parse findings
    findings = []
    if "sqlmap identified" in stdout.lower() or "injection" in stdout.lower():
        import re
        for m in re.finditer(r"Parameter: ([^\n]+)\n.*?Type: ([^\n]+)", stdout, re.S):
            findings.append({"parameter": m.group(1).strip(), "injection_type": m.group(2).strip()})

    return ToolResult(
        tool="sqlmap",
        target=url,
        success=len(findings) > 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=findings,
        raw_path=result_dir,
    )


async def run_ffuf(
    url: str,
    scope: ScopeGuard,
    output_dir: Path,
    wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    mode: str = "dir",  # dir | vhost | param
) -> ToolResult:
    """Fast web fuzzer for directory/endpoint/parameter discovery."""
    _require_tool("ffuf")
    if not scope.is_in_scope(url):
        raise OutOfScopeError(f"{url} is not in scope")

    if not Path(wordlist).exists():
        # Fallback wordlist
        wordlist = "/usr/share/wordlists/dirb/common.txt"

    out_file = output_dir / f"ffuf_{mode}.json"

    if mode == "dir":
        fuzz_url = url.rstrip("/") + "/FUZZ"
    elif mode == "vhost":
        fuzz_url = url
    else:
        fuzz_url = url + "?FUZZ=test"

    cmd = [
        "ffuf",
        "-u", fuzz_url,
        "-w", wordlist,
        "-o", str(out_file),
        "-of", "json",
        "-mc", "200,201,204,301,302,307,401,403",
        "-t", "50",         # Threads
        "-rate", "100",     # Requests per second
        "-recursion",
        "-recursion-depth", "2",
        "-silent",
    ]
    if mode == "vhost":
        cmd += ["-H", "Host: FUZZ." + url.replace("https://", "").replace("http://", "")]

    stdout, stderr, rc = await _run(cmd, timeout=300)

    findings = []
    if out_file.exists():
        try:
            data = json.loads(out_file.read_text())
            findings = data.get("results", [])
        except (json.JSONDecodeError, KeyError):
            pass

    return ToolResult(
        tool="ffuf",
        target=url,
        success=rc == 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=findings,
        raw_path=out_file,
    )


async def run_nikto(url: str, scope: ScopeGuard, output_dir: Path) -> ToolResult:
    """Nikto web server misconfiguration scanner."""
    _require_tool("nikto")
    if not scope.is_in_scope(url):
        raise OutOfScopeError(f"{url} is not in scope")

    out_file = output_dir / "nikto.json"
    cmd = [
        "nikto",
        "-h", url,
        "-Format", "json",
        "-output", str(out_file),
        "-nointeractive",
        "-maxtime", "180s",
    ]
    stdout, stderr, rc = await _run(cmd, timeout=240)

    findings = []
    if out_file.exists():
        try:
            data = json.loads(out_file.read_text())
            findings = data.get("vulnerabilities", [])
        except (json.JSONDecodeError, KeyError):
            pass

    return ToolResult(
        tool="nikto",
        target=url,
        success=rc == 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=findings,
        raw_path=out_file,
    )


async def run_ghauri(url: str, scope: ScopeGuard, output_dir: Path) -> ToolResult:
    """Ghauri — advanced SQL injection tool (sqlmap alternative)."""
    _require_tool("ghauri")
    if not scope.is_in_scope(url):
        raise OutOfScopeError(f"{url} is not in scope")

    cmd = [
        "ghauri",
        "-u", url,
        "--batch",
        "--level", "3",
        "--dbs",   # Enumerate databases as proof
    ]
    stdout, stderr, rc = await _run(cmd, timeout=300)
    findings = []
    if "injectable" in stdout.lower():
        findings.append({"type": "sqli", "url": url, "output": stdout[:500]})

    return ToolResult(
        tool="ghauri",
        target=url,
        success=len(findings) > 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=findings,
    )


async def run_dalfox(url: str, scope: ScopeGuard, output_dir: Path) -> ToolResult:
    """Dalfox — parameter-focused XSS scanner."""
    _require_tool("dalfox")
    if not scope.is_in_scope(url):
        raise OutOfScopeError(f"{url} is not in scope")

    out_file = output_dir / "dalfox.json"
    cmd = [
        "dalfox",
        "url", url,
        "--format", "json",
        "--output", str(out_file),
        "--silence",
        "--skip-bav",
    ]
    stdout, stderr, rc = await _run(cmd, timeout=180)

    findings = []
    if out_file.exists():
        try:
            findings = json.loads(out_file.read_text())
            if isinstance(findings, dict):
                findings = [findings]
        except json.JSONDecodeError:
            pass

    return ToolResult(
        tool="dalfox",
        target=url,
        success=len(findings) > 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=findings,
        raw_path=out_file,
    )


# ---------------------------------------------------------------------------
# JS / API Analysis
# ---------------------------------------------------------------------------

async def run_trufflehog(url: str, scope: ScopeGuard, output_dir: Path) -> ToolResult:
    """TruffleHog — secret scanning in JS/git/HTTP responses."""
    _require_tool("trufflehog")
    if not scope.is_in_scope(url):
        raise OutOfScopeError(f"{url} is not in scope")

    out_file = output_dir / "trufflehog.json"
    cmd = [
        "trufflehog",
        "filesystem", "--directory", ".",
        "--json",
        "--no-update",
    ]
    if url.startswith("http"):
        cmd = ["trufflehog", "git", url, "--json", "--no-update"]

    stdout, stderr, rc = await _run(cmd, timeout=120)

    findings = []
    for line in stdout.splitlines():
        if line.strip():
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                pass

    out_file.write_text(stdout)
    return ToolResult(
        tool="trufflehog",
        target=url,
        success=len(findings) > 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=findings,
        raw_path=out_file,
    )


async def run_katana(url: str, scope: ScopeGuard, output_dir: Path) -> ToolResult:
    """Katana — next-gen crawling and JS analysis."""
    _require_tool("katana")
    if not scope.is_in_scope(url):
        raise OutOfScopeError(f"{url} is not in scope")

    out_file = output_dir / "katana_endpoints.txt"
    cmd = [
        "katana",
        "-u", url,
        "-o", str(out_file),
        "-js-crawl",
        "-depth", "3",
        "-silent",
        "-rate-limit", "30",
    ]
    stdout, stderr, rc = await _run(cmd, timeout=180)

    endpoints = []
    if out_file.exists():
        endpoints = [l.strip() for l in out_file.read_text().splitlines() if l.strip()]

    return ToolResult(
        tool="katana",
        target=url,
        success=rc == 0,
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        findings=[{"type": "endpoint", "url": ep} for ep in endpoints],
        raw_path=out_file,
    )


# ---------------------------------------------------------------------------
# Tool availability check
# ---------------------------------------------------------------------------

TOOL_REGISTRY = {
    # Recon
    "subfinder": "subdomain enumeration",
    "amass": "deep subdomain enumeration",
    "httpx": "HTTP probing + tech detection",
    "nmap": "port scanning + service detection",
    "katana": "crawling + JS analysis",
    # Vuln scanning
    "nuclei": "template-based vuln scanner",
    "sqlmap": "SQL injection testing",
    "ghauri": "advanced SQLi testing",
    "dalfox": "XSS parameter scanning",
    "ffuf": "web fuzzing (dirs/params/vhosts)",
    "nikto": "web server misconfiguration",
    # Secret / asset discovery
    "trufflehog": "secret scanning",
}


def check_tools() -> dict[str, bool]:
    """Return dict of tool → available."""
    return {tool: shutil.which(tool) is not None for tool in TOOL_REGISTRY}


def tools_summary() -> str:
    """Human-readable availability summary."""
    status = check_tools()
    available = [t for t, ok in status.items() if ok]
    missing = [t for t, ok in status.items() if not ok]
    lines = ["=== ARGUS Tool Status ==="]
    lines.append(f"Available ({len(available)}): {', '.join(available)}")
    if missing:
        lines.append(f"Missing ({len(missing)}): {', '.join(missing)}")
        lines.append("Install missing tools for full capability.")
    return "\n".join(lines)
