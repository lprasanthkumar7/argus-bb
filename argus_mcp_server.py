"""
ARGUS MCP Server
Exposes ARGUS capabilities as MCP tools for Claude Desktop / Claude Code.

Register with Claude Code (use the venv's python if you installed into one):

    claude mcp add argus /path/to/argus-bb/.venv/bin/python /path/to/argus-bb/argus_mcp_server.py

This server targets the modern MCP Python SDK (2.x, `MCPServer`) and falls
back to the 1.x high-level API (`FastMCP`) when only that is available.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# MCP SDK — high-level server. 2.x renamed FastMCP -> MCPServer.
try:
    from mcp.server.mcpserver import MCPServer as _Server   # mcp >= 2.0
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP as _Server    # mcp 1.x
    except ImportError:
        print(
            "MCP SDK not found or too old. Install with: pip install 'mcp>=2'",
            file=sys.stderr,
        )
        sys.exit(1)

# ARGUS engine
sys.path.insert(0, str(Path(__file__).parent))
from engine.scope import ScopeGuard
from engine.tools import (
    run_subfinder, run_amass, run_httpx, run_nmap,
    run_nuclei, run_sqlmap, run_dalfox, run_ffuf,
    run_nikto, run_katana, run_trufflehog,
    tools_summary, check_tools, ToolNotFoundError, OutOfScopeError
)

mcp = _Server("argus-bb")
_output_dir = Path("/tmp/argus_mcp_output")
_output_dir.mkdir(exist_ok=True)

_DEFAULT_WORDLIST = "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _host(value: str) -> str:
    """Strip protocol and path, leaving the bare host."""
    return value.replace("https://", "").replace("http://", "").split("/")[0].strip()


def _scope(primary, scope_domains=None) -> ScopeGuard:
    """
    Build a ScopeGuard from the primary target(s) plus any explicit scope.
    `primary` may be a single string or a list of targets/URLs.
    """
    seeds = primary if isinstance(primary, list) else [primary]
    domains = [_host(s) for s in seeds] + [_host(s) for s in (scope_domains or [])]
    domains = [d for d in domains if d]
    # de-dupe, preserve order
    domains = list(dict.fromkeys(domains))
    return ScopeGuard(in_scope_domains=domains)


def _fmt(result) -> str:
    return json.dumps(
        {
            "tool": result.tool,
            "target": result.target,
            "success": result.success,
            "findings_count": len(result.findings),
            "findings": result.findings[:50],  # cap output
            "stderr_snippet": result.stderr[:200] if result.stderr else "",
        },
        indent=2,
    )


async def _run(coro) -> str:
    """Await a tool coroutine and format it, turning scope/tool errors into text."""
    try:
        return _fmt(await coro)
    except OutOfScopeError as e:
        return f"[SCOPE VIOLATION] {e}"
    except ToolNotFoundError as e:
        return f"[TOOL NOT FOUND] {e}"
    except Exception as e:
        return f"[ERROR] {type(e).__name__}: {e}"


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

@mcp.tool()
async def argus_check_tools() -> str:
    """Check which security tools are installed and available."""
    return tools_summary()


@mcp.tool()
async def argus_subfinder(domain: str, scope_domains: list[str] | None = None) -> str:
    """Enumerate subdomains for a domain using subfinder."""
    return await _run(run_subfinder(domain, _scope(domain, scope_domains), _output_dir))


@mcp.tool()
async def argus_httpx(targets: list[str], scope_domains: list[str] | None = None) -> str:
    """Probe hosts/subdomains for live HTTP(S) services and detect technologies."""
    return await _run(run_httpx(targets, _scope(targets, scope_domains), _output_dir))


@mcp.tool()
async def argus_nmap(target: str, ports: str = "top1000", scope_domains: list[str] | None = None) -> str:
    """Port scan a target with service version detection."""
    return await _run(run_nmap(target, _scope(target, scope_domains), ports))


@mcp.tool()
async def argus_nuclei(
    targets: list[str],
    severity: str = "medium,high,critical",
    tags: list[str] | None = None,
    scope_domains: list[str] | None = None,
) -> str:
    """Run the Nuclei template scanner against targets."""
    return await _run(
        run_nuclei(targets, _scope(targets, scope_domains), _output_dir, tags=tags, severity=severity)
    )


@mcp.tool()
async def argus_sqlmap(url: str, scope_domains: list[str] | None = None) -> str:
    """Test a URL for SQL injection vulnerabilities using SQLMap."""
    return await _run(run_sqlmap(url, _scope(url, scope_domains), _output_dir))


@mcp.tool()
async def argus_dalfox(url: str, scope_domains: list[str] | None = None) -> str:
    """Scan a URL for XSS vulnerabilities using Dalfox."""
    return await _run(run_dalfox(url, _scope(url, scope_domains), _output_dir))


@mcp.tool()
async def argus_ffuf(
    url: str,
    mode: str = "dir",
    wordlist: str | None = None,
    scope_domains: list[str] | None = None,
) -> str:
    """Fuzz a URL for hidden directories, endpoints, or parameters (mode: dir|vhost|param)."""
    return await _run(
        run_ffuf(url, _scope(url, scope_domains), _output_dir, wordlist=wordlist or _DEFAULT_WORDLIST, mode=mode)
    )


@mcp.tool()
async def argus_katana(url: str, scope_domains: list[str] | None = None) -> str:
    """Crawl a URL and extract endpoints, JS files, and hidden parameters."""
    return await _run(run_katana(url, _scope(url, scope_domains), _output_dir))


@mcp.tool()
async def argus_trufflehog(url: str, scope_domains: list[str] | None = None) -> str:
    """Scan for exposed secrets and API keys in a git repository or URL."""
    return await _run(run_trufflehog(url, _scope(url, scope_domains), _output_dir))


@mcp.tool()
async def argus_full_recon(domain: str, scope_domains: list[str] | None = None) -> str:
    """Run the full ARGUS recon pipeline: subfinder -> httpx -> nuclei. Returns combined findings."""
    scope = _scope(domain, scope_domains)
    results: dict = {}

    # Phase 1: subdomain enumeration
    try:
        sf = await run_subfinder(domain, scope, _output_dir)
        results["subfinder"] = {"count": len(sf.findings), "subdomains": [f["value"] for f in sf.findings[:20]]}
        subs = [f["value"] for f in sf.findings]
    except ToolNotFoundError:
        subs = [domain]
        results["subfinder"] = "not installed"

    # Phase 2: HTTP probe
    try:
        hx = await run_httpx([domain] + subs[:50], scope, _output_dir)
        live_urls = [f.get("url", f.get("input", "")) for f in hx.findings]
        results["httpx"] = {"live_hosts": len(hx.findings), "sample": live_urls[:10]}
    except ToolNotFoundError:
        live_urls = [f"https://{domain}"]
        results["httpx"] = "not installed"

    # Phase 3: Nuclei on live hosts
    try:
        nc = await run_nuclei(live_urls[:20], scope, _output_dir, severity="high,critical")
        results["nuclei"] = {"findings": len(nc.findings), "top": nc.findings[:10]}
    except ToolNotFoundError:
        results["nuclei"] = "not installed"

    return json.dumps(results, indent=2)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    mcp.run()  # stdio transport by default
