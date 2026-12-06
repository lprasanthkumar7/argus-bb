"""
ARGUS MCP Server
Exposes ARGUS capabilities as MCP tools for Claude Desktop / Claude Code.

Install: add to ~/.config/claude/claude_desktop_config.json
{
  "mcpServers": {
    "argus": {
      "command": "python3",
      "args": ["/path/to/argus-bb/argus_mcp_server.py"],
      "env": {}
    }
  }
}
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

# MCP SDK (pip install mcp)
try:
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    from mcp.types import Tool, TextContent
except ImportError:
    print("MCP SDK not found. Install: pip install mcp", file=sys.stderr)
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

server = Server("argus-bb")
_output_dir = Path("/tmp/argus_mcp_output")
_output_dir.mkdir(exist_ok=True)

# ---------------------------------------------------------------------------
# Tool definitions
# ---------------------------------------------------------------------------

@server.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="argus_check_tools",
            description="Check which security tools are installed and available.",
            inputSchema={"type": "object", "properties": {}, "required": []},
        ),
        Tool(
            name="argus_subfinder",
            description="Enumerate subdomains for a domain using subfinder.",
            inputSchema={
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Target domain (e.g., example.com)"},
                    "scope_domains": {"type": "array", "items": {"type": "string"}, "description": "List of in-scope domains"},
                },
                "required": ["domain"],
            },
        ),
        Tool(
            name="argus_httpx",
            description="Probe a list of hosts/subdomains for live HTTP(S) services and detect technologies.",
            inputSchema={
                "type": "object",
                "properties": {
                    "targets": {"type": "array", "items": {"type": "string"}, "description": "List of hosts/URLs to probe"},
                    "scope_domains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["targets"],
            },
        ),
        Tool(
            name="argus_nmap",
            description="Port scan a target with service version detection.",
            inputSchema={
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "ports": {"type": "string", "default": "top1000", "description": "Port range or 'top1000'"},
                    "scope_domains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["target"],
            },
        ),
        Tool(
            name="argus_nuclei",
            description="Run Nuclei template scanner against targets. Use severity=medium,high,critical by default.",
            inputSchema={
                "type": "object",
                "properties": {
                    "targets": {"type": "array", "items": {"type": "string"}},
                    "severity": {"type": "string", "default": "medium,high,critical"},
                    "tags": {"type": "array", "items": {"type": "string"}, "description": "Nuclei template tags (e.g., ['xss', 'sqli', 'ssrf'])"},
                    "scope_domains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["targets"],
            },
        ),
        Tool(
            name="argus_sqlmap",
            description="Test a URL for SQL injection vulnerabilities using SQLMap.",
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "scope_domains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["url"],
            },
        ),
        Tool(
            name="argus_dalfox",
            description="Scan a URL for XSS vulnerabilities using Dalfox.",
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "scope_domains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["url"],
            },
        ),
        Tool(
            name="argus_ffuf",
            description="Fuzz a URL for hidden directories, endpoints, or parameters.",
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "mode": {"type": "string", "enum": ["dir", "vhost", "param"], "default": "dir"},
                    "wordlist": {"type": "string", "description": "Optional custom wordlist path"},
                    "scope_domains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["url"],
            },
        ),
        Tool(
            name="argus_katana",
            description="Crawl a URL and extract all endpoints, JS files, and hidden parameters.",
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "scope_domains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["url"],
            },
        ),
        Tool(
            name="argus_trufflehog",
            description="Scan for exposed secrets and API keys in a git repository or URL.",
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "scope_domains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["url"],
            },
        ),
        Tool(
            name="argus_full_recon",
            description="Run the full ARGUS recon pipeline: subfinder → httpx → katana → nuclei. Returns combined findings.",
            inputSchema={
                "type": "object",
                "properties": {
                    "domain": {"type": "string"},
                    "scope_domains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["domain"],
            },
        ),
    ]


# ---------------------------------------------------------------------------
# Tool call handler
# ---------------------------------------------------------------------------

def _make_scope(domain: str, extra: list[str] | None = None) -> ScopeGuard:
    domains = [domain] + (extra or [])
    return ScopeGuard(in_scope_domains=domains)


def _fmt(result) -> str:
    return json.dumps(
        {
            "tool": result.tool,
            "target": result.target,
            "success": result.success,
            "findings_count": len(result.findings),
            "findings": result.findings[:50],  # Cap output
            "stderr_snippet": result.stderr[:200] if result.stderr else "",
        },
        indent=2,
    )


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    scope_domains = arguments.get("scope_domains", [])
    domain = arguments.get("domain", arguments.get("url", arguments.get("target", "")))
    if not scope_domains:
        # Default: derive scope from domain
        scope_domains = [domain.replace("https://", "").replace("http://", "").split("/")[0]]

    scope = _make_scope(domain, scope_domains)

    try:
        if name == "argus_check_tools":
            return [TextContent(type="text", text=tools_summary())]

        elif name == "argus_subfinder":
            r = await run_subfinder(arguments["domain"], scope, _output_dir)
            return [TextContent(type="text", text=_fmt(r))]

        elif name == "argus_httpx":
            r = await run_httpx(arguments["targets"], scope, _output_dir)
            return [TextContent(type="text", text=_fmt(r))]

        elif name == "argus_nmap":
            r = await run_nmap(arguments["target"], scope, arguments.get("ports", "top1000"))
            return [TextContent(type="text", text=_fmt(r))]

        elif name == "argus_nuclei":
            r = await run_nuclei(
                arguments["targets"], scope, _output_dir,
                tags=arguments.get("tags"),
                severity=arguments.get("severity", "medium,high,critical"),
            )
            return [TextContent(type="text", text=_fmt(r))]

        elif name == "argus_sqlmap":
            r = await run_sqlmap(arguments["url"], scope, _output_dir)
            return [TextContent(type="text", text=_fmt(r))]

        elif name == "argus_dalfox":
            r = await run_dalfox(arguments["url"], scope, _output_dir)
            return [TextContent(type="text", text=_fmt(r))]

        elif name == "argus_ffuf":
            r = await run_ffuf(
                arguments["url"], scope, _output_dir,
                wordlist=arguments.get("wordlist", "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"),
                mode=arguments.get("mode", "dir"),
            )
            return [TextContent(type="text", text=_fmt(r))]

        elif name == "argus_katana":
            r = await run_katana(arguments["url"], scope, _output_dir)
            return [TextContent(type="text", text=_fmt(r))]

        elif name == "argus_trufflehog":
            r = await run_trufflehog(arguments["url"], scope, _output_dir)
            return [TextContent(type="text", text=_fmt(r))]

        elif name == "argus_full_recon":
            d = arguments["domain"]
            results = {}

            # Phase 1: Subdomain enum
            try:
                sf = await run_subfinder(d, scope, _output_dir)
                results["subfinder"] = {"count": len(sf.findings), "subdomains": [f["value"] for f in sf.findings[:20]]}
                subs = [f["value"] for f in sf.findings]
            except ToolNotFoundError:
                subs = [d]
                results["subfinder"] = "not installed"

            # Phase 2: HTTP probe
            try:
                hx = await run_httpx([d] + subs[:50], scope, _output_dir)
                live_urls = [f.get("url", f.get("input", "")) for f in hx.findings]
                results["httpx"] = {"live_hosts": len(hx.findings), "sample": live_urls[:10]}
            except ToolNotFoundError:
                live_urls = [f"https://{d}"]
                results["httpx"] = "not installed"

            # Phase 3: Nuclei on live hosts
            try:
                nc = await run_nuclei(live_urls[:20], scope, _output_dir, severity="high,critical")
                results["nuclei"] = {"findings": len(nc.findings), "top": nc.findings[:10]}
            except ToolNotFoundError:
                results["nuclei"] = "not installed"

            return [TextContent(type="text", text=json.dumps(results, indent=2))]

        else:
            return [TextContent(type="text", text=f"Unknown tool: {name}")]

    except OutOfScopeError as e:
        return [TextContent(type="text", text=f"[SCOPE VIOLATION] {e}")]
    except ToolNotFoundError as e:
        return [TextContent(type="text", text=f"[TOOL NOT FOUND] {e}")]
    except Exception as e:
        return [TextContent(type="text", text=f"[ERROR] {type(e).__name__}: {e}")]


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

async def main():
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
