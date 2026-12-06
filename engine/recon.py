"""
ARGUS Recon Engine — Automates reconnaissance pipeline
"""

import subprocess
import os
import json
from pathlib import Path
from datetime import datetime
from typing import Optional
import shutil


class ReconEngine:
    """Runs automated reconnaissance against a target domain."""

    # Required tools
    REQUIRED_TOOLS = [
        "subfinder", "amass", "httpx", "nmap",
        "gau", "waybackurls", "katana", "nuclei",
    ]

    # Optional but recommended tools
    OPTIONAL_TOOLS = [
        "assetfinder", "chaos", "dnsx",
        "ffuf", "linkfinder", "trufflehog",
    ]

    def __init__(self, target: str, output_dir: str = "output"):
        self.target = target.lower().strip()
        # Remove protocol if provided
        self.target = self.target.replace("https://", "").replace("http://", "").rstrip("/")

        # Create output directory
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.output_dir = Path(output_dir) / f"{self.target}_{timestamp}"
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.results = {
            "target": self.target,
            "timestamp": timestamp,
            "subdomains": [],
            "live_hosts": [],
            "urls": [],
            "interesting": [],
        }

    def check_tools(self) -> dict:
        """Check which tools are installed."""
        available = {}
        for tool in self.REQUIRED_TOOLS + self.OPTIONAL_TOOLS:
            available[tool] = shutil.which(tool) is not None
        return available

    def run_command(self, cmd: list, output_file: str = None, timeout: int = 300) -> Optional[str]:
        """Run a shell command and return output."""
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            output = result.stdout.strip()

            if output_file and output:
                (self.output_dir / output_file).write_text(output)

            return output
        except subprocess.TimeoutExpired:
            print(f"[TIMEOUT] Command timed out: {' '.join(cmd)}")
            return None
        except FileNotFoundError:
            print(f"[MISSING] Tool not found: {cmd[0]}")
            return None
        except Exception as e:
            print(f"[ERROR] {cmd[0]}: {e}")
            return None

    def subdomain_enum(self) -> list[str]:
        """Run subdomain enumeration."""
        print(f"[*] Enumerating subdomains for {self.target}...")

        all_subs = set()

        # subfinder
        output = self.run_command(
            ["subfinder", "-d", self.target, "-silent"],
            "subs-subfinder.txt"
        )
        if output:
            all_subs.update(output.splitlines())
            print(f"  subfinder: {len(output.splitlines())} subdomains")

        # assetfinder
        output = self.run_command(
            ["assetfinder", "--subs-only", self.target],
            "subs-assetfinder.txt"
        )
        if output:
            subs = [s for s in output.splitlines() if self.target in s]
            all_subs.update(subs)
            print(f"  assetfinder: {len(subs)} subdomains")

        # Save combined
        sorted_subs = sorted(all_subs)
        (self.output_dir / "all-subdomains.txt").write_text("\n".join(sorted_subs))
        self.results["subdomains"] = sorted_subs

        print(f"  Total unique subdomains: {len(sorted_subs)}")
        return sorted_subs

    def probe_live_hosts(self, subdomains: list[str] = None) -> list[str]:
        """Probe subdomains for live HTTP services."""
        if subdomains is None:
            subdomains = self.results["subdomains"]

        if not subdomains:
            print("[!] No subdomains to probe")
            return []

        print(f"[*] Probing {len(subdomains)} hosts for live services...")

        # Write subdomains to temp file
        subs_file = self.output_dir / "subs-to-probe.txt"
        subs_file.write_text("\n".join(subdomains))

        # Run httpx
        output = self.run_command(
            [
                "httpx", "-silent",
                "-l", str(subs_file),
                "-status-code", "-title",
                "-tech-detect",
                "-o", str(self.output_dir / "live-hosts.txt"),
            ],
            timeout=600,
        )

        # Parse live hosts
        live = []
        live_file = self.output_dir / "live-hosts.txt"
        if live_file.exists():
            for line in live_file.read_text().splitlines():
                if line.strip():
                    live.append(line)

        self.results["live_hosts"] = live
        print(f"  Live hosts: {len(live)}")
        return live

    def collect_urls(self) -> list[str]:
        """Collect historical and crawled URLs."""
        print(f"[*] Collecting URLs for {self.target}...")

        all_urls = set()

        # gau
        output = self.run_command(
            ["gau", "--threads", "5", self.target],
            "urls-gau.txt",
            timeout=600,
        )
        if output:
            all_urls.update(output.splitlines())
            print(f"  gau: {len(output.splitlines())} URLs")

        # waybackurls
        output = self.run_command(
            ["waybackurls", self.target],
            "urls-wayback.txt",
            timeout=300,
        )
        if output:
            all_urls.update(output.splitlines())
            print(f"  waybackurls: {len(output.splitlines())} URLs")

        sorted_urls = sorted(all_urls)
        (self.output_dir / "all-urls.txt").write_text("\n".join(sorted_urls))
        self.results["urls"] = sorted_urls

        print(f"  Total unique URLs: {len(sorted_urls)}")
        return sorted_urls

    def find_interesting(self, urls: list[str] = None) -> dict:
        """Extract interesting URLs from collected URLs."""
        if urls is None:
            urls = self.results["urls"]

        interesting = {
            "params": [],
            "api_endpoints": [],
            "admin_paths": [],
            "sensitive_params": [],
            "js_files": [],
            "dynamic_pages": [],
        }

        param_pattern = re.compile(r'\?') if hasattr(__builtins__, '__import__') else None

        for url in urls:
            url_lower = url.lower()

            # URLs with parameters
            if "?" in url:
                interesting["params"].append(url)

            # API endpoints
            if any(x in url_lower for x in ["/api/", "/v1/", "/v2/", "/graphql", "/rest/"]):
                interesting["api_endpoints"].append(url)

            # Admin paths
            if any(x in url_lower for x in ["/admin", "/administrator", "/manage", "/dashboard", "/control"]):
                interesting["admin_paths"].append(url)

            # Sensitive parameters
            sensitive_params = ["key", "token", "secret", "password", "api_key", "access_token", "auth"]
            if any(f"={p}" in url_lower or f"?{p}" in url_lower or f"&{p}" in url_lower for p in sensitive_params):
                interesting["sensitive_params"].append(url)

            # JavaScript files
            if url_lower.endswith(".js") and "node_modules" not in url_lower:
                interesting["js_files"].append(url)

            # Dynamic pages
            if any(url_lower.endswith(ext) for ext in [".php", ".asp", ".aspx", ".jsp", ".do"]):
                interesting["dynamic_pages"].append(url)

        # Save interesting URLs
        for category, urls_list in interesting.items():
            if urls_list:
                (self.output_dir / f"interesting-{category}.txt").write_text("\n".join(urls_list))

        self.results["interesting"] = interesting
        return interesting

    def run_full_recon(self) -> dict:
        """Run complete reconnaissance pipeline."""
        print(f"\n{'='*60}")
        print(f"ARGUS RECON: {self.target}")
        print(f"Output: {self.output_dir}")
        print(f"{'='*60}\n")

        # Check tools
        tools = self.check_tools()
        missing_required = [t for t, available in tools.items() if not available and t in self.REQUIRED_TOOLS]
        if missing_required:
            print(f"[!] Missing required tools: {', '.join(missing_required)}")
            print("    Install them with: bash scripts/install.sh")

        # Phase 1: Asset discovery
        print("[PHASE 1] Asset Discovery")
        subdomains = self.subdomain_enum()

        # Phase 2: Surface mapping
        print("\n[PHASE 2] Surface Mapping")
        live_hosts = self.probe_live_hosts(subdomains)

        # Phase 3: URL collection
        print("\n[PHASE 3] URL Collection")
        urls = self.collect_urls()

        # Phase 4: Intelligence extraction
        print("\n[PHASE 4] Intelligence Extraction")
        interesting = self.find_interesting(urls)

        # Save final results
        results_file = self.output_dir / "recon-results.json"
        # Convert to serializable format
        serializable = dict(self.results)
        serializable["interesting"] = {k: len(v) for k, v in interesting.items()}
        results_file.write_text(json.dumps(serializable, indent=2))

        # Print summary
        print(f"\n{'='*60}")
        print("RECON COMPLETE")
        print(f"{'='*60}")
        print(f"Subdomains: {len(subdomains)}")
        print(f"Live hosts: {len(live_hosts)}")
        print(f"Total URLs: {len(urls)}")
        print(f"Interesting:")
        for cat, items in interesting.items():
            if items:
                print(f"  {cat}: {len(items)}")
        print(f"\nOutput saved to: {self.output_dir}")

        return self.results


import re  # noqa: E402

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python recon.py <target-domain>")
        sys.exit(1)

    target = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "output"

    engine = ReconEngine(target, output_dir)
    results = engine.run_full_recon()
