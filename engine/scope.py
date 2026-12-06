"""
ARGUS Scope Engine — Validates targets against program scope
"""

import re
from pathlib import Path
from typing import Optional
import json


class ScopeValidator:
    """Validates whether a target is in scope for a bug bounty program."""

    def __init__(self, scope_file: Optional[str] = None):
        self.in_scope = []
        self.out_of_scope = []
        self.wildcards = []

        if scope_file:
            self.load_scope(scope_file)

    def load_scope(self, scope_file: str) -> None:
        """Load scope from a markdown scope file."""
        path = Path(scope_file)
        if not path.exists():
            raise FileNotFoundError(f"Scope file not found: {scope_file}")

        content = path.read_text()

        # Parse in-scope entries
        in_scope_match = re.search(
            r'## In-Scope.*?## Out of Scope',
            content,
            re.DOTALL
        )
        if in_scope_match:
            entries = re.findall(r'\[([^\]]+)\]', in_scope_match.group())
            for entry in entries:
                if entry.startswith('*'):
                    self.wildcards.append(entry)
                else:
                    self.in_scope.append(entry)

        # Parse out-of-scope entries
        out_scope_match = re.search(
            r'## Out of Scope(.*?)(?:##|\Z)',
            content,
            re.DOTALL
        )
        if out_scope_match:
            entries = re.findall(r'\[([^\]]+)\]', out_scope_match.group())
            self.out_of_scope.extend(entries)

    def add_scope(self, entries: list[str]) -> None:
        """Add entries to in-scope list."""
        for entry in entries:
            if entry.startswith('*'):
                self.wildcards.append(entry)
            else:
                self.in_scope.append(entry)

    def add_out_of_scope(self, entries: list[str]) -> None:
        """Add entries to out-of-scope list."""
        self.out_of_scope.extend(entries)

    def is_in_scope(self, target: str) -> tuple[bool, str]:
        """
        Check if a target is in scope.
        Returns (is_in_scope: bool, reason: str)
        """
        # Normalize target
        target = target.lower().strip()
        # Remove protocol
        target = re.sub(r'^https?://', '', target)
        # Remove trailing slash and path for domain check
        domain = target.split('/')[0]

        # Check explicit out-of-scope first
        for oos in self.out_of_scope:
            oos = oos.lower().strip()
            if domain == oos or domain.endswith('.' + oos):
                return False, f"Explicitly out of scope: {oos}"

        # Check explicit in-scope
        for scope in self.in_scope:
            scope = scope.lower().strip()
            if domain == scope:
                return True, f"Explicitly in scope: {scope}"

        # Check wildcards (*.domain.com)
        for wildcard in self.wildcards:
            wildcard = wildcard.lower().strip()
            # *.domain.com matches sub.domain.com but NOT domain.com itself
            if wildcard.startswith('*.'):
                base = wildcard[2:]  # Remove *. prefix
                if domain.endswith('.' + base):
                    return True, f"Covered by wildcard: {wildcard}"
                # Does NOT match the base domain itself
                if domain == base:
                    return False, f"Wildcard {wildcard} does not cover root domain {base}"

        return False, "Not found in scope definition"

    def validate_url(self, url: str) -> dict:
        """Validate a full URL against scope."""
        in_scope, reason = self.is_in_scope(url)
        return {
            "url": url,
            "in_scope": in_scope,
            "reason": reason,
            "recommendation": "Proceed with testing" if in_scope else "Do NOT test - out of scope"
        }

    def bulk_validate(self, urls: list[str]) -> list[dict]:
        """Validate multiple URLs."""
        return [self.validate_url(url) for url in urls]

    def filter_in_scope(self, urls: list[str]) -> list[str]:
        """Return only in-scope URLs from a list."""
        return [url for url in urls if self.is_in_scope(url)[0]]


class ScopeGuard:
    """
    Scope gate used by the tool-execution layer (engine.tools, argus_mcp_server).

    A thin, bool-returning wrapper around ScopeValidator, constructed directly
    from domain lists instead of a scope file. Tool runners call it as:

        if not scope.is_in_scope(target):
            raise OutOfScopeError(...)

    so is_in_scope() returns a plain bool here (ScopeValidator returns a
    (bool, reason) tuple; use .why() for the reason).
    """

    def __init__(
        self,
        in_scope_domains: Optional[list[str]] = None,
        out_of_scope_domains: Optional[list[str]] = None,
    ):
        self._validator = ScopeValidator()
        if in_scope_domains:
            self._validator.add_scope(in_scope_domains)
        if out_of_scope_domains:
            self._validator.add_out_of_scope(out_of_scope_domains)

    @property
    def in_scope_domains(self) -> list[str]:
        return list(self._validator.in_scope) + list(self._validator.wildcards)

    @property
    def out_of_scope_domains(self) -> list[str]:
        return list(self._validator.out_of_scope)

    def is_in_scope(self, target: str) -> bool:
        """True if target is in scope. Plain bool, for guard checks."""
        return self._validator.is_in_scope(target)[0]

    def why(self, target: str) -> str:
        """Human-readable reason for the scope decision."""
        return self._validator.is_in_scope(target)[1]

    def filter_in_scope(self, targets: list[str]) -> list[str]:
        """Return only the in-scope targets from a list."""
        return [t for t in targets if self.is_in_scope(t)]


def load_scope_from_json(scope_json: dict) -> ScopeValidator:
    """
    Load scope from a HackerOne-style JSON scope definition.

    Example JSON:
    {
        "in_scope": ["*.example.com", "api.example.com"],
        "out_of_scope": ["third-party.example.com"]
    }
    """
    validator = ScopeValidator()
    validator.add_scope(scope_json.get("in_scope", []))
    validator.add_out_of_scope(scope_json.get("out_of_scope", []))
    return validator


def check_target(target: str, program_dir: str = None) -> None:
    """CLI helper to check if a target is in scope."""
    if program_dir:
        scope_file = f"programmes/{program_dir}/scope.md"
        try:
            validator = ScopeValidator(scope_file)
            result = validator.validate_url(target)
            print(f"Target: {target}")
            print(f"In scope: {result['in_scope']}")
            print(f"Reason: {result['reason']}")
            print(f"→ {result['recommendation']}")
        except FileNotFoundError:
            print(f"No scope file found at {scope_file}")
            print("Run /scope [program] to set up scope first")
    else:
        print("No scope file specified. Use: python scope.py <target> <program_dir>")


if __name__ == "__main__":
    import sys
    if len(sys.argv) >= 3:
        check_target(sys.argv[1], sys.argv[2])
    elif len(sys.argv) == 2:
        check_target(sys.argv[1])
    else:
        # Demo mode
        validator = ScopeValidator()
        validator.add_scope(["*.example.com", "api.example.com"])
        validator.add_out_of_scope(["third-party.example.com"])

        test_urls = [
            "https://app.example.com",
            "https://example.com",           # Root not covered by wildcard
            "https://api.example.com",
            "https://third-party.example.com",
            "https://other.com",
        ]

        for url in test_urls:
            result = validator.validate_url(url)
            status = "✅" if result["in_scope"] else "❌"
            print(f"{status} {url}: {result['reason']}")
