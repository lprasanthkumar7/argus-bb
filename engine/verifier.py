"""
ARGUS Verifier — Validates findings before submission
"""

import re
import json
from dataclasses import dataclass
from typing import Optional


@dataclass
class VerificationResult:
    """Result of verifying a finding."""
    passed: bool
    score: int  # 0-100
    issues: list[str]
    warnings: list[str]
    recommendations: list[str]


class FindingVerifier:
    """Verifies bug bounty findings for quality and completeness."""

    # Minimum requirements for each severity
    SEVERITY_REQUIREMENTS = {
        "critical": {
            "min_steps": 3,
            "requires_poc": True,
            "requires_impact": True,
            "requires_cvss": True,
        },
        "high": {
            "min_steps": 3,
            "requires_poc": True,
            "requires_impact": True,
            "requires_cvss": False,
        },
        "medium": {
            "min_steps": 2,
            "requires_poc": True,
            "requires_impact": True,
            "requires_cvss": False,
        },
        "low": {
            "min_steps": 2,
            "requires_poc": False,
            "requires_impact": True,
            "requires_cvss": False,
        },
    }

    # Common false positive indicators
    FALSE_POSITIVE_INDICATORS = {
        "xss": [
            "reflected in comment",
            "not in html context",
            "content-type: text/plain",
            "x-content-type-options",
        ],
        "ssrf": [
            "no outbound connection confirmed",
            "blind only without callback",
        ],
        "idor": [
            "same user account",
            "public information",
            "already accessible",
        ],
        "sqli": [
            "no data extracted",
            "error message only",
        ],
    }

    # Required sections in a good report
    REQUIRED_SECTIONS = [
        "summary",
        "steps to reproduce",
        "impact",
        "proof of concept",
    ]

    def verify(self, report: dict) -> VerificationResult:
        """
        Verify a finding report.

        report dict keys:
            title: str
            severity: str
            vuln_class: str
            endpoint: str
            summary: str
            steps: list[str]
            poc: str
            impact: str
            cvss_score: float (optional)
        """
        issues = []
        warnings = []
        recommendations = []
        score = 100

        severity = report.get("severity", "").lower()
        vuln_class = report.get("vuln_class", "").lower()
        requirements = self.SEVERITY_REQUIREMENTS.get(severity, {})

        # Title checks
        title = report.get("title", "")
        if not title:
            issues.append("Missing title")
            score -= 20
        elif len(title) < 10:
            issues.append("Title too short — should describe vulnerability and impact")
            score -= 10
        elif title.lower() in [
            "xss vulnerability", "sql injection", "ssrf", "idor",
            "bug found", "security issue",
        ]:
            warnings.append(f"Generic title: '{title}' — Use format '[Vuln] in [feature] allows [impact]'")
            score -= 5

        # Severity check
        if not severity or severity not in self.SEVERITY_REQUIREMENTS:
            issues.append(f"Invalid severity: {severity}")
            score -= 15

        # Summary check
        summary = report.get("summary", "")
        if not summary:
            issues.append("Missing summary")
            score -= 15
        elif len(summary) < 50:
            warnings.append("Summary is too brief — explain what, where, and impact")
            score -= 5

        # Steps to reproduce check
        steps = report.get("steps", [])
        if not steps:
            issues.append("No steps to reproduce")
            score -= 20
        elif len(steps) < requirements.get("min_steps", 2):
            warnings.append(f"Need at least {requirements.get('min_steps', 2)} steps for {severity} severity")
            score -= 10

        # Check if steps are specific
        vague_steps = [s for s in steps if len(s) < 20]
        if vague_steps:
            warnings.append("Some steps are too vague — be specific about actions and observations")
            score -= 5

        # PoC check
        poc = report.get("poc", "")
        if requirements.get("requires_poc") and not poc:
            issues.append(f"PoC is required for {severity} severity findings")
            score -= 20
        elif poc:
            # Check if it looks like a real request
            if not any(x in poc for x in ["curl", "HTTP", "GET ", "POST ", "PUT ", "DELETE ", "<script", "payload"]):
                warnings.append("PoC should include actual HTTP request, curl command, or exploit payload")
                score -= 5

        # Impact check
        impact = report.get("impact", "")
        if not impact:
            issues.append("Missing impact section")
            score -= 15
        elif len(impact) < 30:
            warnings.append("Impact section too brief — describe who is affected and what they can do")
            score -= 5

        # Vague impact language
        vague_impact_phrases = [
            "user data can be accessed",
            "sensitive information exposed",
            "security risk",
            "vulnerability exists",
        ]
        for phrase in vague_impact_phrases:
            if phrase in impact.lower():
                warnings.append(f"Vague impact language: '{phrase}' — be specific")
                score -= 3
                break

        # CVSS check
        cvss = report.get("cvss_score")
        if requirements.get("requires_cvss") and not cvss:
            warnings.append(f"CVSS score recommended for {severity} severity")
            score -= 5

        # Vuln-class-specific checks
        if vuln_class:
            class_issues = self._check_vuln_class(vuln_class, report)
            issues.extend(class_issues)
            score -= len(class_issues) * 5

        # Endpoint check
        endpoint = report.get("endpoint", "")
        if not endpoint:
            issues.append("Missing endpoint URL")
            score -= 10
        elif not endpoint.startswith("http"):
            warnings.append("Endpoint should be a full URL including protocol")
            score -= 3

        # Generate recommendations
        if score < 60:
            recommendations.append("This report needs significant improvement before submission")

        if issues:
            recommendations.append(f"Fix {len(issues)} issue(s) before submitting")

        if not poc and vuln_class in ["xss", "sqli", "ssrf", "idor", "rce"]:
            recommendations.append("Add a working PoC — required for critical/high vuln classes")

        if score >= 90:
            recommendations.append("Report looks good! Ready to submit.")
        elif score >= 70:
            recommendations.append("Report is acceptable but address warnings for best results.")

        passed = len(issues) == 0 and score >= 60

        return VerificationResult(
            passed=passed,
            score=max(0, score),
            issues=issues,
            warnings=warnings,
            recommendations=recommendations,
        )

    def _check_vuln_class(self, vuln_class: str, report: dict) -> list[str]:
        """Vuln-class-specific validation."""
        issues = []
        poc = report.get("poc", "").lower()

        if vuln_class == "xss":
            if poc and "alert" not in poc and "confirm" not in poc and "prompt" not in poc:
                issues.append("XSS PoC should demonstrate JS execution (alert/confirm/prompt or equivalent)")

        elif vuln_class == "ssrf":
            if poc and not any(x in poc for x in ["169.254.169.254", "127.0.0.1", "collaborator", "interactsh", "burpcollaborator"]):
                issues.append("SSRF PoC should show server-side request (use Burp Collaborator or similar OOB callback)")

        elif vuln_class == "idor":
            if "two account" not in report.get("summary", "").lower() and \
               "account a" not in report.get("steps", [""])[0].lower() if report.get("steps") else True:
                issues.append("IDOR requires two separate accounts — clarify you tested with Account A and Account B")

        elif vuln_class == "sqli":
            if poc and not any(x in poc for x in ["sleep", "waitfor", "union", "select", "'", '"', "--", "#"]):
                issues.append("SQLi PoC should include SQL payload demonstrating extraction or time delay")

        elif vuln_class == "rce":
            if poc and not any(x in poc for x in ["whoami", "id", "ls", "dir", "ping", "curl", "wget", "sleep"]):
                issues.append("RCE PoC should demonstrate command execution (whoami, id, or similar)")

        return issues


def verify_finding(report: dict) -> None:
    """CLI helper to verify a finding."""
    verifier = FindingVerifier()
    result = verifier.verify(report)

    status = "✅ PASSED" if result.passed else "❌ FAILED"
    print(f"\n{status} — Score: {result.score}/100\n")

    if result.issues:
        print("ISSUES (must fix):")
        for issue in result.issues:
            print(f"  ❌ {issue}")

    if result.warnings:
        print("\nWARNINGS (should fix):")
        for warning in result.warnings:
            print(f"  ⚠️  {warning}")

    if result.recommendations:
        print("\nRECOMMENDATIONS:")
        for rec in result.recommendations:
            print(f"  → {rec}")


if __name__ == "__main__":
    # Demo verification
    sample_report = {
        "title": "IDOR in /api/users/{id} allows reading other users' private data",
        "severity": "high",
        "vuln_class": "idor",
        "endpoint": "https://example.com/api/users/123",
        "summary": (
            "An authenticated attacker can access any user's private profile data "
            "by manipulating the user ID in the GET /api/users/{id} endpoint. "
            "No authorization check is performed to verify the requesting user owns the resource."
        ),
        "steps": [
            "Create Account A (attacker) and Account B (victim)",
            "Log into Account B and note your user ID from the profile page",
            "Log into Account A",
            "Send GET /api/users/{victim_id} using Account A's session token",
            "Observe Account B's private data is returned",
        ],
        "poc": "curl -H 'Authorization: Bearer ACCOUNT_A_TOKEN' https://example.com/api/users/VICTIM_ID",
        "impact": (
            "An authenticated attacker can enumerate all user IDs and read "
            "private profile data including email, phone number, and home address "
            "for all users on the platform."
        ),
    }

    verify_finding(sample_report)
