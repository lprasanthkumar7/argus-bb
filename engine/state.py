"""
ARGUS State Manager — Tracks hunting session state
"""

import json
import os
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class Finding:
    """Represents a confirmed vulnerability finding."""
    id: str
    title: str
    severity: str  # critical, high, medium, low, informational
    vuln_class: str
    endpoint: str
    status: str  # draft, submitted, triaged, resolved, duplicate, n/a
    cvss_score: Optional[float] = None
    reward: Optional[float] = None
    platform_id: Optional[str] = None  # H1 report ID, Bugcrowd ID, etc.
    notes: str = ""
    discovered_at: str = field(default_factory=lambda: datetime.now().isoformat())
    submitted_at: Optional[str] = None
    resolved_at: Optional[str] = None


@dataclass
class Lead:
    """Represents an interesting observation that needs more investigation."""
    description: str
    endpoint: str
    potential: str  # high, medium, low
    next_step: str
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    resolved: bool = False


@dataclass
class TestedEndpoint:
    """Tracks what has been tested."""
    endpoint: str
    vuln_classes_tested: list
    result: str  # clean, finding, interesting
    tested_at: str = field(default_factory=lambda: datetime.now().isoformat())
    notes: str = ""


@dataclass
class SessionState:
    """Full state for a hunting engagement."""
    program: str
    platform: str  # h1, bugcrowd, intigriti, private
    target_domain: str
    start_date: str = field(default_factory=lambda: datetime.now().isoformat())
    last_updated: str = field(default_factory=lambda: datetime.now().isoformat())

    # Progress tracking
    findings: list[Finding] = field(default_factory=list)
    leads: list[Lead] = field(default_factory=list)
    tested_endpoints: list[TestedEndpoint] = field(default_factory=list)

    # Recon data
    subdomains: list[str] = field(default_factory=list)
    live_hosts: list[str] = field(default_factory=list)
    interesting_endpoints: list[str] = field(default_factory=list)

    # Session tracking
    total_hours: float = 0.0
    session_notes: list[str] = field(default_factory=list)

    # Current focus
    current_focus: Optional[str] = None
    next_session_start: Optional[str] = None


class StateManager:
    """Manages hunting session state with persistence."""

    def __init__(self, program: str, state_dir: str = "programs"):
        self.program = program
        self.state_dir = Path(state_dir) / program
        self.state_file = self.state_dir / "state.json"
        self.state: Optional[SessionState] = None

    def load(self) -> SessionState:
        """Load state from disk, or create new state."""
        if self.state_file.exists():
            data = json.loads(self.state_file.read_text())
            # Reconstruct dataclasses
            findings = [Finding(**f) for f in data.pop("findings", [])]
            leads = [Lead(**l) for l in data.pop("leads", [])]
            tested = [TestedEndpoint(**t) for t in data.pop("tested_endpoints", [])]
            self.state = SessionState(
                **data,
                findings=findings,
                leads=leads,
                tested_endpoints=tested,
            )
        else:
            raise FileNotFoundError(
                f"No state found for program '{self.program}'. "
                f"Run /scope {self.program} to initialize."
            )
        return self.state

    def new(self, platform: str, target_domain: str) -> SessionState:
        """Create a new session state."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state = SessionState(
            program=self.program,
            platform=platform,
            target_domain=target_domain,
        )
        self.save()
        return self.state

    def save(self) -> None:
        """Persist state to disk."""
        if not self.state:
            raise ValueError("No state loaded")
        self.state.last_updated = datetime.now().isoformat()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(json.dumps(asdict(self.state), indent=2))

    def add_finding(
        self,
        title: str,
        severity: str,
        vuln_class: str,
        endpoint: str,
        **kwargs
    ) -> Finding:
        """Add a new finding to the state."""
        finding_id = f"F{len(self.state.findings) + 1}"
        finding = Finding(
            id=finding_id,
            title=title,
            severity=severity,
            vuln_class=vuln_class,
            endpoint=endpoint,
            status="draft",
            **kwargs,
        )
        self.state.findings.append(finding)
        self.save()
        return finding

    def add_lead(self, description: str, endpoint: str, potential: str, next_step: str) -> Lead:
        """Add an interesting lead."""
        lead = Lead(description=description, endpoint=endpoint, potential=potential, next_step=next_step)
        self.state.leads.append(lead)
        self.save()
        return lead

    def mark_tested(self, endpoint: str, vuln_classes: list, result: str = "clean", notes: str = "") -> None:
        """Mark an endpoint as tested."""
        tested = TestedEndpoint(
            endpoint=endpoint,
            vuln_classes_tested=vuln_classes,
            result=result,
            notes=notes,
        )
        self.state.tested_endpoints.append(tested)
        self.save()

    def update_finding_status(self, finding_id: str, status: str, **kwargs) -> None:
        """Update status of a finding."""
        for finding in self.state.findings:
            if finding.id == finding_id:
                finding.status = status
                if status == "submitted":
                    finding.submitted_at = datetime.now().isoformat()
                elif status == "resolved":
                    finding.resolved_at = datetime.now().isoformat()
                for key, val in kwargs.items():
                    setattr(finding, key, val)
                break
        self.save()

    def get_summary(self) -> dict:
        """Get high-level progress summary."""
        findings_by_sev = {}
        total_reward = 0.0
        for f in self.state.findings:
            findings_by_sev[f.severity] = findings_by_sev.get(f.severity, 0) + 1
            if f.reward:
                total_reward += f.reward

        open_leads = [l for l in self.state.leads if not l.resolved]

        return {
            "program": self.state.program,
            "total_findings": len(self.state.findings),
            "findings_by_severity": findings_by_sev,
            "total_reward": total_reward,
            "open_leads": len(open_leads),
            "endpoints_tested": len(self.state.tested_endpoints),
            "subdomains_found": len(self.state.subdomains),
            "current_focus": self.state.current_focus,
            "next_session": self.state.next_session_start,
        }

    def pickup_briefing(self) -> str:
        """Generate a pickup briefing for resuming the session."""
        summary = self.get_summary()
        open_leads = [l for l in self.state.leads if not l.resolved]
        pending_findings = [f for f in self.state.findings if f.status in ("submitted", "draft")]

        lines = [
            f"=== ARGUS SESSION PICKUP: {self.state.program.upper()} ===",
            f"Last active: {self.state.last_updated[:10]}",
            f"Total investment: {self.state.total_hours} hours",
            "",
            "PROGRESS:",
            f"  Findings: {summary['total_findings']} total",
        ]

        for sev in ("critical", "high", "medium", "low"):
            count = summary["findings_by_severity"].get(sev, 0)
            if count:
                lines.append(f"    {sev.capitalize()}: {count}")

        lines.extend([
            f"  Total earned: ${summary['total_reward']:,.0f}",
            f"  Open leads: {len(open_leads)}",
            "",
        ])

        if open_leads:
            lines.append("OPEN LEADS:")
            for i, lead in enumerate(open_leads[:3], 1):
                lines.append(f"  #{i} [{lead.potential.upper()}] {lead.description}")
                lines.append(f"      → {lead.next_step}")

        if pending_findings:
            lines.append("")
            lines.append("PENDING FINDINGS:")
            for f in pending_findings:
                lines.append(f"  [{f.id}] {f.title} — {f.status}")

        if self.state.next_session_start:
            lines.extend([
                "",
                "RESUME FROM:",
                f"  → {self.state.next_session_start}",
            ])

        return "\n".join(lines)


if __name__ == "__main__":
    # Demo
    import tempfile
    with tempfile.TemporaryDirectory() as tmpdir:
        sm = StateManager("test-program", state_dir=tmpdir)
        state = sm.new("h1", "example.com")

        sm.add_finding("IDOR in /api/users/{id}", "high", "idor", "/api/users/123")
        sm.add_lead("Admin path returns 403 but different length", "/admin", "high", "Try IDOR with admin IDs")
        sm.mark_tested("/api/profile", ["xss", "sqli"], "clean")

        state.next_session_start = "Continue testing /api/admin/* endpoints for IDOR"
        sm.save()

        print(sm.pickup_briefing())
