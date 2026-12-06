"""
ARGUS Agent — Main agent entrypoint for Claude Code
Handles command dispatch, skill loading, and session management
"""

import sys
import os
import re
from pathlib import Path
from typing import Optional

# Add engine directory to path
sys.path.insert(0, str(Path(__file__).parent))

from skill_map import get_skill, get_skills_for_target, list_all_skills
from scope import ScopeValidator
from state import StateManager


ARGUS_BANNER = """
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   ██████╗  █████╗  ██████╗  ██████╗ ██╗   ██╗███████╗  ║
║  ██╔══██╗██╔══██╗ ██╔══██╗██╔════╝ ██║   ██║██╔════╝  ║
║  ███████║███████║ ██████╔╝██║  ███╗██║   ██║███████╗  ║
║  ██╔══██║██╔══██║ ██╔══██╗██║   ██║██║   ██║╚════██║  ║
║  ██║  ██║██║  ██║ ██║  ██║╚██████╔╝╚██████╔╝███████║  ║
║  ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚══════╝  ║
║                                                           ║
║  AI-Powered Bug Bounty System                            ║
║  Built for Claude Code                                   ║
╚═══════════════════════════════════════════════════════════╝
"""


class ArgusAgent:
    """Main ARGUS agent — dispatches commands and loads skills."""

    COMMANDS = {
        "/hunt": "commands/hunt.md",
        "/recon": "commands/recon.md",
        "/scope": "commands/scope.md",
        "/report": "commands/report.md",
        "/chain": "commands/chain.md",
        "/triage": "commands/triage.md",
        "/intel": "commands/intel.md",
        "/surface": "commands/surface.md",
        "/memory": "commands/memory.md",
        "/pickup": "commands/pickup.md",
    }

    def __init__(self, base_dir: str = None):
        self.base_dir = Path(base_dir or os.getcwd())
        self.active_program: Optional[str] = None
        self.state_manager: Optional[StateManager] = None

    def dispatch(self, command: str, args: str = "") -> dict:
        """
        Dispatch a slash command and return instructions for Claude Code.
        Returns dict with:
          - skills_to_load: list of skill files to read
          - command_file: command instructions file
          - context: additional context dict
        """
        cmd = command.lower().strip()

        if cmd not in self.COMMANDS:
            return self._unknown_command(command)

        result = {
            "command": cmd,
            "args": args,
            "command_file": self.COMMANDS[cmd],
            "skills_to_load": [],
            "context": {},
        }

        # Load relevant skills based on command
        if cmd == "/hunt":
            skills = get_skills_for_target(args)
            result["skills_to_load"] = skills
            result["context"]["target"] = args

        elif cmd == "/recon":
            result["skills_to_load"] = ["skills/recon/recon-core.md"]
            result["context"]["target"] = args

        elif cmd == "/report":
            result["skills_to_load"] = [
                "skills/reporting/report-writing.md",
                "skills/reporting/severity-calibration.md",
            ]

        elif cmd == "/triage":
            result["skills_to_load"] = ["skills/reporting/triage-validation.md"]

        elif cmd == "/chain":
            result["skills_to_load"] = ["skills/methodology/redteam-mindset.md"]

        elif cmd == "/pickup":
            if self.active_program and self.state_manager:
                result["context"]["briefing"] = self.state_manager.pickup_briefing()

        return result

    def _unknown_command(self, command: str) -> dict:
        """Handle unknown commands."""
        # Check if it's a vuln class
        skill = get_skill(command.lstrip('/'))
        if skill:
            return {
                "command": command,
                "args": "",
                "command_file": None,
                "skills_to_load": [skill],
                "context": {"message": f"Loading skill for: {command}"},
            }

        return {
            "command": command,
            "args": "",
            "command_file": None,
            "skills_to_load": [],
            "context": {
                "error": f"Unknown command: {command}",
                "available_commands": list(self.COMMANDS.keys()),
            },
        }

    def set_active_program(self, program: str) -> None:
        """Set the active bug bounty program."""
        self.active_program = program
        try:
            self.state_manager = StateManager(program)
            self.state_manager.load()
        except FileNotFoundError:
            self.state_manager = None

    def get_skill_for_query(self, query: str) -> Optional[str]:
        """Get the most relevant skill file for a query."""
        return get_skill(query)

    def list_commands(self) -> str:
        """Return formatted list of available commands."""
        lines = ["Available ARGUS Commands:", ""]
        for cmd, cmd_file in self.COMMANDS.items():
            desc = {
                "/hunt": "Hunt for vulnerabilities on a target",
                "/recon": "Run reconnaissance on a domain",
                "/scope": "Document program scope",
                "/report": "Write a bug report",
                "/chain": "Analyze vulnerability chains",
                "/triage": "Validate a potential finding",
                "/intel": "Gather target intelligence",
                "/surface": "Map attack surface",
                "/memory": "Load/update session memory",
                "/pickup": "Resume previous hunting session",
            }.get(cmd, cmd_file)
            lines.append(f"  {cmd:<12} {desc}")
        return "\n".join(lines)

    def list_skills(self) -> str:
        """Return formatted list of all available skills."""
        all_skills = list_all_skills()
        lines = ["Available ARGUS Skills:", ""]

        for category, skills in all_skills.items():
            lines.append(f"{category.upper()}:")
            for skill in skills:
                # Get skill name from path
                name = Path(skill).stem
                lines.append(f"  • {name}")
            lines.append("")

        return "\n".join(lines)


def parse_command(user_input: str) -> tuple[str, str]:
    """Parse a user command string into command and args."""
    parts = user_input.strip().split(None, 1)
    if not parts:
        return "", ""
    command = parts[0]
    args = parts[1] if len(parts) > 1 else ""
    return command, args


def main():
    """CLI interface for ARGUS agent."""
    agent = ArgusAgent()

    if len(sys.argv) < 2:
        print(ARGUS_BANNER)
        print(agent.list_commands())
        print("\n" + agent.list_skills())
        return

    user_input = " ".join(sys.argv[1:])
    command, args = parse_command(user_input)

    if command == "skills":
        print(agent.list_skills())
        return

    if command == "commands":
        print(agent.list_commands())
        return

    result = agent.dispatch(command, args)

    if result.get("context", {}).get("error"):
        print(f"Error: {result['context']['error']}")
        print(f"Available commands: {', '.join(result['context'].get('available_commands', []))}")
        return

    print(f"Command: {result['command']}")
    if result.get("command_file"):
        print(f"Instructions: {result['command_file']}")
    if result.get("skills_to_load"):
        print(f"Skills to load:")
        for skill in result["skills_to_load"]:
            print(f"  → {skill}")
    if result.get("context"):
        for key, val in result["context"].items():
            if key not in ("error", "available_commands"):
                print(f"{key}: {val}")


if __name__ == "__main__":
    main()
