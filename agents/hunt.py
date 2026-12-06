#!/usr/bin/env python3
"""
ARGUS Hunt CLI — shorthand wrapper
  python -m agents.hunt example.com --scope "*.example.com" --platform hackerone
"""
import sys
from pathlib import Path

# Allow running as: python agents/hunt.py
sys.path.insert(0, str(Path(__file__).parent.parent))

from agents.orchestrator import main

if __name__ == "__main__":
    main()
