# ARGUS Installation Guide

## Prerequisites

- Claude Code (latest)
- Linux / macOS (WSL2 on Windows)
- Go 1.21+
- Python 3.8+
- Git

## Quick Install

```bash
git clone https://github.com/lprasanthkumar7/argus-bb
cd argus-bb
chmod +x scripts/install.sh
./scripts/install.sh
```

This installs:
- **Go tools**: subfinder, httpx, nuclei, katana, ffuf, amass, subjack, gau, waybackurls
- **Python tools**: sqlmap, arjun, wafw00f
- **Recon tools**: jwt_tool, LinkFinder, SecretFinder
- **Wordlists**: SecLists (cloned to `~/wordlists/SecLists`)

## Claude Code Plugin Setup

1. Open Claude Code in the `argus-bb` directory
2. The `.claude-plugin/plugin.json` loads automatically
3. Slash commands are available immediately: `/hunt`, `/recon`, `/report`, etc.

## Manual Tool Installation

If you need individual tools:

```bash
# Go tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/ffuf/ffuf/v2@latest
go install -v github.com/OWASP/Amass/v4/...@latest
go install -v github.com/haccer/subjack@latest

# URL collection
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest

# Python tools
pip3 install sqlmap arjun wafw00f --break-system-packages
```

## Python Engine Setup

```bash
# Optional: create virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install engine dependencies
pip install -r requirements.txt  # if using venv
# or
pip3 install pyYAML requests --break-system-packages
```

## Verify Installation

```bash
# Test engine
python3 -m engine.agent list-commands
python3 -m engine.agent list-skills

# Test recon tools
subfinder -version
httpx -version
nuclei -version
```

## First Run

```bash
# Set up a new engagement
mkdir -p programmes/myprogram
cp programmes/template/scope.md programmes/myprogram/scope.md
cp programmes/template/memory.md programmes/myprogram/memory.md
cp programmes/template/claude.md programmes/myprogram/claude.md

# Edit scope
vi programmes/myprogram/scope.md

# Open Claude Code
claude
# Then: /scope programmes/myprogram/scope.md
# Then: /recon target.com
```

## Updating ARGUS

```bash
git pull origin main
./scripts/install.sh  # update tools
nuclei -update-templates  # update nuclei templates
```
