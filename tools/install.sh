#!/bin/bash
# install.sh - Full professional bug bounty toolkit installer
# Covers: Recon, Fuzzing, Scanning, Exploitation, Analysis, Reporting
# Usage: bash tools/install.sh

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

ok()   { echo -e "  ${GREEN}[+]${NC} $1"; }
fail() { echo -e "  ${RED}[-]${NC} $1 (failed - skip)"; }
info() { echo -e "\n${BLUE}=== $1 ===${NC}"; }
warn() { echo -e "  ${YELLOW}[!]${NC} $1"; }

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║     Bug Bounty Hunter - Full Tool Installer          ║${NC}"
echo -e "${GREEN}║     40+ tools covering the entire attack surface     ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════════╝${NC}"
echo ""

# ── CHECK PREREQUISITES ───────────────────────────────────────────────────────
info "Checking Prerequisites"

if ! command -v go > /dev/null 2>&1; then
  fail "Go not found"
  echo "    Install Go 1.21+ from: https://go.dev/dl/"
  echo "    Then run this script again."
  exit 1
fi
GO_VERSION=$(go version | awk '{print $3}')
ok "Go found: $GO_VERSION"

if ! command -v python3 > /dev/null 2>&1; then
  warn "Python3 not found - some tools may not install"
else
  ok "Python3 found: $(python3 --version 2>&1)"
fi

if ! command -v pip3 > /dev/null 2>&1; then
  warn "pip3 not found"
fi

if ! command -v git > /dev/null 2>&1; then
  fail "git not found"
  exit 1
fi
ok "git found"

# ── GO TOOLS: RECONNAISSANCE ─────────────────────────────────────────────────
info "Recon Tools (Subdomain + HTTP + DNS)"

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest 2>/dev/null \
  && ok "subfinder - passive subdomain enumeration" \
  || fail "subfinder"

go install github.com/projectdiscovery/httpx/cmd/httpx@latest 2>/dev/null \
  && ok "httpx - HTTP probe, tech detection, screenshots" \
  || fail "httpx"

go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest 2>/dev/null \
  && ok "dnsx - DNS resolver and bruteforcer" \
  || fail "dnsx"

go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest 2>/dev/null \
  && ok "naabu - fast port scanner" \
  || fail "naabu"

go install github.com/tomnomnom/assetfinder@latest 2>/dev/null \
  && ok "assetfinder - more subdomain sources" \
  || fail "assetfinder"

go install github.com/tomnomnom/anew@latest 2>/dev/null \
  && ok "anew - append lines unique to list" \
  || fail "anew"

go install github.com/hakluke/hakrawler@latest 2>/dev/null \
  && ok "hakrawler - fast web crawler" \
  || fail "hakrawler"

go install github.com/lc/subjs@latest 2>/dev/null \
  && ok "subjs - JS file finder from URLs" \
  || fail "subjs"

# ── GO TOOLS: CONTENT DISCOVERY ──────────────────────────────────────────────
info "Content Discovery (Fuzzing + Directory Enumeration)"

go install github.com/ffuf/ffuf/v2@latest 2>/dev/null \
  && ok "ffuf - fast web fuzzer (directory, param, subdomain)" \
  || fail "ffuf"

go install github.com/projectdiscovery/katana@latest 2>/dev/null \
  && ok "katana - next-gen crawler for JS apps" \
  || fail "katana"

go install github.com/tomnomnom/waybackurls@latest 2>/dev/null \
  && ok "waybackurls - fetch URLs from Wayback Machine" \
  || fail "waybackurls"

go install github.com/lc/gau/v2/cmd/gau@latest 2>/dev/null \
  && ok "gau - get all URLs (Wayback + Common Crawl + OTX)" \
  || fail "gau"

go install github.com/tomnomnom/gf@latest 2>/dev/null \
  && ok "gf - grep patterns for interesting params" \
  || fail "gf"

go install github.com/tomnomnom/unfurl@latest 2>/dev/null \
  && ok "unfurl - extract fields from URLs" \
  || fail "unfurl"

go install github.com/tomnomnom/qsreplace@latest 2>/dev/null \
  && ok "qsreplace - replace query string values" \
  || fail "qsreplace"

# ── GO TOOLS: SCANNING ───────────────────────────────────────────────────────
info "Vulnerability Scanning"

go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null \
  && ok "nuclei - template-based vulnerability scanner" \
  || fail "nuclei"

go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest 2>/dev/null \
  && ok "interactsh - OOB interaction server (like Burp Collaborator)" \
  || fail "interactsh-client"

go install github.com/hahwul/dalfox/v2@latest 2>/dev/null \
  && ok "dalfox - XSS scanner" \
  || fail "dalfox"

go install github.com/ethicalhackingplayground/bxss@latest 2>/dev/null \
  && ok "bxss - blind XSS injector" \
  || fail "bxss"

go install github.com/projectdiscovery/pdtm/cmd/pdtm@latest 2>/dev/null \
  && ok "pdtm - ProjectDiscovery tool manager" \
  || fail "pdtm"

# ── GO TOOLS: API + ENDPOINT DISCOVERY ───────────────────────────────────────
info "API Fuzzing + Endpoint Discovery"

go install github.com/assetnote/kiterunner/cmd/kr@latest 2>/dev/null \
  && ok "kiterunner (kr) - API endpoint discovery" \
  || fail "kiterunner"

go install github.com/hakluke/hakcheckurl@latest 2>/dev/null \
  && ok "hakcheckurl - check URL status in bulk" \
  || fail "hakcheckurl"

go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest 2>/dev/null \
  && ok "shuffledns - DNS bruteforcer using massdns" \
  || fail "shuffledns"

go install github.com/d3mondev/puredns/v2@latest 2>/dev/null \
  && ok "puredns - reliable subdomain bruteforcing" \
  || fail "puredns"

# ── PYTHON TOOLS ─────────────────────────────────────────────────────────────
info "Python Tools"

if command -v pip3 > /dev/null 2>&1; then
  PIP="pip3 install --quiet --break-system-packages 2>/dev/null || pip3 install --quiet 2>/dev/null"

  pip3 install sqlmap --quiet --break-system-packages 2>/dev/null \
    && ok "sqlmap - SQL injection scanner" \
    || pip3 install sqlmap --quiet 2>/dev/null && ok "sqlmap" || fail "sqlmap"

  pip3 install trufflehog --quiet --break-system-packages 2>/dev/null \
    && ok "trufflehog - secret scanning" \
    || fail "trufflehog"

  pip3 install arjun --quiet --break-system-packages 2>/dev/null \
    && ok "arjun - HTTP parameter discovery" \
    || fail "arjun"

  pip3 install corsy --quiet --break-system-packages 2>/dev/null \
    && ok "corsy - CORS misconfiguration scanner" \
    || fail "corsy"

  pip3 install droopescan --quiet --break-system-packages 2>/dev/null \
    && ok "droopescan - CMS scanner (Drupal, WordPress)" \
    || fail "droopescan"
fi

# ── GIT CLONES ───────────────────────────────────────────────────────────────
info "Git-cloned Tools"

TOOLS_GIT_DIR="$HOME/tools"
mkdir -p "$TOOLS_GIT_DIR"

clone_and_install() {
  local name="$1"
  local repo="$2"
  local dir="$TOOLS_GIT_DIR/$name"
  if [ -d "$dir" ]; then
    ok "$name (already installed)"
    return
  fi
  if git clone --quiet "$repo" "$dir" 2>/dev/null; then
    ok "$name"
  else
    fail "$name"
  fi
}

clone_and_install "jwt_tool" "https://github.com/ticarpi/jwt_tool"
clone_and_install "LinkFinder" "https://github.com/GerbenJavado/LinkFinder"
clone_and_install "SSRFmap" "https://github.com/swisskyrepo/SSRFmap"
clone_and_install "tplmap" "https://github.com/epinna/tplmap"
clone_and_install "CORScanner" "https://github.com/chenjj/CORScanner"
clone_and_install "ParamSpider" "https://github.com/devanshbatham/ParamSpider"
clone_and_install "403bypasser" "https://github.com/yunemse48/403bypasser"
clone_and_install "smuggler" "https://github.com/defparam/smuggler"

# Install LinkFinder deps
if [ -d "$TOOLS_GIT_DIR/LinkFinder" ] && command -v pip3 > /dev/null; then
  pip3 install -r "$TOOLS_GIT_DIR/LinkFinder/requirements.txt" --quiet --break-system-packages 2>/dev/null || true
fi

# ── NUCLEI TEMPLATES ─────────────────────────────────────────────────────────
info "Nuclei Templates"

if command -v nuclei > /dev/null 2>&1; then
  nuclei -update-templates -silent 2>/dev/null \
    && ok "Nuclei templates updated" \
    || warn "Nuclei template update failed (try manually: nuclei -update-templates)"
fi

# ── GF PATTERNS ──────────────────────────────────────────────────────────────
info "GF (grep) Patterns"

if command -v gf > /dev/null 2>&1; then
  mkdir -p "$HOME/.gf"
  if git clone --quiet "https://github.com/tomnomnom/gf" /tmp/gf-src 2>/dev/null; then
    cp /tmp/gf-src/examples/*.json "$HOME/.gf/" 2>/dev/null || true
    rm -rf /tmp/gf-src
    ok "GF patterns installed"
  fi

  # Also get secret patterns
  if git clone --quiet "https://github.com/1ndianl33t/Gf-Patterns" /tmp/gf-patterns 2>/dev/null; then
    cp /tmp/gf-patterns/*.json "$HOME/.gf/" 2>/dev/null || true
    rm -rf /tmp/gf-patterns
    ok "Secret GF patterns installed"
  fi
fi

# ── WORDLISTS ────────────────────────────────────────────────────────────────
info "Wordlists"

WORDLIST_DIR="$HOME/wordlists"
mkdir -p "$WORDLIST_DIR"

if [ ! -d "$HOME/tools/SecLists" ]; then
  warn "SecLists not found. Cloning (large ~1GB, may take time)..."
  git clone --quiet --depth 1 "https://github.com/danielmiessler/SecLists" "$HOME/tools/SecLists" 2>/dev/null \
    && ok "SecLists downloaded to ~/tools/SecLists" \
    || fail "SecLists (clone failed - download manually)"
else
  ok "SecLists already present"
fi

# ── SUMMARY ───────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║                 INSTALL COMPLETE                     ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════════╝${NC}"
echo ""
echo "Quick verification:"
for tool in subfinder httpx nuclei ffuf katana dnsx naabu dalfox gau waybackurls; do
  if command -v "$tool" > /dev/null 2>&1; then
    echo -e "  ${GREEN}✓${NC} $tool"
  else
    echo -e "  ${RED}✗${NC} $tool (not in PATH)"
  fi
done
echo ""
echo "Git-cloned tools in: $HOME/tools/"
echo "Wordlists in: $HOME/tools/SecLists/"
echo ""
echo "Start hunting:"
echo "  bash tools/recon.sh target.com"
echo "  claude  (then type /bb-methodology)"
echo ""
