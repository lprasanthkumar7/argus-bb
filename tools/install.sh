#!/bin/bash
# ============================================================
# Claude Bug Bounty System — Tool Installer
# Run once after cloning the repo
# Compatible with: Ubuntu/Debian, Kali Linux, Parrot OS
# ============================================================

set -e
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[-]${NC} $1"; }
section() { echo -e "\n${YELLOW}========== $1 ==========${NC}"; }

# ---- Check root / sudo ----
if [ "$EUID" -ne 0 ]; then
  warn "Not running as root. Some installs may need sudo."
fi

# ---- Directories ----
TOOLS_DIR="$HOME/tools"
WORDLISTS_DIR="$HOME/wordlists"
mkdir -p "$TOOLS_DIR" "$WORDLISTS_DIR"

# ---- System Dependencies ----
section "System Dependencies"
apt-get update -qq 2>/dev/null || true
apt-get install -y -qq \
  git curl wget python3 python3-pip \
  nmap masscan dnsutils whois \
  jq unzip zip build-essential \
  ruby ruby-dev libcurl4-openssl-dev \
  libxml2-dev libxslt1-dev zlib1g-dev \
  2>/dev/null || warn "Some apt packages failed — continuing"
info "System dependencies done"

# ---- Go Installation ----
section "Go Language"
if ! command -v go &>/dev/null; then
  GO_VERSION="1.22.0"
  wget -q "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -O /tmp/go.tar.gz
  tar -C /usr/local -xzf /tmp/go.tar.gz
  echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
  export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
  info "Go installed: $(go version)"
else
  info "Go already installed: $(go version)"
fi
export PATH=$PATH:$HOME/go/bin

# ---- Go Tools (ProjectDiscovery Suite) ----
section "ProjectDiscovery Tools"

tools_go=(
  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  "github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  "github.com/projectdiscovery/katana/cmd/katana@latest"
  "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
  "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
  "github.com/projectdiscovery/notify/cmd/notify@latest"
  "github.com/projectdiscovery/uncover/cmd/uncover@latest"
)

for tool in "${tools_go[@]}"; do
  name=$(basename ${tool%@*})
  if command -v "$name" &>/dev/null; then
    info "$name already installed"
  else
    info "Installing $name..."
    go install "$tool" 2>/dev/null && info "$name ✓" || warn "$name failed"
  fi
done

# ---- More Go Tools ----
section "Additional Go Tools"
extra_go=(
  "github.com/tomnomnom/assetfinder@latest"
  "github.com/tomnomnom/waybackurls@latest"
  "github.com/tomnomnom/anew@latest"
  "github.com/tomnomnom/gf@latest"
  "github.com/tomnomnom/qsreplace@latest"
  "github.com/tomnomnom/unfurl@latest"
  "github.com/lc/gau/v2/cmd/gau@latest"
  "github.com/hakluke/hakrawler@latest"
  "github.com/ffuf/ffuf/v2@latest"
  "github.com/d3mondev/puredns/v2@latest"
  "github.com/Emoe/kxss@latest"
  "github.com/hahwul/dalfox/v2@latest"
  "github.com/jaeles-project/gospider@latest"
  "github.com/gwen001/github-subdomains@latest"
)

for tool in "${extra_go[@]}"; do
  name=$(basename ${tool%@*})
  info "Installing $name..."
  go install "$tool" 2>/dev/null && info "$name ✓" || warn "$name failed"
done

# ---- Python Tools ----
section "Python Tools"
pip3 install -q --upgrade pip 2>/dev/null || true
pip3 install -q \
  truffleHog3 \
  gitleaks \
  sqlmap \
  requests \
  beautifulsoup4 \
  pyjwt \
  2>/dev/null || warn "Some pip installs failed"

# LinkFinder
if [ ! -d "$TOOLS_DIR/LinkFinder" ]; then
  git clone -q https://github.com/GerbenJavado/LinkFinder.git "$TOOLS_DIR/LinkFinder"
  pip3 install -q -r "$TOOLS_DIR/LinkFinder/requirements.txt" 2>/dev/null
  info "LinkFinder ✓"
fi

# jwt_tool
if [ ! -d "$TOOLS_DIR/jwt_tool" ]; then
  git clone -q https://github.com/ticarpi/jwt_tool.git "$TOOLS_DIR/jwt_tool"
  pip3 install -q termcolor cprint pycryptodome 2>/dev/null
  chmod +x "$TOOLS_DIR/jwt_tool/jwt_tool.py"
  ln -sf "$TOOLS_DIR/jwt_tool/jwt_tool.py" /usr/local/bin/jwt_tool 2>/dev/null || true
  info "jwt_tool ✓"
fi

# SSRFmap
if [ ! -d "$TOOLS_DIR/SSRFmap" ]; then
  git clone -q https://github.com/swisskyrepo/SSRFmap.git "$TOOLS_DIR/SSRFmap"
  pip3 install -q -r "$TOOLS_DIR/SSRFmap/requirements.txt" 2>/dev/null
  info "SSRFmap ✓"
fi

# tplmap (SSTI)
if [ ! -d "$TOOLS_DIR/tplmap" ]; then
  git clone -q https://github.com/epinna/tplmap.git "$TOOLS_DIR/tplmap"
  pip3 install -q -r "$TOOLS_DIR/tplmap/requirements.txt" 2>/dev/null
  info "tplmap ✓"
fi

# ---- Ruby Tools ----
section "Ruby Tools"
gem install -q wpscan 2>/dev/null || warn "wpscan failed"

# ---- Nuclei Templates ----
section "Nuclei Templates"
nuclei -update-templates 2>/dev/null || true
info "Nuclei templates updated"

# ---- Wordlists ----
section "Wordlists"
if [ ! -d "$WORDLISTS_DIR/SecLists" ]; then
  info "Cloning SecLists (~1GB, this takes a few minutes)..."
  git clone -q --depth 1 https://github.com/danielmiessler/SecLists.git "$WORDLISTS_DIR/SecLists"
  info "SecLists ✓"
else
  info "SecLists already present"
fi

if [ ! -d "$WORDLISTS_DIR/OneListForAll" ]; then
  info "Cloning OneListForAll..."
  git clone -q --depth 1 https://github.com/six2dez/OneListForAll.git "$WORDLISTS_DIR/OneListForAll"
  info "OneListForAll ✓"
fi

# ---- GF Patterns ----
section "GF Patterns"
if [ ! -d "$HOME/.gf" ]; then
  mkdir -p "$HOME/.gf"
  git clone -q https://github.com/1ndianl33t/Gf-Patterns.git /tmp/gf-patterns
  cp /tmp/gf-patterns/*.json "$HOME/.gf/" 2>/dev/null || true
  info "GF patterns installed"
fi

# ---- Aliases Setup ----
section "Setting Up Aliases"
cat >> ~/.bashrc << 'ALIASES'

# ===== Bug Bounty Aliases =====
alias bbhunt='cd ~/bugbounty && claude'
alias recon='bash ~/bugbounty/tools/recon.sh'
alias hunt='bash ~/bugbounty/tools/hunt.sh'

# Quick nuclei
alias nuclei-critical='nuclei -severity critical,high -t cves/ -t exposures/ -t misconfigurations/'
alias nuclei-secrets='nuclei -t exposures/tokens/ -t exposures/files/'

# httpx quick
alias probe='httpx -title -tech-detect -status-code -content-length'

# Interactive tools
alias jwtd='python3 ~/tools/jwt_tool/jwt_tool.py'
alias lf='python3 ~/tools/LinkFinder/linkfinder.py'
alias ssrfmap='python3 ~/tools/SSRFmap/ssrfmap.py'
alias ssti='python3 ~/tools/tplmap/tplmap.py'
ALIASES

info "Aliases added to ~/.bashrc"

# ---- Final Summary ----
section "Installation Complete"
echo ""
echo "Tools installed to: $TOOLS_DIR"
echo "Wordlists at: $WORDLISTS_DIR"
echo ""
echo "Run: source ~/.bashrc"
echo "Then: cd ~/bugbounty && bash tools/hunt.sh PROGRAMNAME TARGET.COM"
echo ""
info "Happy hunting! 🎯"
