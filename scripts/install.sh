#!/bin/bash
# ARGUS Tool Installation Script
# Installs all tools needed for the ARGUS bug bounty system

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

log_info() { echo -e "${BLUE}[*]${NC} $1"; }
log_ok()   { echo -e "${GREEN}[+]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1"; }
log_err()  { echo -e "${RED}[-]${NC} $1"; }

echo ""
echo "╔══════════════════════════════════════╗"
echo "║   ARGUS Tool Installer               ║"
echo "║   AI-Powered Bug Bounty System       ║"
echo "╚══════════════════════════════════════╝"
echo ""

# Detect OS
OS=$(uname -s)
ARCH=$(uname -m)
log_info "Detected: $OS $ARCH"

# Check for required base tools
check_base() {
    for tool in curl wget git python3 pip3; do
        if ! command -v "$tool" &>/dev/null; then
            log_err "Required base tool missing: $tool"
            exit 1
        fi
    done
    log_ok "Base tools present"
}

# Install Go if not present
install_go() {
    if command -v go &>/dev/null; then
        log_ok "Go already installed: $(go version)"
        return
    fi

    log_info "Installing Go..."
    GO_VERSION="1.22.0"

    if [[ "$OS" == "Linux" ]]; then
        GOARCH="amd64"
        [[ "$ARCH" == "arm64" ]] && GOARCH="arm64"
        GO_URL="https://go.dev/dl/go${GO_VERSION}.linux-${GOARCH}.tar.gz"
        wget -q "$GO_URL" -O /tmp/go.tar.gz
        sudo tar -C /usr/local -xzf /tmp/go.tar.gz
        echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
        export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
    elif [[ "$OS" == "Darwin" ]]; then
        if command -v brew &>/dev/null; then
            brew install go
        else
            log_warn "Install Go manually from https://go.dev/dl/"
            return
        fi
    fi

    log_ok "Go installed"
}

# Install Go-based tools
install_go_tools() {
    log_info "Installing Go-based tools..."

    GO_TOOLS=(
        "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        "github.com/projectdiscovery/httpx/cmd/httpx@latest"
        "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
        "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
        "github.com/projectdiscovery/katana/cmd/katana@latest"
        "github.com/tomnomnom/assetfinder@latest"
        "github.com/tomnomnom/waybackurls@latest"
        "github.com/tomnomnom/anew@latest"
        "github.com/tomnomnom/httprobe@latest"
        "github.com/lc/gau/v2/cmd/gau@latest"
        "github.com/hakluke/hakrawler@latest"
        "github.com/ffuf/ffuf/v2@latest"
        "github.com/OWASP/Amass/v4/...@latest"
        "github.com/projectdiscovery/subjack@latest"
    )

    for tool in "${GO_TOOLS[@]}"; do
        tool_name=$(basename "$tool" | cut -d@ -f1)
        if command -v "$tool_name" &>/dev/null; then
            log_ok "$tool_name already installed"
            continue
        fi
        log_info "Installing $tool_name..."
        if go install "$tool" 2>/dev/null; then
            log_ok "$tool_name installed"
        else
            log_warn "Failed to install $tool_name"
        fi
    done
}

# Install Python-based tools
install_python_tools() {
    log_info "Installing Python tools..."

    # Create virtual environment
    if [[ ! -d ".venv" ]]; then
        python3 -m venv .venv
    fi

    source .venv/bin/activate 2>/dev/null || true

    PYTHON_TOOLS=(
        "sqlmap"
        "arjun"
        "trufflehog3"
        "wafw00f"
        "dirsearch"
        "dnsgen"
    )

    for tool in "${PYTHON_TOOLS[@]}"; do
        log_info "Installing $tool..."
        pip3 install "$tool" -q 2>/dev/null && log_ok "$tool installed" || log_warn "Failed: $tool"
    done

    # LinkFinder
    if [[ ! -d "tools/LinkFinder" ]]; then
        mkdir -p tools
        git clone -q https://github.com/GerbenJavado/LinkFinder.git tools/LinkFinder 2>/dev/null \
            && log_ok "LinkFinder cloned" || log_warn "Failed to clone LinkFinder"
    fi

    # SecretFinder
    if [[ ! -d "tools/SecretFinder" ]]; then
        git clone -q https://github.com/m4ll0k/SecretFinder.git tools/SecretFinder 2>/dev/null \
            && log_ok "SecretFinder cloned" || log_warn "Failed to clone SecretFinder"
    fi
}

# Install other tools
install_other_tools() {
    log_info "Installing other tools..."

    # nmap
    if ! command -v nmap &>/dev/null; then
        if [[ "$OS" == "Linux" ]]; then
            sudo apt-get install -y -q nmap 2>/dev/null || sudo yum install -y nmap 2>/dev/null || log_warn "Install nmap manually"
        elif [[ "$OS" == "Darwin" ]]; then
            brew install nmap 2>/dev/null || log_warn "Install nmap manually"
        fi
    else
        log_ok "nmap already installed"
    fi

    # jq
    if ! command -v jq &>/dev/null; then
        if [[ "$OS" == "Linux" ]]; then
            sudo apt-get install -y -q jq 2>/dev/null || log_warn "Install jq manually"
        elif [[ "$OS" == "Darwin" ]]; then
            brew install jq 2>/dev/null || log_warn "Install jq manually"
        fi
    else
        log_ok "jq already installed"
    fi

    # wscat (for WebSocket testing)
    if ! command -v wscat &>/dev/null; then
        npm install -g wscat 2>/dev/null && log_ok "wscat installed" || log_warn "Install wscat manually: npm install -g wscat"
    else
        log_ok "wscat already installed"
    fi

    # jwt_tool
    if [[ ! -d "tools/jwt_tool" ]]; then
        git clone -q https://github.com/ticarpi/jwt_tool.git tools/jwt_tool 2>/dev/null \
            && log_ok "jwt_tool cloned" || log_warn "Failed to clone jwt_tool"
    fi

    # nuclei templates
    if command -v nuclei &>/dev/null; then
        log_info "Updating nuclei templates..."
        nuclei -update-templates -silent 2>/dev/null && log_ok "Nuclei templates updated" || log_warn "Failed to update nuclei templates"
    fi
}

# Download wordlists
install_wordlists() {
    log_info "Setting up wordlists..."
    mkdir -p wordlists

    # SecLists
    if [[ ! -d "wordlists/SecLists" ]]; then
        log_info "Cloning SecLists (this may take a moment)..."
        git clone -q --depth 1 https://github.com/danielmiessler/SecLists.git wordlists/SecLists 2>/dev/null \
            && log_ok "SecLists cloned" || log_warn "Failed to clone SecLists"
    else
        log_ok "SecLists already present"
    fi

    # Assetnote wordlists
    ASSETNOTE_LISTS=(
        "https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt"
        "https://wordlists-cdn.assetnote.io/data/manual/fuzz.txt"
    )

    for url in "${ASSETNOTE_LISTS[@]}"; do
        filename=$(basename "$url")
        if [[ ! -f "wordlists/$filename" ]]; then
            log_info "Downloading $filename..."
            curl -s -o "wordlists/$filename" "$url" && log_ok "$filename downloaded" || log_warn "Failed: $filename"
        fi
    done
}

# Verify installation
verify_installation() {
    echo ""
    echo "╔══════════════════════════════════════╗"
    echo "║   Installation Verification          ║"
    echo "╚══════════════════════════════════════╝"

    CRITICAL_TOOLS=(subfinder httpx nuclei nmap ffuf gau waybackurls)

    all_ok=true
    for tool in "${CRITICAL_TOOLS[@]}"; do
        if command -v "$tool" &>/dev/null; then
            log_ok "$tool ✓"
        else
            log_warn "$tool not found in PATH"
            all_ok=false
        fi
    done

    echo ""
    if $all_ok; then
        log_ok "All critical tools installed!"
        echo ""
        echo "Quick start:"
        echo "  /recon target.com          → Run reconnaissance"
        echo "  /hunt https://target.com   → Start hunting"
        echo "  /scope program-name        → Set up scope"
    else
        log_warn "Some tools missing. Run specific installs or check PATH."
        echo "Add ~/go/bin to PATH: export PATH=\$PATH:~/go/bin"
    fi
}

# Main
main() {
    check_base
    install_go
    install_go_tools
    install_python_tools
    install_other_tools
    install_wordlists
    verify_installation
}

main
