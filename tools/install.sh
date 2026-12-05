#!/bin/bash
# install.sh - Install all bug bounty tools
# Usage: bash tools/install.sh

set -e
echo "[*] Installing bug bounty hunting tools..."

if ! command -v go > /dev/null 2>&1; then
  echo "[-] Go not found. Install from: https://go.dev/dl/"
  exit 1
fi

echo "[*] Installing Go tools..."
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest 2>/dev/null && echo "  [+] subfinder" || echo "  [-] subfinder failed"
go install github.com/projectdiscovery/httpx/cmd/httpx@latest 2>/dev/null && echo "  [+] httpx" || echo "  [-] httpx failed"
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null && echo "  [+] nuclei" || echo "  [-] nuclei failed"
go install github.com/projectdiscovery/katana/cmd/katana@latest 2>/dev/null && echo "  [+] katana" || echo "  [-] katana failed"
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest 2>/dev/null && echo "  [+] dnsx" || echo "  [-] dnsx failed"
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest 2>/dev/null && echo "  [+] naabu" || echo "  [-] naabu failed"
go install github.com/ffuf/ffuf/v2@latest 2>/dev/null && echo "  [+] ffuf" || echo "  [-] ffuf failed"
go install github.com/tomnomnom/anew@latest 2>/dev/null && echo "  [+] anew" || echo "  [-] anew failed"
go install github.com/lc/gau/v2/cmd/gau@latest 2>/dev/null && echo "  [+] gau" || echo "  [-] gau failed"
go install github.com/hahwul/dalfox/v2@latest 2>/dev/null && echo "  [+] dalfox" || echo "  [-] dalfox failed"
go install github.com/tomnomnom/waybackurls@latest 2>/dev/null && echo "  [+] waybackurls" || echo "  [-] waybackurls failed"

echo "[*] Installing Python tools..."
pip3 install sqlmap --quiet 2>/dev/null && echo "  [+] sqlmap" || echo "  [-] sqlmap failed"
pip3 install trufflehog --quiet 2>/dev/null && echo "  [+] trufflehog" || true

echo "[*] Updating nuclei templates..."
nuclei -update-templates 2>/dev/null || true

echo ""
echo "=== INSTALL COMPLETE ==="
echo "Verify: subfinder -version && httpx -version && nuclei -version"