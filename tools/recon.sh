#!/bin/bash
# recon.sh - Full recon pipeline
# Usage: bash tools/recon.sh TARGET [OUTPUT_DIR]

TARGET="$1"
OUTPUT_DIR="${2:-output/$(date +%Y%m%d)}"

if [ -z "$TARGET" ]; then
  echo "Usage: bash tools/recon.sh target.com [output_dir]"
  exit 1
fi

mkdir -p "$OUTPUT_DIR"
echo "[*] Recon target: $TARGET"
echo "[*] Output: $OUTPUT_DIR"

# 1. Subdomain Enumeration
echo ""
echo "[*] Subdomain enumeration..."
subfinder -d "$TARGET" -silent -o "$OUTPUT_DIR/subfinder.txt" 2>/dev/null || true
curl -s "https://crt.sh/?q=%.${TARGET}&output=json" 2>/dev/null | python3 -c "import sys,json; [print(e['name_value'].replace('*.','')) for e in json.load(sys.stdin)]" | sort -u > "$OUTPUT_DIR/crtsh.txt" 2>/dev/null || true
cat "$OUTPUT_DIR/subfinder.txt" "$OUTPUT_DIR/crtsh.txt" 2>/dev/null | sort -u > "$OUTPUT_DIR/subdomains-all.txt"
echo "[+] Total subdomains: $(wc -l < $OUTPUT_DIR/subdomains-all.txt)"

# 2. DNS Resolution
echo ""
echo "[*] DNS resolution..."
cat "$OUTPUT_DIR/subdomains-all.txt" | dnsx -silent -o "$OUTPUT_DIR/resolved.txt" 2>/dev/null || true
echo "[+] Resolved: $(wc -l < $OUTPUT_DIR/resolved.txt 2>/dev/null || echo 0)"

# 3. HTTP Probe
echo ""
echo "[*] HTTP probe..."
cat "$OUTPUT_DIR/resolved.txt" | httpx -silent -title -status-code -tech-detect -o "$OUTPUT_DIR/httpx-full.txt" 2>/dev/null || true
cat "$OUTPUT_DIR/resolved.txt" | httpx -silent -o "$OUTPUT_DIR/alive.txt" 2>/dev/null || true
echo "[+] Alive: $(wc -l < $OUTPUT_DIR/alive.txt 2>/dev/null || echo 0)"

# 4. Port Scan
echo ""
echo "[*] Port scanning top hosts..."
head -20 "$OUTPUT_DIR/alive.txt" | naabu -silent -p 80,443,8080,8443,8888,3000,4000,5000,9000 -o "$OUTPUT_DIR/ports.txt" 2>/dev/null || true

# 5. Wayback URLs
echo ""
echo "[*] Historical URLs..."
waybackurls "$TARGET" > "$OUTPUT_DIR/wayback.txt" 2>/dev/null || true
gau "$TARGET" --blacklist png,jpg,gif,svg,css,woff >> "$OUTPUT_DIR/wayback.txt" 2>/dev/null || true
sort -u "$OUTPUT_DIR/wayback.txt" -o "$OUTPUT_DIR/wayback.txt"
echo "[+] URLs: $(wc -l < $OUTPUT_DIR/wayback.txt 2>/dev/null || echo 0)"

# 6. Parameter Extraction
echo ""
echo "[*] Extracting interesting params..."
grep -E "=(http|https|//|url|redirect|next|dest|uri|path|file)" "$OUTPUT_DIR/wayback.txt" > "$OUTPUT_DIR/ssrf-params.txt" 2>/dev/null || true
grep -E "id=|user=|account=|uid=" "$OUTPUT_DIR/wayback.txt" > "$OUTPUT_DIR/idor-params.txt" 2>/dev/null || true
grep -E "q=|search=|query=|s=" "$OUTPUT_DIR/wayback.txt" > "$OUTPUT_DIR/xss-params.txt" 2>/dev/null || true
echo "[+] SSRF params: $(wc -l < $OUTPUT_DIR/ssrf-params.txt 2>/dev/null || echo 0)"
echo "[+] IDOR params: $(wc -l < $OUTPUT_DIR/idor-params.txt 2>/dev/null || echo 0)"
echo "[+] XSS params: $(wc -l < $OUTPUT_DIR/xss-params.txt 2>/dev/null || echo 0)"

echo ""
echo "=== RECON COMPLETE ==="
echo "Results in: $OUTPUT_DIR/"
echo "Quick wins: cat $OUTPUT_DIR/ssrf-params.txt | head -10"