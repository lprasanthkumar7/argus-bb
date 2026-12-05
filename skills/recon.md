# Skill: Recon

## Subdomain Enumeration
subfinder -d target.com -silent -o subdomains.txt
amass enum -passive -d target.com
curl 'https://crt.sh/?q=%.target.com&output=json' | jq -r '.[].name_value'

## HTTP Probe
httpx -l subdomains.txt -silent -title -status-code -tech-detect -o alive.txt

## Wayback URLs
waybackurls target.com > urls.txt
gau target.com --blacklist png,jpg,gif,svg,css >> urls.txt

## Parameter Extraction from Wayback
grep -E '=(http|https|//|url|redirect|next|dest|uri)' urls.txt > ssrf-candidates.txt
grep -E 'id=|user=|account=' urls.txt > idor-candidates.txt

## JavaScript Crawling
katana -u https://target.com -d 3 -jc -o katana-output.txt
grep '\.js' katana-output.txt | sort -u > js-files.txt

## Directory Discovery
ffuf -u https://target.com/FUZZ -w wordlist.txt -mc 200,201,301,302,401,403

## Port Scanning
naabu -host target.com -silent -top-ports 1000

## Nuclei Quick Scan
nuclei -u https://target.com -severity critical,high
nuclei -l alive.txt -t exposures/ -t misconfiguration/

## Secret Scanning
trufflehog filesystem ./downloaded-js/ --only-verified
grep -riE '(api_key|apikey|secret|password|aws_)' js-files/

## DNS
dnsx -l subdomains.txt -silent -o resolved.txt
# Check for dangling CNAME
dnsx -l subdomains.txt -cname -silent | grep -v target.com