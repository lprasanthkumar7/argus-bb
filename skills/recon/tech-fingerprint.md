# Recon: Technology Fingerprinting

## Why It Matters

Knowing the exact tech stack lets you:
- Target version-specific CVEs (nuclei templates)
- Apply framework-specific attack techniques
- Prioritize based on known vulnerability history
- Understand the attack surface size

## HTTP Response Analysis

```bash
# Check response headers
curl -sI https://target.com | grep -Ei "server|x-powered-by|x-generator|x-aspnet|x-drupal|x-wordpress|cf-ray|via|x-varnish|x-cache|x-amz|x-goog"

# Common reveals:
# Server: Apache/2.4.49       → CVE-2021-41773 (path traversal)
# Server: nginx/1.18.0        → known versions
# X-Powered-By: PHP/7.4.3    → old PHP
# X-Powered-By: ASP.NET      → .NET app
# X-Generator: Drupal 9      → Drupal
# CF-Ray: ...                 → Cloudflare
```

## CMS Detection

```bash
# WordPress
curl -s https://target.com/wp-login.php | grep -c "WordPress"
curl -s https://target.com/wp-json/wp/v2/ | head -5
curl -sI https://target.com/?author=1 | grep Location   # → /author/username

# WPScan
wpscan --url https://target.com --enumerate p,u,t,cb --plugins-detection aggressive

# Joomla
curl -s https://target.com/administrator/
curl -s https://target.com/CHANGELOG.txt | head -5

# Drupal
curl -sI https://target.com/CHANGELOG.txt
curl -s https://target.com/core/CHANGELOG.txt | head -5

# Magento
curl -s https://target.com/magento_version
# Or: https://target.com/downloader/

# Shopify
# Check DNS: CNAME → myshopify.com
```

## Framework Detection

```bash
# Ruby on Rails
curl -sI https://target.com | grep -i "x-runtime\|Set-Cookie: _session_id"
# Error pages: "ActionController::RoutingError"

# Django
curl https://target.com/NONEXISTENT/ 2>/dev/null | grep -i "Django\|WSGI"
curl -sI https://target.com | grep "csrftoken"

# Laravel (PHP)
curl -sI https://target.com | grep "laravel_session\|XSRF-TOKEN"
# Or: /public/index.php

# Spring Boot
curl -s https://target.com/actuator/health | jq
curl -s https://target.com/actuator | jq
# X-Application-Context header

# ASP.NET
# ViewState in HTML, ASPXAUTH cookie
# X-Powered-By: ASP.NET
# Server: Microsoft-IIS

# Express (Node.js)
curl -sI https://target.com | grep "X-Powered-By: Express"

# Next.js
curl -sI https://target.com | grep "x-nextjs"
# Or check: https://target.com/_next/static/
```

## Cloud Provider Detection

```bash
# AWS
# S3: .s3.amazonaws.com
# CloudFront: .cloudfront.net
# API Gateway: .execute-api.region.amazonaws.com
# Lambda: .lambda-url.region.on.aws
dig target.com | grep "amazonaws\|cloudfront"

# GCP
# Cloud Run: .run.app
# Firebase: .web.app, .firebaseapp.com
# Cloud Storage: storage.googleapis.com

# Azure
# App Service: .azurewebsites.net
# Azure CDN: .azureedge.net
# Azure Front Door: .azurefd.net

# Heroku
# .herokuapp.com CNAMEs

# Cloudflare
# CF-Ray header, CF-Cache-Status
```

## WAF Detection

```bash
# WafW00f
wafw00f https://target.com

# Manual triggers
# Send a known XSS payload and check response:
curl -s "https://target.com/?q=<script>alert(1)</script>" | grep -i "blocked\|firewall\|403\|access denied"

# Common WAF signatures:
# Cloudflare: CF-RAY header, "cf-" cookies
# Akamai: X-Check-Cacheable header
# Imperva: visid_incap_* cookie
# AWS WAF: x-amzn-requestid
# Sucuri: x-sucuri-id
# F5 BIG-IP: BIGipServer cookie
```

## Version-Specific CVE Mapping

After fingerprinting, check:

```bash
# Nuclei CVE scan
nuclei -u https://target.com -t ~/nuclei-templates/cves/ -o cves-found.txt

# Specific technology templates
nuclei -u https://target.com -t ~/nuclei-templates/technologies/wordpress/ -o wp-vulns.txt
nuclei -u https://target.com -t ~/nuclei-templates/technologies/drupal/ -o drupal-vulns.txt
nuclei -u https://target.com -t ~/nuclei-templates/technologies/joomla/ -o joomla-vulns.txt

# Searchsploit
searchsploit apache 2.4.49
searchsploit wordpress 5.8

# NIST NVD
# https://nvd.nist.gov/vuln/search
# CPE search: cpe:2.3:a:wordpress:wordpress:5.8
```

## JavaScript Library Versions

```bash
# From HTML source
curl -s https://target.com | grep -Eo "(jquery|angular|react|vue|lodash|bootstrap)[/-][0-9]+\.[0-9]+\.[0-9]+"

# From script tags
curl -s https://target.com | grep -oP 'src="[^"]*\.(min\.)?js[^"]*"' | sort -u

# Check versions against known CVEs:
# jQuery < 3.5.0 → XSS (CVE-2020-11022)
# lodash < 4.17.21 → prototype pollution (CVE-2021-23337)
# Angular < 1.6.0 → sandbox escape
```

## Mobile App Stack

```bash
# Android — decompile APK
apktool d target.apk -o decompiled/

# Check dependencies
cat decompiled/res/raw/*.json | python3 -m json.tool | grep -i "version"

# Flutter apps expose endpoints in binary strings
strings decompiled/lib/arm64-v8a/libapp.so | grep "https://"

# React Native
# Bundle is accessible: /index.bundle
curl https://target.com/index.bundle | grep -Eo '"https://[^"]+"' | sort -u
```

## Fingerprinting Summary Template

After recon, record:

```
Target: target.com
CDN/WAF: Cloudflare
Server: nginx/1.18 (Ubuntu)
Language: PHP 7.4
Framework: Laravel 8.x
CMS: None
Database: MySQL (inferred from stack)
Cloud: AWS (S3, CloudFront)
Auth: JWT, OAuth2 with Auth0
Key APIs: Stripe (payment), SendGrid (email)
Mobile: React Native app (iOS/Android)
Interesting: Spring Boot actuator exposed on api.target.com
```
