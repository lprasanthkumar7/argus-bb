# Skill: JavaScript Analysis

## Collection Phase
katana to crawl JS URLs from target
grep for .js files in crawl output
Download all JS files locally for analysis

## Endpoint Extraction
grep -Eo for /api/ patterns in JS files
LinkFinder: python3 linkfinder.py -i file.js -o cli
grep for fetch(, axios., XMLHttpRequest patterns

## Secret Scanning
trufflehog filesystem for high-confidence secrets
grep for api_key, apikey, secret, token, password patterns
Look for AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
Check for hardcoded JWT secrets

## Hidden Parameter Discovery
grep for ?.*, query params in JS code
grep for data attributes in HTML
Look for unused API endpoints in JS bundles

## Source Map Analysis
Check for .js.map files at same URL with .map extension
Source maps reveal original TypeScript/React source code
May expose commented-out endpoints, debug functions