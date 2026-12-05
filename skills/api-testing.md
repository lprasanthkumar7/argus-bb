# Skill: API Testing

## REST API Checklist
Check all HTTP methods on each endpoint
Test authentication: missing, invalid, expired tokens
Test authorization: horizontal (other users), vertical (admin)
Check pagination for over-fetching
Test batch endpoints for mass data extraction
Check error messages for information disclosure

## GraphQL Testing
Get schema via introspection query
Look for mutations that bypass auth checks
Test batch queries for IDOR
Test field-level auth: can you request admin fields?
Check for rate limiting on expensive queries

## Rate Limit Bypass
Change IP via X-Forwarded-For header
Use different user agents
Modify request slightly (extra whitespace, case changes)
Use GraphQL aliases to send many queries in one request

## Kiterunner Endpoint Discovery
kr scan https://target.com/api -w routes-small.kite
kr scan https://target.com/api -w routes-large.kite --fail-status-codes 400,401,403

## Common API Vulnerabilities
Mass assignment: send extra fields in POST/PUT requests
Parameter pollution: send same param twice
Type confusion: send string where integer expected
Version downgrade: test /api/v1/ when /api/v2/ is current