# Skill: Authentication Bypass

## Password Reset Flaws
Test token predictability: request 5 resets, compare tokens
Test Host header injection: inject attacker domain in Host header
Test token reuse: use token, then try using it again

## JWT Vulnerabilities
Algorithm None: sign with alg:none and empty signature
Algorithm Confusion RS256 to HS256: sign with public key as HMAC secret
Use jwt_tool.py for automated testing

## OAuth 2.0 Flaws
State parameter missing: test CSRF on authorization
Open redirect in redirect_uri: path traversal to attacker domain
Implicit flow token leakage in URL fragments

## MFA Bypass
Code reuse: use same 6-digit code twice
Response manipulation: change mfa_required to false in response
Skip MFA: access post-MFA endpoints directly without completing step