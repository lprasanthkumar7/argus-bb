# Hunt Skill: WebAuthn Bypass & Passkey Security

## Overview

WebAuthn/FIDO2 and passkey implementations have exploded in 2025-2026. This skill covers security testing of WebAuthn flows and common implementation flaws.

## Vulnerability Classes

### 1. Client-Side Validation Bypass
- Server skips challenge verification
- Origin mismatch not checked
- RP ID validation bypass

### 2. Replay Attacks
- Challenge reuse (nonce never invalidated)
- Authentication response replay
- Signature counter not verified

### 3. Credential Linking Flaws
- Credential id not tied to user
- Rogue credential registration
- Ownership not verified during registration

### 4. Fallback Abuse
- WeaAuthn registered but password reset still works
- SMS OTP fallback bypasses strong auth
- Account recovery flow bypasses passkey

### 5. Token Confusion
- JWT vs WebAuthn session mixup
- Authenticator attestation not verified
- Forged attestation statements

## Testing Methodology

1. Intercept WebAuthn registration and authentication flows
2. Replay captured authentication responses
3. Test challenge validation - reuse same challenge twice
4. Test origin validation - substitute different origin
5. Test credential scoping - register credential for user A, use for user B
6. Test fallback mechanisms - account recovery, password reset
7. Verify signature counter increments

## Tools

- Burp Suite with WebAuthn plugin
- Fidoconformance tool
- Custom Python scripts for challenge replay
- Python pywebauthn library