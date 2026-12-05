# Bug Report Template

## Title
[SEVERITY] [VULN_TYPE] in [COMPONENT] allows [ATTACKER] to [IMPACT]

Example: [Critical] SSRF in /api/webhook allows unauthenticated attacker to access AWS metadata and retrieve IAM credentials

## Severity
**CVSS Score**: X.X (Critical/High/Medium/Low)
**CWE**: CWE-XXX

## Summary
[2-3 sentence description of the vulnerability and its impact]

## Description
[Detailed explanation of the vulnerability, why it exists, and what makes it exploitable]

## Impact
[Specific, concrete impact. Answer: Who is affected? What data is at risk? What can the attacker do?]

Example: "An unauthenticated attacker can retrieve AWS IAM credentials including access keys and session tokens. Using these credentials, the attacker can access all S3 buckets, read/write files, and potentially escalate to full AWS account compromise."

## Steps to Reproduce

1. Log in as a normal user
2. Navigate to [endpoint]
3. Send the following request:

Request:
POST /api/webhook HTTP/1.1
Host: target.com
Content-Type: application/json
Authorization: Bearer [USER_TOKEN]

{"url": "http://169.254.169.254/latest/meta-data/"}

Response:
HTTP/1.1 200 OK
{"result": "ami-id: ami-xxx
iam/: ..."}

4. The response contains AWS metadata confirming SSRF

## Proof of Concept
[Working PoC - curl command, Burp request, or video link]

## Root Cause
[Technical explanation of why the vulnerability exists]

## Remediation
[Specific fix recommendations]
1. Implement allowlist for webhook URLs
2. Block requests to RFC1918 addresses (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16)
3. Use IMDSv2 to prevent SSRF access to metadata

## Timeline
- [Date]: Vulnerability discovered
- [Date]: Report submitted
- [Date]: Triaged
- [Date]: Fixed