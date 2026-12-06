# Evidence Hygiene

## Why Evidence Quality Matters

Triagers see hundreds of reports. Poor evidence = slower triage = lower payout = duplicate risk. Perfect evidence = triager reproduces in 2 minutes = fast payout.

## Screenshot Standards

### What to Capture

**Always capture**:
1. The vulnerable request (Burp Repeater or browser DevTools)
2. The response showing the vulnerability
3. The impact demonstration (data exfiltrated, action performed)

**For IDOR**: Two browser windows side by side — Account A making the request, Account B's data shown in response

**For XSS**: The alert box with `document.domain` shown to prove origin context

**For SSRF**: Burp Collaborator interaction log (timestamp + source IP + payload) + the request that triggered it

**For RCE**: Command output (`id`, `whoami`, `hostname`) in response

### Screenshot Quality Rules

```
✅ Full browser or terminal window in screenshot
✅ URL bar visible (shows domain in context)
✅ Timestamps visible where relevant
✅ No PII of real users visible (redact or use test accounts)
✅ Browser in English (avoid localization confusion)
❌ Cropped screenshot hiding URL or response body
❌ Photo of a monitor (use screengrab tools)
❌ Screenshots with other browser tabs showing sensitive data
❌ Real user PII visible (auto-blur in macOS or use test accounts)
```

## Burp Suite Evidence

### Save the Raw Request

Right-click request in Burp → Save item → `finding-request.xml` or copy to report:

```
POST /api/users/profile HTTP/1.1
Host: target.com
Authorization: Bearer ACCOUNT_B_TOKEN
Content-Type: application/json

{"user_id": "ACCOUNT_A_USER_ID"}
```

**Always sanitize**:
- Replace real session tokens with `[REDACTED]` or descriptive placeholder
- Keep the structure but mask real credentials
- Keep the user IDs (they're part of the PoC)

### Annotate Burp Screenshots

Use Burp's built-in annotation: right-click → Highlight + Add comment  
→ Highlight the injected payload in yellow  
→ Highlight the vulnerable response in red

## HTTP Proof of Concept

### Curl Commands

Always convert Burp request to curl. Use this format:

```bash
# Account A's token accessing Account B's data (IDOR PoC)
curl -s \
  -H "Authorization: Bearer ACCOUNT_A_TOKEN" \
  -H "Content-Type: application/json" \
  "https://target.com/api/users/ACCOUNT_B_USER_ID/profile" \
  | python3 -m json.tool
```

**Rules**:
- Use `-s` (silent) to hide progress bar
- Use `| python3 -m json.tool` or `| jq .` for formatted output
- Replace real tokens with descriptive names (ACCOUNT_A_TOKEN)
- Include `\` line continuation for readability

### Response Annotation

After the curl command, show the response with key parts highlighted:

```json
{
  "user_id": "12345",
  "email": "victim@example.com",    // ← Account B's email visible to Account A
  "phone": "+1-555-0100",           // ← Private PII exposed
  "address": "123 Main St"          // ← Should not be visible to Account A
}
```

## Video Evidence

Use video for:
- Complex multi-step attacks (CSRF, prototype pollution, chained vulnerabilities)
- WebSocket attacks
- DOM-based XSS with complex trigger
- Timing-based attacks

**Video standards**:
- Maximum 2 minutes (triagers won't watch longer)
- No dead air — keep moving
- Narrate what you're doing: "I'm now sending the request with Account A's token..."
- Show the impact clearly — zoom in on the proof if needed
- OBS Studio, Loom, or QuickTime (macOS)
- Upload to Imgur/Cloudinary, not Google Drive (requires auth to view)

## Redacting PII

If you accidentally accessed real user data:
1. Redact immediately — replace with [REDACTED] or blur
2. Note in the report: "Real user PII was accessible but has been redacted in this report"
3. Do NOT store real PII locally
4. If sensitive (health data, financial), note it clearly in severity justification

## Network Traffic Proof

For SSRF, blind injection, or anything requiring out-of-band confirmation:

**Burp Collaborator**:
```
1. Generate Burp Collaborator URL: 
   k3kx2d...burpcollaborator.net
   
2. Use in payload:
   url=http://k3kx2d...burpcollaborator.net/ssrf-test
   
3. Collaborator callback log (screenshot this):
   The collaborator server received an HTTP interaction from:
   IP: 52.86.x.x (Target's server)
   Time: 2024-01-15 14:23:11 UTC
   Request: GET /ssrf-test HTTP/1.1
   Host: k3kx2d.burpcollaborator.net
```

**interactsh** (open source alternative):
```bash
# Start interactsh client
interactsh-client -v

# Your unique URL: 
# unique-token.oast.pro

# Use in payload, then check terminal for callbacks
```

## Evidence Checklist Before Submission

- [ ] Vulnerable HTTP request captured (raw, with headers)
- [ ] Server response showing vulnerability confirmed
- [ ] Impact demonstration (what an attacker CAN DO, not just the bug)
- [ ] Reproducible steps followed by myself before submitting
- [ ] All PII redacted or test accounts used
- [ ] Session tokens replaced with descriptive placeholders
- [ ] Screenshot URL bars visible
- [ ] No real user data stored locally
- [ ] Video if multi-step attack (optional for simple bugs)
- [ ] PoC curl command included
