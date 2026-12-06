# [Program Name] — Scope

## In Scope

### Domains / Assets
```
*.example.com
api.example.com
admin.example.com
```

### IP Ranges
```
1.2.3.0/24
```

### Mobile Apps
```
iOS: com.example.app (App Store ID: XXXXXXXX)
Android: com.example.app (Play Store URL)
```

### APIs
```
https://api.example.com/v1
https://api.example.com/v2
```

## Out of Scope

### Domains
```
partner.example.com
legacy.example.com
```

### Vuln Classes OOS
- DoS / DDoS
- Social engineering
- Physical attacks
- Self-XSS without escalation path
- CSRF on logout
- Missing security headers (without direct impact)
- SPF/DKIM/DMARC without direct impact
- Rate limiting on non-sensitive endpoints
- Username enumeration (without valid attack chain)

## Program-Specific Notes

- **Platform**: [HackerOne / Bugcrowd / Intigriti / Private]
- **Program URL**: https://hackerone.com/[program]
- **Payout Range**: $[min] – $[max]
- **Response SLA**: [X] days

## Special Rules

- Testing window: [24/7 or specific hours]
- Safe testing email: security@example.com (use for email-based findings)
- Test account request: securitytest@example.com
- Do not access production user data beyond PoC
- Delete created test accounts/data after testing
