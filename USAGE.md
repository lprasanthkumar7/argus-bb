# ARGUS Usage Guide

## Starting a Hunting Session

### New Engagement

```bash
# 1. Create program directory
mkdir -p programmes/[program-name]

# 2. Copy and fill templates
cp programmes/template/scope.md programmes/[program-name]/scope.md
cp programmes/template/memory.md programmes/[program-name]/memory.md
cp programmes/template/claude.md programmes/[program-name]/claude.md

# 3. Open Claude Code
claude

# 4. Load scope
/scope programmes/[program-name]/scope.md

# 5. Start recon
/recon target.com

# 6. Begin hunting
/hunt login-functionality
/hunt file-upload
/hunt api-endpoint
```

### Resuming an Engagement

```bash
claude
/pickup programmes/[program-name]/memory.md
```

## Slash Commands

| Command | Usage | Example |
|---------|-------|---------|
| `/hunt` | Focused vuln testing | `/hunt file-upload` |
| `/recon` | Full recon pipeline | `/recon api.target.com` |
| `/scope` | Load scope definition | `/scope programmes/acme/scope.md` |
| `/report` | Generate report | `/report IDOR in /api/users` |
| `/chain` | Build vuln chains | `/chain open-redirect to ATO` |
| `/triage` | Validate a finding | `/triage SSRF at /api/fetch` |
| `/intel` | Target intelligence | `/intel target.com` |
| `/surface` | Map attack surface | `/surface api.target.com` |
| `/memory` | Save session state | `/memory save` |
| `/pickup` | Resume session | `/pickup programmes/acme/memory.md` |

## Skills

Skills are automatically loaded when you use a slash command. You can also load them manually:

```
Load the XSS hunting skill
Load the SSRF hunting skill
Load the enterprise m365-entra skill
```

Or tell Claude what you're testing:

```
I'm testing the file upload functionality on this endpoint. What should I check?
I found a parameter that might be reflected — help me test for XSS.
This endpoint makes HTTP requests based on user input — guide me through SSRF testing.
```

## Engine CLI

```bash
# List all slash commands
python3 -m engine.agent list-commands

# List all skills
python3 -m engine.agent list-skills

# Dispatch a command
python3 -m engine.agent dispatch /hunt "file-upload"

# Validate scope
python3 -c "
from engine.scope import ScopeValidator
v = ScopeValidator(['*.target.com', '10.0.0.0/8'])
print(v.is_in_scope('api.target.com'))
print(v.is_in_scope('evil.com'))
"

# Manage findings
python3 -c "
from engine.state import StateManager
sm = StateManager('programmes/acme/state.json')
state = sm.load()
print(sm.pickup_briefing(state))
"

# Verify a finding
python3 -c "
from engine.verifier import FindingVerifier
from engine.state import Finding
f = Finding(
    title='IDOR in /api/users/{id}',
    type='idor',
    severity='high',
    endpoint='GET /api/users/123',
    description='Can access other users data by changing user ID',
    reproduction_steps=['Step 1', 'Step 2'],
    poc='curl https://target.com/api/users/456',
    impact='PII exposure of all users'
)
v = FindingVerifier()
result = v.verify(f)
print(f'Score: {result.score}/100')
print(f'Valid: {result.is_valid}')
print(f'Issues: {result.issues}')
"
```

## Recon Scripts

```bash
# Full automated recon
./scripts/recon.sh target.com

# Secret scanning on a directory
./scripts/secret-scan.sh /path/to/js/files target.com

# Check subdomain takeover
subjack -w subdomains.txt -t 100 -timeout 30 -ssl -v
```

## Common Workflows

### Web App Testing

```
1. /scope → load scope
2. /recon target.com → enumerate assets, URLs
3. /surface api.target.com → map attack surface
4. /intel target.com → gather company intel
5. /hunt auth → test authentication
6. /hunt api-endpoint → test API endpoints
7. /triage [finding] → validate before reporting
8. /report → generate report
```

### API-First Testing

```
1. /surface api.target.com → enumerate endpoints
2. /hunt api-endpoint → test endpoints
3. /hunt graphql → if GraphQL present
4. /hunt jwt → if JWT auth
5. /chain → look for chains
```

### Enterprise Engagement

```
1. /intel company.com → map attack surface
2. Load enterprise skills for detected tech (M365, Okta, etc.)
3. /hunt oauth → test SSO
4. Test for known enterprise CVEs (vCenter, VPN)
```

## Writing Reports

```bash
# Copy template
cp reports/template/finding.md reports/[report-name].md

# Or use the command
/report [description of the finding]
```

## File Structure

```
argus-bb/
├── skills/              # Load these when hunting
│   ├── hunt/            # 24 vuln-class skills
│   ├── recon/           # 6 recon skills
│   ├── methodology/     # 2 methodology skills
│   ├── reporting/       # 6 reporting skills
│   └── enterprise/      # 8 enterprise skills
├── commands/            # 10 slash command files
├── engine/              # Python hunting engine
├── scripts/             # Shell automation scripts
├── wordlists/           # Attack wordlists
├── programmes/            # Your engagement data (gitignored)
│   └── template/        # Copy this for each engagement
└── reports/             # Your reports (gitignored)
    └── template/        # Finding template
```
