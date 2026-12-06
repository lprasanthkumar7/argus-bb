# ARGUS — The All-Seeing Bug Bounty Hunter

> *In Greek mythology, Argus Panoptes (the All-Seeing) had 100 eyes and never slept.  
> Neither does your bug bounty operation.*

**ARGUS** is an AI-powered bug bounty hunting system built on Claude Code agents. It blends a web dashboard for program management, Claude skill playbooks, and Discord alerts — so you never miss a finding.

---

## Features

- **Web Dashboard** — Add programs via browser UI; auto-creates all folder structure
- **Claude Agent Skills** — `/bb-methodology`, `/apex-hunter`, `/idor-ato-hunter`, `/blf-hunter-agent`
- **Discord Notifications** — Every finding pings your webhook with severity color coding
- **40+ Tools** — subfinder, httpx, nuclei, ffuf, dalfox, katana, gf, trufflehog, and more
- **Program Memory** — Claude remembers what it tested so you never repeat work
- **GCP Deploy Script** — One command deploys the dashboard to your cloud VM

---

## Quick Start

### 1. Clone the repo
```bash
git clone https://github.com/lprasanthkumar7/argus-bb.git
cd argus-bb
```

### 2. Configure secrets
```bash
cp .env.example .env
nano .env
# Set DISCORD_WEBHOOK=https://discord.com/api/webhooks/YOUR_WEBHOOK
```

### 3. Install tools
```bash
bash tools/install.sh
```

### 4. Start the dashboard
```bash
cd dashboard
npm install
npm start
# Open http://localhost:3000
```

### 5. Add a program
- Open the dashboard → **+ Add Program**
- Fill in name, URL, scope, tech stack, test accounts
- Click **Create** — ARGUS creates the full folder structure

### 6. Start hunting
```bash
# Run recon
bash tools/recon.sh example.com

# Launch Claude Code agent
claude
> /bb-methodology
```

---

## Folder Structure

```
argus-bb/
├── .env.example          ← Copy to .env, fill in webhook
├── .gitignore
├── CLAUDE.md             ← Master routing brain for agents
├── dashboard/
│   ├── server.js         ← Node.js backend
│   ├── public/
│   │   └── index.html    ← Dark-theme web UI
│   ├── package.json
│   └── deploy-gcp.sh     ← One-command GCP deployment
├── programs/
│   ├── template/         ← Base files for new programs
│   └── <program-slug>/   ← Auto-created per program
│       ├── claude.md     ← Program-specific agent instructions
│       ├── memory.md     ← Persistent finding log
│       ├── scope.md      ← Scope, rewards, tech stack
│       └── reports.md    ← Bug report drafts
├── skills/               ← Markdown playbooks
│   ├── recon.md
│   ├── auth-bypass.md
│   ├── sqli.md
│   ├── rce.md
│   ├── xxe.md
│   ├── js-analysis.md
│   └── api-testing.md
├── tools/
│   ├── install.sh        ← Installs 40+ tools
│   ├── recon.sh          ← Full recon pipeline
│   ├── hunt.sh           ← Hunting launcher
│   ├── notify.sh         ← Discord notifier
│   └── update-skill.sh   ← Skill updater
└── reports/
    └── template/
        └── bug-report.md
```

---

## Discord Notifications

Every finding sends a color-coded embed:

| Severity | Color |
|----------|-------|
| Critical | 🔴 Red |
| High | 🟠 Orange-Red |
| Medium | 🟡 Orange |
| Low | 🔵 Blue |
| Info | ⚫ Grey |

From CLI:
```bash
bash tools/notify.sh web-com "SQL Injection in login" high "POST /api/login is vulnerable" "/api/login"
```

---

## GCP Deployment

```bash
# Authenticate gcloud
gcloud auth login
gcloud config set project YOUR_PROJECT_ID

# Deploy (creates VM + deploys + starts with PM2)
bash dashboard/deploy-gcp.sh --instance=argus-vm --zone=us-central1-a --create

# SSH in and set your secrets
gcloud compute ssh argus-vm --zone=us-central1-a
nano ~/argus/.env
pm2 restart argus-dashboard
```

---

## Claude Agent Slash Commands

| Command | What it does |
|---------|-------------|
| `/bb-methodology` | Full Archangel-inspired methodology |
| `/apex-hunter` | Advanced exploitation chains |
| `/idor-ato-hunter` | IDOR + account takeover focused |
| `/blf-hunter-agent` | Business logic flaw hunting |

---

## Tools Installed

subfinder, httpx, nuclei, ffuf, gobuster, dirsearch, katana, waybackurls, gf, dalfox, sqlmap, kiterunner, interactsh-client, trufflehog, linkfinder, getjs, gospider, hakrawler, amass, assetfinder, findomain, shuffledns, puredns, dnsx, naabu, masscan, feroxbuster, arjun, paramspider, corsy, corstest, xxestrike, sstimap, smuggler, h2csmuggler, nomore403, bypass-403, autowasp, and more.

---

## Inspiration

Built on the **Archangel $40,000+ live hacking methodology** — prioritizing high-impact, out-of-the-box bugs over automated scanner noise.

---

*ARGUS never sleeps. Neither should your findings.*
