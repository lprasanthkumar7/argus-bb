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
bash tools/recon.sh example.com
claude
> /bb-methodology
```

---

## GCP Deployment

```bash
gcloud auth login
gcloud config set project YOUR_PROJECT_ID
bash dashboard/deploy-gcp.sh --instance=argus-vm --zone=us-central1-a --create
# SSH in and set your DISCORD_WEBHOOK in ~/argus/.env
```

---

## Discord Notifications

| Severity | Color |
|----------|-------|
| Critical | 🔴 Red |
| High | 🟠 Orange |
| Medium | 🟡 Yellow |
| Low | 🔵 Blue |

```bash
bash tools/notify.sh web-com "SQLi in login" high "POST /api/login vulnerable" "/api/login"
```

---

## Claude Slash Commands

| Command | What it does |
|---------|-------------|
| `/bb-methodology` | Full Archangel-inspired methodology |
| `/apex-hunter` | Advanced exploitation chains |
| `/idor-ato-hunter` | IDOR + account takeover |
| `/blf-hunter-agent` | Business logic flaw hunting |

---

*ARGUS never sleeps. Neither should your findings.*
