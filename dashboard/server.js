/**
 * ARGUS — The All-Seeing Bug Bounty Hunter
 * Dashboard Server
 *
 * Configuration via .env file (copy .env.example → .env):
 *   PORT=3000
 *   BB_BASE_DIR=/path/to/argus-bb
 *   DISCORD_WEBHOOK=https://discord.com/api/webhooks/YOUR_WEBHOOK_HERE
 */

const express    = require('express');
const bodyParser = require('body-parser');
const cors       = require('cors');
const path       = require('path');
const fs         = require('fs-extra');
const fetch      = require('node-fetch');
const { v4: uuidv4 } = require('uuid');

// Load .env if present
try { require('dotenv').config(); } catch (_) {}

const app  = express();
const PORT = process.env.PORT || 3000;
const BASE_DIR        = process.env.BB_BASE_DIR    || path.join(__dirname, '..');
const DISCORD_WEBHOOK = process.env.DISCORD_WEBHOOK || '';

app.use(cors());
app.use(bodyParser.json({ limit: '10mb' }));
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// ── HELPERS ───────────────────────────────────────────────────────────────────

async function sendDiscord(payload) {
  if (!DISCORD_WEBHOOK) {
    console.warn('[ARGUS] DISCORD_WEBHOOK not set — skipping notification');
    return;
  }
  try {
    const r = await fetch(DISCORD_WEBHOOK, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (!r.ok) console.error('[ARGUS] Discord error:', r.status);
  } catch (err) {
    console.error('[ARGUS] Discord send failed:', err.message);
  }
}

function slugify(str) {
  return str.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');
}

function getPrograms() {
  const dir = path.join(BASE_DIR, 'programs');
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir)
    .filter(f => f !== 'template' && fs.statSync(path.join(dir, f)).isDirectory())
    .map(d => {
      const mp = path.join(dir, d, 'meta.json');
      return fs.existsSync(mp)
        ? { slug: d, ...JSON.parse(fs.readFileSync(mp, 'utf8')) }
        : { slug: d, name: d, platform: 'unknown', status: 'active' };
    });
}

function extractFindings(memory) {
  const findings = [];
  const lines    = memory.split('\n');
  let inTable    = false;
  for (const line of lines) {
    if (line.includes('Findings Log')) { inTable = true; continue; }
    if (inTable && line.startsWith('|') && !line.includes('---') && !line.includes('Date')) {
      const cols = line.split('|').map(c => c.trim()).filter(Boolean);
      if (cols.length >= 4 && cols[0]) {
        findings.push({ date: cols[0], endpoint: cols[1], type: cols[2], severity: cols[3], status: cols[4], payout: cols[5] });
      }
    }
    if (inTable && !line.startsWith('|') && line.trim()) break;
  }
  return findings;
}

// ── API: PROGRAMS ─────────────────────────────────────────────────────────────

app.get('/api/programs', (_req, res) => res.json(getPrograms()));

app.get('/api/programs/:slug', (req, res) => {
  const dir = path.join(BASE_DIR, 'programs', req.params.slug);
  if (!fs.existsSync(dir)) return res.status(404).json({ error: 'Not found' });
  const meta   = fs.existsSync(path.join(dir, 'meta.json'))   ? JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8')) : {};
  const memory = fs.existsSync(path.join(dir, 'memory.md'))   ? fs.readFileSync(path.join(dir, 'memory.md'), 'utf8')           : '';
  const scope  = fs.existsSync(path.join(dir, 'scope.md'))    ? fs.readFileSync(path.join(dir, 'scope.md'), 'utf8')            : '';
  res.json({ slug: req.params.slug, ...meta, memory, scope, findings: extractFindings(memory) });
});

app.post('/api/programs', async (req, res) => {
  const { name, url, platform, bountyMin, bountyMax, inScope, outOfScope, testAccounts, techStack, notes } = req.body;
  if (!name || !url) return res.status(400).json({ error: 'name and url are required' });

  const slug       = slugify(name);
  const programDir = path.join(BASE_DIR, 'programs', slug);
  if (fs.existsSync(programDir)) return res.status(409).json({ error: 'Program already exists', slug });

  fs.mkdirSync(programDir, { recursive: true });

  let hostname = url;
  try { hostname = new URL(url).hostname; } catch (_) {}

  // meta.json
  const meta = { name, url, platform: platform || 'hackerone', bountyRange: `$${bountyMin || 0} - $${bountyMax || 'unknown'}`, status: 'active', createdAt: new Date().toISOString(), techStack: techStack || '', id: uuidv4() };
  fs.writeFileSync(path.join(programDir, 'meta.json'), JSON.stringify(meta, null, 2));

  // scope.md
  fs.writeFileSync(path.join(programDir, 'scope.md'), [
    `# Scope: ${name}`, '', `## Program URL`, url, '',
    '## In Scope',
    ...(inScope || '').split('\n').filter(Boolean).map(s => '- ' + s.trim()),
    '', '## Out of Scope',
    ...(outOfScope || '').split('\n').filter(Boolean).map(s => '- ' + s.trim()),
    '', '## Reward Structure',
    '| Severity | Range |', '|----------|-------|',
    `| Critical | $${bountyMax || '?'} |`,
    `| High     | $${Math.round((parseFloat(bountyMax) || 1000) * 0.5)} |`,
    `| Medium   | $${Math.round((parseFloat(bountyMax) || 1000) * 0.2)} |`,
    `| Low      | $${bountyMin || 100} |`,
    '', '## Tech Stack', techStack || 'Unknown - discover during recon',
    '', '## Test Accounts', testAccounts || 'None provided',
    '', '## Notes', notes || 'None'
  ].join('\n'));

  // claude.md
  fs.writeFileSync(path.join(programDir, 'claude.md'), [
    `# Program: ${name} - Claude Instructions`, '',
    '## Authorization',
    'This is an authorised bug bounty engagement. The program explicitly invites security researchers.', '',
    '## Target',
    `- Main URL: ${url}`,
    `- Platform: ${platform || 'HackerOne'}`,
    `- Reward Range: $${bountyMin || 0} - $${bountyMax || 'unknown'}`, '',
    '## Tech Stack', techStack || 'Unknown - check JS files and HTTP headers during recon', '',
    '## Session Workflow',
    `1. Read memory.md for previous findings`,
    `2. Read scope.md for what is in/out of scope`,
    `3. Run recon if not done: bash tools/recon.sh ${hostname} output/${slug}`,
    `4. Load skill: /bb-methodology or /apex-hunter`,
    `5. Document ALL findings in memory.md`,
    `6. Notify Discord: bash tools/notify.sh "${slug}" "TITLE" "SEVERITY" "DESCRIPTION"`
  ].join('\n'));

  // memory.md
  fs.writeFileSync(path.join(programDir, 'memory.md'), [
    `# Program Memory: ${name}`, '',
    '## Status: Active - Not started', '',
    '## Quick Stats',
    '| Metric | Count |', '|--------|-------|',
    '| Subdomains found | 0 |', '| Alive hosts | 0 |',
    '| Bugs submitted | 0 |', '| Total earned | $0 |', '',
    '## Subdomain Map',
    '| Subdomain | IP | Tech | Notes |', '|-----------|-----|------|-------|',
    '| (run recon first) | | | |', '',
    '## Findings Log',
    '| Date | Endpoint | Vuln Type | Severity | Status | Payout |',
    '|------|----------|-----------|----------|--------|--------|',
    '| | | | | | |', '',
    '## Endpoints Tested (No Bugs Found)',
    '(Document what you tested so you do not repeat)', '',
    '## Session Log',
    '| Date | What Was Tested | Result |', '|------|-----------------|--------|',
    `| ${new Date().toISOString().split('T')[0]} | Program created | Recon not started |`, '',
    '## Notes for Next Session',
    `- Start with: bash tools/recon.sh ${hostname}`,
    '- Focus: Full recon first, then /bb-methodology'
  ].join('\n'));

  // reports.md
  fs.writeFileSync(path.join(programDir, 'reports.md'), [
    `# Bug Reports: ${name}`, '',
    '---', '', '## [DRAFT] Bug #1', '',
    '**Severity**: Critical / High / Medium / Low',
    '**Status**: Draft', '',
    '### Title', '[SEVERITY] [VULN_TYPE] in [ENDPOINT] allows [WHO] to [IMPACT]', '',
    '### Steps to Reproduce', '1.', '2.', '3.', '',
    '### Request', '```', `POST /api/endpoint HTTP/1.1`, `Host: ${hostname}`, '```', '',
    '### Impact', '(What can the attacker do?)', '',
    '### Payout', 'Expected: $', 'Actual: $'
  ].join('\n'));

  await sendDiscord({ embeds: [{ title: 'ARGUS — New Program Added', color: 0x00ff88, fields: [
    { name: 'Program', value: name, inline: true },
    { name: 'Platform', value: platform || 'HackerOne', inline: true },
    { name: 'Target', value: url, inline: false },
    { name: 'Bounty Range', value: `$${bountyMin || 0} - $${bountyMax || 'unknown'}`, inline: true },
    { name: 'Start Hunting', value: `bash tools/recon.sh ${hostname}`, inline: false }
  ], timestamp: new Date().toISOString() }] });

  res.json({ success: true, slug, files: ['scope.md', 'claude.md', 'memory.md', 'reports.md'] });
});

app.delete('/api/programs/:slug', (req, res) => {
  const dir = path.join(BASE_DIR, 'programs', req.params.slug);
  if (!fs.existsSync(dir)) return res.status(404).json({ error: 'Not found' });
  fs.removeSync(dir);
  res.json({ success: true });
});

// ── API: FINDINGS ─────────────────────────────────────────────────────────────

app.post('/api/findings', async (req, res) => {
  const { programSlug, title, severity, description, endpoint, steps, impact } = req.body;
  if (!programSlug || !title) return res.status(400).json({ error: 'programSlug and title required' });

  const metaPath = path.join(BASE_DIR, 'programs', programSlug, 'meta.json');
  const meta     = fs.existsSync(metaPath) ? JSON.parse(fs.readFileSync(metaPath, 'utf8')) : { name: programSlug };

  const sevColors = { critical: 0xff0000, high: 0xff6600, medium: 0xffaa00, low: 0x00aaff, info: 0x888888 };
  const sevEmoji  = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW', info: 'INFO' };
  const sev       = (severity || 'medium').toLowerCase();

  // Append to reports.md
  const rp = path.join(BASE_DIR, 'programs', programSlug, 'reports.md');
  if (fs.existsSync(rp)) {
    fs.appendFileSync(rp, [
      '', '---', '',
      `## [${(severity||'Medium').toUpperCase()}] ${title}`,
      '', `**Severity**: ${severity || 'Medium'}`,
      `**Endpoint**: ${endpoint || 'N/A'}`,
      `**Found**: ${new Date().toISOString().split('T')[0]}`,
      '', '### Description', description || '',
      '', '### Steps to Reproduce', steps || '',
      '', '### Impact', impact || '', ''
    ].join('\n'));
  }

  // Update memory.md findings table
  const mp = path.join(BASE_DIR, 'programs', programSlug, 'memory.md');
  if (fs.existsSync(mp)) {
    let m = fs.readFileSync(mp, 'utf8');
    const row = `| ${new Date().toISOString().split('T')[0]} | ${endpoint || 'N/A'} | ${title} | ${severity || 'Medium'} | Submitted | $TBD |`;
    m = m.replace('| | | | | | |', row + '\n| | | | | | |');
    fs.writeFileSync(mp, m);
  }

  await sendDiscord({ embeds: [{ title: `[${sevEmoji[sev] || 'FINDING'}] ${title}`, color: sevColors[sev] || 0xffaa00, fields: [
    { name: 'Program',     value: meta.name || programSlug,            inline: true  },
    { name: 'Severity',    value: severity || 'Medium',                inline: true  },
    { name: 'Endpoint',    value: endpoint || 'N/A',                   inline: false },
    { name: 'Description', value: (description || '').substring(0, 500) || 'N/A', inline: false },
    { name: 'Impact',      value: (impact     || '').substring(0, 300) || 'N/A', inline: false }
  ], footer: { text: 'ARGUS Bug Bounty Hunter' }, timestamp: new Date().toISOString() }] });

  res.json({ success: true });
});

app.get('/api/programs/:slug/findings', (req, res) => {
  const mp = path.join(BASE_DIR, 'programs', req.params.slug, 'memory.md');
  if (!fs.existsSync(mp)) return res.json([]);
  res.json(extractFindings(fs.readFileSync(mp, 'utf8')));
});

// ── API: UTILS ────────────────────────────────────────────────────────────────

app.post('/api/test-discord', async (_req, res) => {
  if (!DISCORD_WEBHOOK) return res.status(400).json({ error: 'DISCORD_WEBHOOK not configured in .env' });
  await sendDiscord({ embeds: [{ title: 'ARGUS Connected', color: 0x00ff00, description: 'Your Discord webhook is working. Finding alerts will appear here.', timestamp: new Date().toISOString() }] });
  res.json({ success: true });
});

app.get('/api/config', (_req, res) => {
  res.json({ discordConfigured: !!DISCORD_WEBHOOK, baseDir: BASE_DIR, programs: getPrograms().length });
});

// ── START ─────────────────────────────────────────────────────────────────────

app.listen(PORT, '0.0.0.0', () => {
  console.log('\n  ARGUS — All-Seeing Bug Bounty Hunter');
  console.log(`  Dashboard:  http://0.0.0.0:${PORT}`);
  console.log(`  Base dir:   ${BASE_DIR}`);
  console.log(`  Discord:    ${DISCORD_WEBHOOK ? 'configured' : 'NOT SET — add to .env'}\n`);
});
