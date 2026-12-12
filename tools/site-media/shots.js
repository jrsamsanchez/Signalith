// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Takes the website tour pictures (site/assets/shots) and the docs pictures
// (docs/assets/first-finding) from a running Signalith with sample data.
//   node shots.js <outdir> [name ...]
// Writes <name>.png at 1440x900; encode.sh turns them into the WebP files.
'use strict';
const fs = require('fs');
const crypto = require('crypto');
const { loadPlaywright, BASE, STATE, sleep, ensureSignedIn, themeScript, goPage, recheck } = require('./common');

const OUT = process.argv[2] || 'out/shots';
const ONLY = process.argv.slice(3);
const THEME = process.env.THEME || 'dark';
fs.mkdirSync(OUT, { recursive: true });

const vis = (p, t) => p.getByText(t, { exact: true }).locator('visible=true').first();
async function openDashboard(p, title) {
  const r = await p.request.get(BASE + '/api/dashboards');
  const list = await r.json();
  const arr = Array.isArray(list) ? list : (list.dashboards || list.items || []);
  const d = arr.find((x) => (x.title || x.name) === title);
  if (!d) throw new Error('no dashboard ' + title);
  await goPage(p, 'dashboards?id=' + encodeURIComponent(d.id), 2500);
}
// addSampleUsers makes an analyst and a viewer with made-up names, so the
// Users page shows all three roles. Random passwords, never printed; a user
// that already exists is left alone.
async function addSampleUsers(p) {
  await recheck(p);
  for (const [username, name, role] of [['maria.lopez', 'Maria Lopez', 'analyst'], ['tom.reyes', 'Tom Reyes', 'viewer']]) {
    const password = crypto.randomBytes(18).toString('base64url') + 'a1!';
    const r = await p.request.post(BASE + '/api/users', { data: { username, name, email: username + '@corp.example', role, password, must_change_password: true } });
    if (!r.ok() && r.status() !== 409) throw new Error('add user ' + username + ': ' + r.status() + ' ' + (await r.text()).slice(0, 120));
  }
}
async function openFinding(p, title) {
  await goPage(p, 'findings', 1500);
  await p.locator('table tbody tr', { hasText: title }).first().click();
  await sleep(1500);
}

// name: what to show. Each one starts from a fresh page.
const SHOTS = {
  findings: (p) => openFinding(p, 'Credential dumping tool on ws-fin-07'),
  search: async (p) => {
    await goPage(p, 'search', 1200);
    const box = p.locator('#query, textarea:visible').first();
    await box.fill('datamodel=Authentication action=failure\n| top limit=10 user');
    await p.keyboard.press('Control+Enter');
    await sleep(3000);
  },
  dashboard: (p) => goPage(p, 'dashboards', 3000),
  network: (p) => openDashboard(p, 'Network'),
  vulnerabilities: (p) => openDashboard(p, 'Vulnerabilities'),
  malware: (p) => openDashboard(p, 'Malware'),
  detections: async (p) => {
    await goPage(p, 'detections', 2000);
    await p.locator('table tbody tr', { hasText: 'Brute force against' }).first().click();
    await sleep(1500);
  },
  investigation: async (p) => {
    await goPage(p, 'cases', 1500);
    await p.locator('tr.case-row', { hasText: 'Sample: phishing intrusion' }).first().click();
    await sleep(2000);
    await p.evaluate(() => document.activeElement && document.activeElement.blur());
  },
  endpoints: (p) => goPage(p, 'endpoints', 2500),
  intel: async (p) => {
    await goPage(p, 'intel', 1500);
    await p.getByRole('button', { name: /^Add feed/ }).first().click();
    await sleep(1500);
  },
  servers: (p) => goPage(p, 'servers', 2500),
  security: (p) => goPage(p, 'security', 3500),
  // Course figures (site/assets/shots, used by tools/learn).
  // The install line keeps the page's token placeholder: no token is made.
  'agent-install': async (p) => {
    await goPage(p, 'data', 2000);
    const addr = p.locator('#agent-server');
    await addr.fill(process.env.AGENT_ADDRESS || 'https://signalith:7779');
    await addr.press('Tab');
    await sleep(2500);
    await addr.evaluate((n) => n.closest('section, .card, div').scrollIntoView({ block: 'start' }));
    await p.evaluate(() => window.scrollBy(0, -80));
    await sleep(500);
  },
  'data-sources': (p) => goPage(p, 'sources', 2500),
  'search-explain': async (p) => {
    await goPage(p, 'search', 1200);
    await p.locator('#query, textarea:visible').first().fill('datamodel=Authentication action=failure\n| stats count, dc(user) as users by src\n| where count > 10\n| sort -count');
    await p.locator('#explain').click();
    await sleep(2500);
  },
  'detection-backtest': async (p) => {
    await goPage(p, 'detections', 2000);
    await p.locator('table tbody tr', { hasText: 'Brute force against' }).first().click();
    await sleep(1500);
    await p.getByRole('button', { name: /^Edit$/ }).locator('visible=true').first().click();
    await sleep(1500);
    await p.locator('button:visible', { hasText: /^\s*Backtest\s*$/ }).first().click();
    await sleep(2000);
    await p.locator('.dx-test-out').getByText(/Backtesting/).waitFor({ state: 'detached', timeout: 90000 });
    await sleep(1000);
    await p.locator('.dx-test-out:visible').last().scrollIntoViewIfNeeded();
  },
  // Not the credential dumping finding: its host and technique are course
  // lab answers.
  'finding-detail': async (p) => {
    await openFinding(p, 'Brute force against db-01 from 203.0.113.45');
    await p.getByRole('button', { name: 'Expand panel' }).first().click();
    await sleep(1200);
  },
  users: async (p) => {
    await addSampleUsers(p);
    await goPage(p, 'users', 2500);
  },
  audit: async (p) => {
    await goPage(p, 'audit', 2000);
    await p.getByText('Last 7 days', { exact: true }).locator('visible=true').first().click().catch(() => {});
    await sleep(2500);
  },
  // docs/first-finding.md
  'first-finding-findings': (p) => openFinding(p, 'Credential dumping tool on ws-fin-07'),
  'first-finding-investigation': async (p) => SHOTS.investigation(p),
};

(async () => {
  const { chromium } = require('./common').loadPlaywright();
  const b = await chromium.launch({ args: ['--hide-scrollbars', '--force-color-profile=srgb'] });
  await ensureSignedIn(b);
  const names = ONLY.length ? ONLY : Object.keys(SHOTS);
  let bad = 0;
  for (const name of names) {
    const ctx = await b.newContext({ ignoreHTTPSErrors: true, storageState: STATE, viewport: { width: 1440, height: 900 }, colorScheme: THEME });
    await ctx.addInitScript(themeScript(THEME));
    if (name === 'servers' && process.env.MOCK_CLUSTER !== '0') await require('./mock-cluster').install(ctx);
    const p = await ctx.newPage();
    p.on('pageerror', (e) => console.log(name, 'PAGEERR', e.message));
    try {
      await SHOTS[name](p);
      await p.mouse.move(1439, 899);
      await p.screenshot({ path: `${OUT}/${name}.png` });
      console.log('ok', name);
    } catch (e) { bad++; console.log('FAIL', name, e.message.split('\n')[0]); }
    await ctx.close();
  }
  await b.close();
  process.exit(bad ? 1 : 0);
})();
