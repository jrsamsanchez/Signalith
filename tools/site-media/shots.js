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
// ANSWERS=<file>, one value per line: warns when a picture's page shows any
// of them (the course's lab answers must not be readable in its pictures).
const ANSWERS = process.env.ANSWERS ? fs.readFileSync(process.env.ANSWERS, 'utf8').split('\n').map((x) => x.trim().toLowerCase()).filter(Boolean) : [];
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
// The course pictures may not show any graded lab answer, so they use the
// brute force finding on db-01 and a case made from it here.
const COURSE_FINDING = 'Brute force against db-01 from 203.0.113.45';
const COURSE_CASE = 'Brute force on db-01';
async function apiJSON(p, method, url, data) {
  const r = await p.request.fetch(BASE + url, { method, data });
  if (!r.ok()) throw new Error(method + ' ' + url + ': ' + r.status() + ' ' + (await r.text()).slice(0, 120));
  return r.json();
}
async function courseCase(p) {
  const list = await apiJSON(p, 'GET', '/api/cases?' + new URLSearchParams({ q: COURSE_CASE }));
  const arr = Array.isArray(list) ? list : (list.cases || list.items || []);
  const have = arr.find((c) => c.title === COURSE_CASE);
  if (have) return have.id;
  const fl = await apiJSON(p, 'GET', '/api/findings?' + new URLSearchParams({ q: COURSE_FINDING, earliest: '-30d' }));
  const finding = (Array.isArray(fl) ? fl : (fl.findings || fl.items || [])).find((x) => x.title === COURSE_FINDING);
  if (!finding) throw new Error('no finding ' + COURSE_FINDING);
  const made = await apiJSON(p, 'POST', '/api/cases', { title: COURSE_CASE, severity: 'medium' });
  const id = (made.case || made).id;
  const path = '/api/cases/' + encodeURIComponent(id);
  await apiJSON(p, 'POST', path + '/findings', { ids: [finding.id] });
  const ev = await apiJSON(p, 'POST', '/api/search', { query: 'datamodel=Authentication action=failure src=203.0.113.45 dest=db-01 | head 1', earliest: '-30d' });
  if ((ev.rows || []).length) await apiJSON(p, 'POST', path + '/entries', { kind: 'event', event: ev.rows[0] });
  await apiJSON(p, 'POST', path + '/entries', { kind: 'note', text: 'Many failed sign-ins on db-01 from one outside address in a few minutes. Checking whether any sign-in succeeded; blocking the address at the firewall.' });
  await apiJSON(p, 'POST', path + '/tasks', { titles: ['Check for a successful sign-in from 203.0.113.45', 'Block 203.0.113.45 at the firewall'] });
  return id;
}
async function openFinding(p, title) {
  await goPage(p, 'findings', 1500);
  await p.locator('table tbody tr', { hasText: title }).first().click();
  await sleep(1500);
}

// visibleText returns the text drawn inside the window: text nodes whose box
// is on screen and not hidden, and the values of fields.
function visibleText() {
  const W = innerWidth; const H = innerHeight; const out = [];
  const onScreen = (r) => r.width > 0 && r.height > 0 && r.right > 0 && r.bottom > 0 && r.left < W && r.top < H;
  const shown = (e) => { for (; e; e = e.parentElement) { const st = getComputedStyle(e); if (st.visibility === 'hidden' || st.opacity === '0') return false; } return true; };
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    if (!n.data.trim()) continue;
    const r = document.createRange(); r.selectNodeContents(n);
    if ([...r.getClientRects()].some(onScreen) && shown(n.parentElement)) out.push(n.data);
  }
  for (const f of document.querySelectorAll('input, textarea')) if (f.value && onScreen(f.getBoundingClientRect()) && shown(f)) out.push(f.value);
  return out.join('\n');
}

// name: what to show. Each one starts from a fresh page.
const SHOTS = {
  findings: (p) => openFinding(p, 'Credential dumping tool on ws-fin-07'),
  search: async (p) => {
    await goPage(p, 'search', 1200);
    const box = p.locator('#query, textarea:visible').first();
    await box.fill('datamodel=Endpoint\n| top limit=10 process_name');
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
  'findings-course': async (p) => {
    await goPage(p, 'findings', 1500);
    await p.getByRole('button', { name: '30d', exact: true }).first().click().catch(() => {});
    await p.getByPlaceholder(/Search title, host, user/).fill('Brute force');
    await sleep(1500);
    await p.locator('table tbody tr', { hasText: COURSE_FINDING }).first().click();
    await sleep(1500);
  },
  'investigation-course': async (p) => {
    await courseCase(p);
    await goPage(p, 'cases', 1500);
    await p.locator('tr.case-row', { hasText: COURSE_CASE }).first().click();
    await sleep(2000);
    await p.evaluate(() => document.activeElement && document.activeElement.blur());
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
      if (ANSWERS.length) {
        const seen = (await p.evaluate(visibleText)).toLowerCase();
        const hits = ANSWERS.filter((a) => seen.includes(a));
        if (hits.length) console.log('WARN', name, 'shows', hits.join(', '));
      }
      console.log('ok', name);
    } catch (e) { bad++; console.log('FAIL', name, e.message.split('\n')[0]); }
    await ctx.close();
  }
  await b.close();
  process.exit(bad ? 1 : 0);
})();
