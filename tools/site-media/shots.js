// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Takes the website tour pictures (site/assets/shots) and the docs pictures
// (docs/assets/first-finding) from a running Signalith with sample data.
//   node shots.js <outdir> [name ...]
// Writes <name>.png at 1440x900; encode.sh turns them into the WebP files.
'use strict';
const fs = require('fs');
const { loadPlaywright, BASE, STATE, sleep, ensureSignedIn, themeScript, goPage } = require('./common');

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
