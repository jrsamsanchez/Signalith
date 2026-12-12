// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// One scene per feature tile on signalith.io (data-clip in site/index.html).
// Each runs 15-20 seconds against the sample data. Scenes use page names,
// button labels and finding titles, which the 1.0 look kept; only go()
// knows where the menu is (common.js navTargets).
'use strict';
const row = (p, text) => p.locator('table tbody tr', { hasText: text }).first();
const btn = (p, name) => p.getByRole('button', { name }).locator('visible=true').first();
const FINDING = 'Credential dumping tool on ws-fin-07';

module.exports = {
  search: {
    start: 'dashboards',
    async run({ p, click, type, go, at, sleep }) {
      await go('search');
      const box = p.locator('#query');
      await click(box, { after: 200 });
      await p.keyboard.press('Control+A'); await p.keyboard.press('Delete');
      await type(box, 'datamodel=Authentication action=failure', 35);
      await p.keyboard.press('Enter');
      await type(box, '| top limit=10 user', 45);
      await sleep(400);
      await click(btn(p, /^Search$/), { after: 2200 });
      await at(700, 640, 1600);
      await click(p.getByRole('tab', { name: /Visualize/ }).first(), { after: 2400 });
    },
  },
  detections: {
    start: 'dashboards',
    async run({ p, click, move, go, at, sleep }) {
      await go('detections');
      await move(p.getByText('SigmaHQ community rules').first(), { pause: 1200 });
      await click(row(p, 'Brute force against'), { after: 1800 });
      await at(1200, 600, 1500);
      await click(btn(p, /Browse rules/), { after: 2200 });
      await at(800, 500, 1800);
    },
  },
  findings: {
    start: 'dashboards',
    async run({ p, click, go, at, sleep }) {
      await go('findings');
      await at(700, 400, 800);
      await click(row(p, FINDING), { after: 1800 });
      await click(p.getByRole('tab', { name: /Evidence/ }).first(), { after: 2200 });
      await at(1200, 700, 1500);
    },
  },
  storyline: {
    start: 'findings',
    async run({ p, click, wheel, at, sleep }) {
      await click(row(p, FINDING), { after: 1500 });
      await click(btn(p, /^Attack storyline$/), { after: 2200 });
      await at(700, 330, 900); await at(1150, 330, 1100);
      await at(800, 600, 200, 20);
      await wheel(520, 16); await sleep(1600);
      await at(1180, 420, 2000);
    },
  },
  investigate: {
    start: 'findings',
    async run({ p, click, move, at, sleep }) {
      await click(row(p, FINDING), { after: 1500 });
      await click(btn(p, /Investigate with AI/), { after: 1800 });
      await at(760, 450, 1500);
      await move(p.getByText(/What is sent|Preview/i).locator('visible=true').first(), { pause: 2500 });
    },
  },
  mcp: {
    start: 'dashboards',
    async run({ p, click, type, go, at, sleep }) {
      await go('apitokens');
      await click(btn(p, /New (API )?token/), { after: 900 });
      const name = p.locator('input:visible').first();
      await click(name, { after: 200 });
      await type(name, 'Claude Desktop', 50);
      await sleep(600);
      await at(760, 560, 2200);
    },
  },
  response: {
    start: 'findings',
    async run({ p, click, type, at, sleep }) {
      await click(row(p, 'Brute force against'), { after: 1500 });
      await click(btn(p, /^Respond$/), { after: 1200 });
      await click(p.getByText(/Block IP/).locator('visible=true').first(), { after: 900 });
      const reason = p.locator('textarea:visible').last();
      await click(reason, { after: 200 });
      await type(reason, 'Brute force from this address', 40);
      await at(760, 600, 2000);
    },
  },
  servers: {
    start: 'dashboards', mockCluster: true,
    async run({ p, click, go, at, sleep }) {
      await go('servers', 1800);
      await at(700, 420, 1200);
      await click(btn(p, /Add a server/), { after: 1500 });
      await at(760, 420, 1500); await at(760, 620, 2000);
    },
  },
  agent: {
    start: 'data', from: [900, 420],
    async run({ p, click, move, wheel, at, sleep }) {
      await click(p.locator('.agent-os__text').first(), { after: 900 });
      await at(800, 620, 200, 20);
      await wheel(1100, 24); await sleep(900);
      await move(p.getByText('Nothing to edit later').first(), { pause: 1400 });
      await click(p.getByRole('button', { name: 'Windows', exact: true }).last(), { after: 900 });
      await click(p.getByText('Also install Sysmon').first(), { after: 1300 });
      await click(p.getByRole('button', { name: 'macOS', exact: true }).last(), { after: 1500 });
      await click(p.getByRole('button', { name: 'Linux', exact: true }).last(), { after: 600 });
      await at(700, 560, 1800);
    },
  },
  network: {
    start: 'dashboards',
    async run({ p, click, go, wheel, at, sleep }) {
      await go('data');
      await click(btn(p, /Choose a different source/), { after: 1200 });
      await click(p.locator('label, button, [role=radio]').filter({ hasText: /^\s*Network sensor\s*Zeek/ }).locator('visible=true').first(), { after: 1800 });
      await at(800, 600, 200, 20);
      await wheel(500, 16); await sleep(2200);
      await at(900, 400, 1500);
    },
  },
  vulns: {
    start: 'dashboards',
    async run({ p, click, go, at, sleep }) {
      await go('vulns', 1800);
      await at(700, 450, 900);
      await click(row(p, 'web-01'), { after: 2200 });
      await at(1100, 600, 2200);
    },
  },
  endpoints: {
    start: 'dashboards',
    async run({ p, click, go, at, sleep }) {
      await go('endpoints', 1800);
      await click(p.locator('tr.ep-row', { hasText: 'jump-01' }).first(), { after: 2000 });
      await at(1000, 500, 1200); await at(1000, 700, 1800);
    },
  },
  malware: {
    start: 'dashboards',
    async run({ p, click, go, wheel, at, sleep }) {
      await go('dashboards', 1200);
      await click(p.locator('summary, button').filter({ hasText: /Switch dashboard/ }).locator('visible=true').first(), { after: 900 });
      await click(p.locator('button, a, [role=option], [role=menuitem]').filter({ hasText: /^Malware/ }).locator('visible=true').first(), { after: 2200 });
      await at(800, 600, 200, 20);
      await wheel(600, 18); await sleep(2000);
      await at(900, 450, 1500);
    },
  },
  intel: {
    start: 'dashboards',
    async run({ p, click, go, at, sleep }) {
      await go('intel', 1500);
      await at(700, 500, 900);
      await click(btn(p, /^Add feed/), { after: 1600 });
      await at(760, 450, 1200); await at(760, 600, 1800);
    },
  },
  cases: {
    start: 'dashboards',
    async run({ p, click, type, go, at, sleep }) {
      await go('cases', 1300);
      await click(p.locator('tr.case-row').first(), { after: 1800 });
      const note = p.locator('textarea:visible').first();
      await click(note, { after: 200 });
      await type(note, 'Reset alice.nguyen\'s password; ws-fin-07 isolated.', 40);
      await sleep(500);
      await click(btn(p, /^Add note/), { after: 2200 });
    },
  },
  notebooks: {
    start: 'dashboards',
    async run({ p, move, click, wheel, go, vis, at, sleep }) {
      await go('notebooks', 1300);
      await move(vis('Password spraying and brute force'), { pause: 500 });
      await click(vis('Command-and-control beaconing'), { after: 1500 });
      await click(btn(p, 'Run all'), { after: 1800 });
      await at(800, 600, 200, 20);
      await wheel(560, 18); await sleep(1700);
      await wheel(520, 18); await sleep(1800);
    },
  },
  dashboards: {
    start: 'dashboards',
    async run({ p, click, wheel, at, sleep }) {
      await at(700, 400, 1200);
      await click(btn(p, /^30d$/), { after: 1800 });
      await click(p.locator('summary, button').filter({ hasText: /Switch dashboard/ }).locator('visible=true').first(), { after: 900 });
      await click(p.locator('button, a, [role=option], [role=menuitem]').filter({ hasText: /^Network/ }).locator('visible=true').first(), { after: 2200 });
      await at(800, 600, 200, 20);
      await wheel(500, 16); await sleep(2000);
    },
  },
  data: {
    start: 'dashboards',
    async run({ p, click, go, wheel, at, sleep }) {
      await go('data', 1300);
      await click(btn(p, /Choose a different source/), { after: 1400 });
      await click(p.locator('label, button, [role=radio]').filter({ hasText: /^\s*Windows\s*A Fluent Bit/ }).locator('visible=true').first(), { after: 1600 });
      await at(800, 600, 200, 20);
      await wheel(700, 20); await sleep(2000);
      await at(900, 400, 1500);
    },
  },
  compliance: {
    start: 'dashboards',
    async run({ p, click, go, wheel, at, sleep }) {
      await go('compliance', 1600);
      await at(800, 640, 200, 20);
      await wheel(300, 10); await sleep(500);
      await click(btn(p, /^SI-3/), { after: 1900 });
      await click(p.getByRole('tab', { name: /^Evidence sources/ }).or(btn(p, /^Evidence sources/)).first(), { after: 1700 });
      await at(900, 500, 1600);
    },
  },
  signin: {
    start: 'dashboards', from: [900, 500],
    async run({ p, click, move, type, go, at, sleep }) {
      await click(p.locator('#user-menu summary'), { after: 700 });
      await click(p.getByText('Two-step sign-in').locator('visible=true').first(), { after: 1000 });
      await move(p.getByText('Add a passkey').locator('visible=true').first(), { pause: 1100 });
      await click(btn(p, 'Done'), { after: 400 });
      await go('sso', 1400);
      const sel = p.locator('select:visible').first();
      await move(sel, { pause: 300 });
      await sel.selectOption({ label: 'Okta' }); await sleep(700);
      const issuer = p.locator('input[placeholder*="https://"]:visible').first();
      await click(issuer, { after: 200 });
      await type(issuer, 'https://corp-example.okta.com', 30);
      await at(600, 640, 1400);
    },
  },
  tenants: {
    start: 'dashboards', recheck: true,
    async run({ p, click, type, go, at, sleep }) {
      const tn = process.env.TN || 'Northwind Health';
      await go('tenants', 1200);
      await click(btn(p, 'New tenant'), { after: 700 });
      await click(p.locator('#tn-f-name'), { after: 200 });
      await type(p.locator('#tn-f-name'), tn, 45);
      await sleep(700);
      await click(btn(p, 'Add tenant'), { after: 1800 });
      await click(p.locator('#tenant-btn'), { after: 900 });
      await click(p.getByRole('menuitemradio', { name: new RegExp('^' + tn) }), { after: 1800 });
      await go('findings', 700);
      await at(830, 330, 2600);
    },
    // Off camera: back to the provider's own data, or every later picture is empty.
    async after({ p }) {
      const r = await p.request.post(require('./common').BASE + '/api/tenants/switch', { data: { tenant: 'default' } });
      if (!r.ok()) console.log('switch back to the default tenant:', r.status(), await r.text());
    },
  },
};
