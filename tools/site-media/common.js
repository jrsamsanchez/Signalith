// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Shared helpers for the website and docs pictures: sign in, theme, and
// moving between pages. Everything that depends on where the app puts its
// navigation lives in goPage(), so a new layout means changing one place.
'use strict';
const path = require('path');
const fs = require('fs');

function loadPlaywright() {
  for (const p of ['playwright', '/opt/node22/lib/node_modules/playwright']) {
    try { return require(p); } catch (_) { /* try the next */ }
  }
  throw new Error('playwright not found: npm i playwright, or run where it is installed');
}

const BASE = (process.env.SIGNALITH_URL || 'https://localhost:9000').replace(/\/$/, '');
const USER = process.env.SIGNALITH_USER || 'signalithadmin';
const PASS = process.env.SIGNALITH_PASSWORD || '';
const STATE = process.env.STATE || path.join(__dirname, '.state.json');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const TOTP_FILE = STATE.replace(/\.json$/, '') + '.totp';

// RFC 6238 code from a base32 key, for the throwaway media install only.
function totp(key) {
  const crypto = require('crypto');
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const c of key.replace(/[\s=]/g, '').toUpperCase()) bits += alpha.indexOf(c).toString(2).padStart(5, '0');
  const bytes = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const ctr = Buffer.alloc(8);
  ctr.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = crypto.createHmac('sha1', bytes).update(ctr).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}

// Two-step sign-in: admins set it up on first sign-in, then type a code.
async function passTwoStep(p) {
  const saved = () => (fs.existsSync(TOTP_FILE) ? fs.readFileSync(TOTP_FILE, 'utf8').trim() : '');
  if (await p.locator('#mfa-form').isVisible().catch(() => false)) {
    const key = ((await p.locator('#mfa-key').textContent()) || '').trim();
    if (!key) throw new Error('no two-step key on the setup form');
    fs.writeFileSync(TOTP_FILE, key, { mode: 0o600 });
    await p.fill('#mfa-code', totp(key));
    await p.click('#mfa-submit', { timeout: 3000 }).catch(() => {});
    await sleep(2500);
  }
  if (await p.locator('#codes-form').isVisible().catch(() => false)) {
    await p.check('#codes-saved');
    await p.click('#codes-submit');
    await sleep(2500);
  }
  if (await p.locator('#code-form').isVisible().catch(() => false)) {
    if (!saved()) throw new Error('two-step code asked for, but no key saved in ' + TOTP_FILE);
    await p.fill('#code', totp(saved()));
    await p.click('#code-submit', { timeout: 3000 }).catch(() => {}); // it may send itself at 6 digits
    await sleep(2500);
  }
}

async function ensureSignedIn(browser) {
  if (fs.existsSync(STATE)) {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, storageState: STATE });
    const p = await ctx.newPage();
    const r = await p.request.get(BASE + '/api/me').catch(() => null);
    await ctx.close();
    if (r && r.ok()) return;
  }
  if (!PASS) throw new Error('set SIGNALITH_PASSWORD (signalith initial-password)');
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const p = await ctx.newPage();
  await p.goto(BASE + '/login');
  await p.fill('#username', USER);
  await p.fill('#password', PASS);
  await p.click('#login-submit');
  await sleep(2500);
  if (/change=1/.test(p.url())) {
    // First sign-in with the temporary password: pick a new one and say so.
    const np = process.env.SIGNALITH_NEW_PASSWORD;
    if (!np) throw new Error('first sign-in: set SIGNALITH_NEW_PASSWORD (15+ characters) to replace the temporary password');
    if (await p.locator('#change-current').isVisible()) await p.fill('#change-current', PASS);
    await p.fill('#change-new', np);
    await p.fill('#change-again', np);
    await p.click('#change-submit');
    await sleep(2500);
  }
  await sleep(1500);
  await passTwoStep(p);
  await sleep(2500);
  await p.waitForURL(/#/, { timeout: 30000 });
  await p.waitForLoadState('networkidle');
  await ctx.storageState({ path: STATE });
  await ctx.close();
}

// theme: 'dark' or 'light'. Set before any page script runs.
function themeScript(theme) {
  return `try { localStorage.setItem('signalith.theme', ${JSON.stringify(theme)}); } catch (_) {}`;
}

// Opens a page by its id (the hash route, such as findings or settings).
// Hash routes did not change in the 1.0 look, so going by URL works for
// both layouts; clicking through the menu is only for videos (navClick).
async function goPage(p, page, settle = 1200) {
  await p.goto(BASE + '/#' + page);
  await p.waitForLoadState('networkidle').catch(() => {});
  await sleep(settle);
  // The first-use setup guide opens over the page until it is put away.
  const later = p.getByRole('button', { name: /Don.t ask again/ }).locator('visible=true').first();
  if (await later.isVisible().catch(() => false)) { await later.click(); await sleep(600); }
}

// The element a viewer would click to reach a page. LAYOUT=sidebar is the
// 0.x sidebar; LAYOUT=instrument is the 1.0 menu strip + group tabs.
const GROUP = { // page route -> menu group (1.0 data-group values)
  dashboards: 'monitor', findings: 'monitor', cases: 'monitor', risk: 'monitor', storyline: 'monitor', vulns: 'monitor', approvals: 'monitor',
  search: 'hunt', intel: 'hunt', notebooks: 'hunt',
  detections: 'detect', coverage: 'detect', compliance: 'detect', playbooks: 'detect', respond: 'detect',
  data: 'data', sources: 'data', endpoints: 'data', assets: 'data',
};
function navTargets(p, page) {
  const layout = process.env.LAYOUT || 'instrument';
  if (layout === 'sidebar') {
    // Settings pages are tabs on the Settings page, not sidebar entries.
    if (!GROUP[page]) return [p.locator('a.nav__item[data-settings-home]').first(), p.locator(`a.set-tab[data-page="${page}"]`).first()];
    return [p.locator(`nav a.nav__item[data-page="${page}"]`).first()];
  }
  // 1.0: the group's button on the menu strip, then the page's tab across
  // the top (the landing page of a group needs no tab click).
  const g = GROUP[page] || 'settings';
  // Settings keeps its own row of tabs (a.set-tab); the other groups use #sec-tabs.
  return [p.locator(`#rail .rail__item[data-group="${g}"]`).first(),
    p.locator(`#sec-tabs .sec-tab[data-page="${page}"]:not([aria-current]), a.set-tab[data-page="${page}"]:not([aria-current])`).locator('visible=true').first()];
}

// Enters the password again (POST /api/me/recheck), for the next 15 minutes
// of sensitive changes such as making a tenant, without the prompt.
async function recheck(p) {
  const r = await p.request.post(BASE + '/api/me/recheck', { data: { password: PASS } });
  if (!r.ok()) throw new Error('password recheck refused: ' + r.status());
}

module.exports = { recheck, loadPlaywright, BASE, STATE, TOTP_FILE, sleep, totp, ensureSignedIn, themeScript, goPage, navTargets };
