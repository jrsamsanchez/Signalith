// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// The demo tour on signalith.io: about three minutes from signing in to a
// response, with captions. RECORD=1 records the Xvfb screen with ffmpeg;
// otherwise it runs headless and saves a still at each step (OUT/stills).
//   RECORD=1 DISPLAY=:99 OUT=out/tour node tour.js
//   MUSIC=music.wav ./encode.sh tour out/tour/raw.mp4
// The sign-in is typed on screen, so it needs SIGNALITH_PASSWORD and the
// two-step key from an earlier shots.js run (.state.totp).
'use strict';
const { spawn } = require('child_process');
const fs = require('fs');
const { loadPlaywright, BASE, STATE, sleep, themeScript, navTargets, totp, TOTP_FILE } = require('./common');
const { OVERLAY, overlayStyle } = require('./overlay');
const { chromium } = loadPlaywright();

const RECORD = process.env.RECORD === '1';
const OUT = process.env.OUT || 'out/tour';
const USER = process.env.SIGNALITH_USER || 'signalithadmin';
const PASS = process.env.SIGNALITH_PASSWORD || '';
fs.mkdirSync(OUT + '/stills', { recursive: true });
const LOGO = 'S';

let step = 0;

(async () => {
  const args = RECORD
    ? ['--window-size=1536,960', '--window-position=0,0', '--force-device-scale-factor=1.25', '--hide-scrollbars', '--no-first-run', '--force-color-profile=srgb', '--disable-features=Translate']
    : [];
  const b = await chromium.launch({ headless: !RECORD, args, ignoreDefaultArgs: ['--enable-automation'] });
  const ctx = await b.newContext(RECORD
    ? { ignoreHTTPSErrors: true, viewport: null, colorScheme: 'dark' }
    : { ignoreHTTPSErrors: true, viewport: { width: 1536, height: 874 }, deviceScaleFactor: 1.25, colorScheme: 'dark' });
  await ctx.addInitScript(themeScript('dark'));
  await ctx.addInitScript(OVERLAY);
  await ctx.addInitScript(overlayStyle());
  const p = await ctx.newPage();
  p.on('pageerror', (e) => console.log('PAGEERR', e.message));
  p.on('console', (m) => { if (m.type() === 'error') console.log('CONSOLE', m.text()); });

  // Start on a blank dark page so the recording doesn't open on a flash of white.
  await p.goto(BASE + '/login');
  await p.waitForLoadState('networkidle');

  let ff;
  if (RECORD) {
    ff = spawn('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'x11grab', '-framerate', '30', '-video_size', '1920x1080', '-draw_mouse', '0', '-i', ':99+0,110',
      '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '16', '-pix_fmt', 'yuv420p', OUT + '/raw.mp4'], { stdio: ['pipe', 'inherit', 'inherit'] });
    await sleep(800);
  }

  const cap = async (k, t) => { await p.evaluate(([k, t]) => window.__tour && window.__tour.cap(k, t), [k, t]); };
  const card = async (html) => { await p.evaluate((h) => window.__tour && window.__tour.card(h), html); };
  const still = async (name) => { step++; await p.screenshot({ path: `${OUT}/stills/${String(step).padStart(2, '0')}-${name}.png` }); };
  const move = async (loc, opts = {}) => {
    await loc.scrollIntoViewIfNeeded();
    const bx = await loc.boundingBox();
    const x = bx.x + (opts.dx != null ? opts.dx : bx.width / 2), y = bx.y + (opts.dy != null ? opts.dy : bx.height / 2);
    await p.mouse.move(x, y, { steps: opts.steps || 28 });
    await sleep(opts.pause != null ? opts.pause : 250);
  };
  const click = async (loc, opts = {}) => { await move(loc, opts); await p.mouse.down(); await sleep(70); await p.mouse.up(); await sleep(opts.after || 600); };
  const type = async (loc, text, delay = 45) => { await loc.pressSequentially(text, { delay }); };
  const wheel = async (dy, n = 8, at) => { if (at) await move(at, { pause: 100 }); for (let i = 0; i < n; i++) { await p.mouse.wheel(0, dy / n); await sleep(45); } };
  const go = async (page, after) => { const [g, t] = navTargets(p, page); await click(g, { after: 600 }); if (t && await t.isVisible().catch(() => false)) await click(t, { after: 500 }); await sleep(after || 900); };

  try {
    // 0. Title card
    await card({ logo: LOGO, title: 'Signalith', sub: 'A tour: from a new install to a response', small: 'Open-source SIEM · sample data (corp.example)' });
    await sleep(RECORD ? 4200 : 300);
    await still('title');
    await card(null); await sleep(700);

    // 1. Sign in
    await cap('Sign in', 'Signalith runs on Windows, Linux, Docker or Kubernetes, with HTTPS from the first start.');
    await click(p.locator('#username'));
    await type(p.locator('#username'), USER, 70);
    await click(p.locator('#password'));
    await type(p.locator('#password'), PASS, 50);
    await still('sign-in');
    await click(p.locator('#login-submit'), { after: 1500 });
    if (await p.locator('#code').isVisible().catch(() => false)) {
      await click(p.locator('#code'));
      await type(p.locator('#code'), totp(fs.readFileSync(TOTP_FILE, 'utf8').trim()), 90);
      await sleep(300);
      await p.locator('#code-submit').click({ timeout: 2000 }).catch(() => {});
    }
    await p.waitForURL(/#/);
    await p.waitForLoadState('networkidle');
    await sleep(1500);

    // 2. Setup guide
    if (!(await p.getByText('Bring in your logs').isVisible().catch(() => false))) {
      // The guide sits in the account menu once it has been put away.
      const direct = p.getByRole('button', { name: /^Setup guide/ }).locator('visible=true').first();
      if (!(await direct.isVisible().catch(() => false))) await click(p.locator('#user-menu summary'), { after: 600 });
      await click(p.getByRole('button', { name: /^Setup guide/ }).locator('visible=true').first(), { after: 900 });
    }
    await cap('Set up', 'A short setup guide takes a new install from running to watching. Each step checks itself off.');
    await move(p.getByText('Turn on two-step sign-in').first(), { steps: 30, pause: 900 });
    await sleep(RECORD ? 2200 : 0);
    await still('guide');
    await click(p.getByText('Bring in your logs'), { after: 900 });
    await click(p.getByRole('button', { name: 'Install the Signalith Agent' }), { after: 2000 });

    // 3. Signalith Agent
    await cap('Collect', 'One line per computer installs the Signalith Agent on Linux, Windows or macOS. It runs Fluent Bit and osquery for you.');
    await p.mouse.move(700, 500, { steps: 20 });
    await sleep(RECORD ? 2800 : 0);
    await still('agent-linux');
    await click(p.getByRole('button', { name: 'Windows', exact: true }), { after: 1200 });
    await cap('Collect', 'On Windows it can add Sysmon from Microsoft too. After that, what each computer collects is set from Signalith.');
    await move(p.getByText('Also install Sysmon').first(), { steps: 30, pause: 600 });
    await click(p.getByText('Also install Sysmon').first(), { after: 1200 });
    await sleep(RECORD ? 2400 : 0);
    await still('agent-windows');

    // 4. Posture dashboard
    await go('dashboards', 1400);
    await cap('Monitor', 'The security posture dashboard: open findings, triage speed, risk and data health at a glance.');
    const d7 = p.getByRole('button', { name: '7d', exact: true }).first();
    if (await d7.isVisible().catch(() => false)) await click(d7, { after: 1600 });
    await p.mouse.move(1400, 700, { steps: 20 });
    await still('posture');
    await sleep(RECORD ? 2600 : 0);

    // 5. Findings queue
    await go('findings', 1500);
    await cap('Triage', 'The findings queue: every detection hit in one place, most urgent first.');
    await move(p.locator('table tbody tr').nth(2), { steps: 30, pause: 500 });
    await move(p.locator('table tbody tr').nth(6), { steps: 30, pause: 700 });
    await still('queue');

    // 6. Open a finding
    const cred = p.locator('table tbody tr', { hasText: 'Credential dumping tool on ws-fin-07' });
    await click(cred, { after: 1400 });
    await cap('Open a finding', 'Each finding says what happened, how to triage it, and which ATT&CK technique it maps to.');
    await sleep(RECORD ? 2800 : 0);
    await still('finding-overview');
    const panel = p.locator('aside').filter({ hasText: 'Credential dumping tool on ws-fin-07' }).last();
    await click(panel.getByRole('tab', { name: /Evidence/ }), { after: 1200 });
    await cap('Evidence', 'Evidence shows the exact query and the event that fired it: mimikatz dumping credentials from PowerShell.');
    await sleep(RECORD ? 1800 : 0);
    await wheel(260, 8, panel.getByText(/what the detection found/i).first());
    await sleep(RECORD ? 2000 : 0);
    await still('finding-evidence');
    await click(panel.getByRole('tab', { name: 'Overview' }), { after: 900 });

    // 7. Attack storyline
    const sl = panel.getByRole('button', { name: /storyline/i }).or(panel.getByRole('link', { name: /storyline/i })).first();
    await move(sl, { pause: 700 });
    await click(sl, { after: 300 });
    await cap('Storyline', 'The attack storyline puts every finding and risk event about this intrusion in one story, in ATT&CK order.');
    await sleep(2900);
    await p.mouse.move(956, 520, { steps: 35 }); await sleep(800);
    await sleep(RECORD ? 2600 : 0);
    await still('storyline');
    await cap('Storyline', 'A lane per tactic shows how the attack moved, next to the users, hosts and processes that tie it together.');
    await p.mouse.move(560, 640, { steps: 20 }); await wheel(560, 14);
    await p.mouse.move(1180, 420, { steps: 30 });
    await sleep(RECORD ? 3600 : 0);
    await still('storyline-graph');

    // 8. Ask in plain English
    await go('search', 1400);
    await cap('Ask', 'Search with a pipe-based language, or ask in plain English and Signalith writes the query, offline.');
    const ask = p.getByPlaceholder(/Ask in plain English/);
    await click(ask);
    await type(ask, 'top 10 hosts with failed logins in the last 7 days', 38);
    await sleep(400);
    await p.keyboard.press('Enter');
    await sleep(2200);
    await p.mouse.move(1100, 560, { steps: 25 });
    await sleep(RECORD ? 3000 : 0);
    await still('ask');

    // 9. Investigation
    await go('cases', 1400);
    await cap('Investigate', 'Investigations group related findings into a case, with a timeline, notes and the people and hosts involved.');
    await click(p.getByText('Sample: phishing intrusion on ws-fin-07'), { after: 1600 });
    await p.evaluate(() => document.activeElement && document.activeElement.blur());
    await sleep(RECORD ? 1600 : 0);
    await still('case');
    const note = p.getByPlaceholder(/Add a note: what you checked/).filter({ visible: true }).first();
    await click(note);
    await type(note, 'Phishing doc on ws-fin-07 led to mimikatz. Isolating the host and resetting alice.nguyen.', 26);
    await sleep(400);
    await click(p.getByRole('button', { name: 'Add note' }).filter({ visible: true }).first(), { after: 1400 });
    await cap('Notes', 'Notes land on the case timeline, so the next analyst sees what was checked and why.');
    await sleep(RECORD ? 2200 : 0);
    await still('case-note');

    // 10. Respond
    await click(p.getByRole('button', { name: 'Respond' }).filter({ visible: true }).first(), { after: 1200 });
    await cap('Respond', 'Take action from the case. Targets come from its entities; disruptive actions need a reason.');
    const dlg = p.locator('dialog[open]');
    const isolate = dlg.getByRole('radio', { name: /Isolate host/ });
    if (await isolate.count()) await click(isolate.first(), { after: 700 });
    else console.log('no Isolate host action: set one up first (README)');
    const host = dlg.locator('input[type="text"], input:not([type])').first();
    await click(host);
    await host.fill('');
    await type(host, 'ws-fin-07', 60);
    const reason = dlg.locator('textarea').first();
    await click(reason);
    await type(reason, 'Credential dumping confirmed on ws-fin-07; contain it before lateral movement.', 24);
    await still('respond');
    await click(dlg.getByRole('button', { name: /Review/ }).last(), { after: 1200 });
    await cap('Confirm', 'A confirm step says exactly what will happen. Nothing runs until you say yes.');
    await sleep(RECORD ? 2400 : 0);
    await still('respond-confirm');
    await click(dlg.getByRole('button', { name: /Yes, run it/ }), { after: 2200 });
    await cap('Audited', 'The result and output are saved in the audit log and on the case timeline.');
    await sleep(RECORD ? 2600 : 0);
    await still('respond-result');
    await click(dlg.getByRole('button', { name: 'Done' }), { after: 1200 });

    // 11. Detections
    await go('detections', 1600);
    await cap('Detect', 'More than 3,900 tested SigmaHQ and Splunk Security Content rules, plus built-in detections, ready to turn on.');
    await move(p.getByRole('button', { name: 'Browse rules' }).first(), { steps: 30, pause: 600 });
    await sleep(RECORD ? 2400 : 0);
    await still('detections');
    await click(p.getByRole('button', { name: 'Browse rules' }).first(), { after: 1600 });
    await p.mouse.move(900, 500, { steps: 25 });
    await sleep(RECORD ? 2600 : 0);
    await still('sigma-browse');

    // 12. Coverage
    await go('coverage', 1600);
    await cap('Coverage', 'See which ATT&CK techniques you cover, and which turned-off detections would fill the gaps.');
    await p.mouse.move(980, 500, { steps: 25 });
    await sleep(RECORD ? 3200 : 0);
    await still('coverage');

    // End card
    await cap(null);
    await p.mouse.move(1535, 2, { steps: 15 });
    await card({ logo: LOGO, title: 'Signalith', sub: 'Open source, Apache 2.0 · Windows, Linux and macOS agents', small: 'signalith.io' });
    await sleep(RECORD ? 4000 : 300);
    await still('end');
  } catch (e) {
    console.log('FAILED at step', step, e.message.split('\n')[0]);
    await p.screenshot({ path: OUT + '/fail.png' });
  }
  if (ff) { ff.stdin.write('q'); await new Promise((r) => ff.on('close', r)); }
  await b.close();
})();
