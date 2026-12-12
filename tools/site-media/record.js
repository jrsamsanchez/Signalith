// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Records one feature clip for the website (site/assets/clips).
//   node record.js <scene> <outdir>            headless dry run: saves <scene>-end.png
//   RECORD=1 DISPLAY=:99 node record.js ...    records the Xvfb screen to <scene>-raw.mp4
// Then: encode.sh clip <outdir>/<scene>-raw.mp4 <scene>. See README.md.
'use strict';
const { spawn } = require('child_process');
const fs = require('fs');
const { loadPlaywright, BASE, STATE, sleep, ensureSignedIn, themeScript, navTargets, recheck } = require('./common');
const { OVERLAY, overlayStyle } = require('./overlay');

const NAME = process.argv[2], OUT = process.argv[3] || 'out/clips';
const RECORD = process.env.RECORD === '1';
const THEME = process.env.THEME || 'dark';
fs.mkdirSync(OUT, { recursive: true });

(async () => {
  const S = require('./scenes')[NAME];
  if (!S) { console.error('scenes:', Object.keys(require('./scenes')).join(' ')); process.exit(2); }
  const { chromium } = loadPlaywright();
  const args = ['--hide-scrollbars', '--force-color-profile=srgb', '--disable-features=Translate', '--ignore-certificate-errors'];
  if (RECORD) args.push('--window-size=1440,987', '--window-position=0,0', '--force-device-scale-factor=1.5', '--no-first-run');
  const b = await chromium.launch({ headless: !RECORD, args, ignoreDefaultArgs: ['--enable-automation'] });
  await ensureSignedIn(b);
  const ctx = await b.newContext({ ignoreHTTPSErrors: true, storageState: STATE, colorScheme: THEME, viewport: RECORD ? null : { width: 1440, height: 900 } });
  await ctx.addInitScript(themeScript(THEME));
  await ctx.addInitScript(OVERLAY);
  await ctx.addInitScript(overlayStyle());
  if (S.mockCluster) await require('./mock-cluster').install(ctx);
  const p = await ctx.newPage();
  p.setDefaultTimeout(8000);
  p.on('pageerror', (e) => console.log('PAGEERR', e.message));

  const move = async (loc, o = {}) => {
    await loc.scrollIntoViewIfNeeded();
    const bx = await loc.boundingBox();
    if (!bx) throw new Error('not on screen: ' + loc);
    await p.mouse.move(bx.x + (o.dx ?? bx.width / 2), bx.y + (o.dy ?? bx.height / 2), { steps: o.steps || 28 });
    await sleep(o.pause ?? 250);
  };
  const click = async (loc, o = {}) => { await move(loc, o); await p.mouse.down(); await sleep(70); await p.mouse.up(); await sleep(o.after ?? 600); };
  const at = async (x, y, ms = 250, steps = 28) => { await p.mouse.move(x, y, { steps }); await sleep(ms); };
  const clickAt = async (x, y, after = 600) => { await at(x, y); await p.mouse.down(); await sleep(70); await p.mouse.up(); await sleep(after); };
  const type = async (loc, t, d = 55) => loc.pressSequentially(t, { delay: d });
  const wheel = async (dy, n = 14) => { for (let i = 0; i < n; i++) { await p.mouse.wheel(0, dy / n); await sleep(40); } };
  const vis = (t, exact = true) => p.getByText(t, { exact }).locator('visible=true').first();
  // Opens a page the way a person would: through the menu.
  const go = async (page, after = 1400) => {
    const [group, tab] = navTargets(p, page);
    await click(group, { after: 600 });
    // A group opens on its landing page; click the tab only when it is another page.
    if (tab && await tab.isVisible().catch(() => false)) await click(tab, { after: 500 });
    await sleep(after);
  };
  const h = { p, move, click, at, clickAt, type, wheel, vis, go, sleep };

  if (S.recheck) await recheck(p);
  await p.goto(BASE + '/#' + (S.start || 'dashboards'));
  await p.waitForLoadState('networkidle').catch(() => {});
  await sleep(1500);
  const later = p.getByRole('button', { name: /Don.t ask again/ }).locator('visible=true').first();
  if (await later.isVisible().catch(() => false)) { await later.click(); await sleep(2500); }
  await p.mouse.move(...(S.from || [800, 500]));

  let ff;
  if (RECORD) {
    ff = spawn('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'x11grab', '-framerate', '30', '-video_size', '2160x1350', '-draw_mouse', '0', '-i', (process.env.DISPLAY || ':99') + '+0,' + (process.env.TOP || '131'),
      '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '14', '-pix_fmt', 'yuv420p', `${OUT}/${NAME}-raw.mp4`], { stdio: ['pipe', 'inherit', 'inherit'] });
    await sleep(700);
  }
  const t0 = Date.now();
  let failed = false;
  try { await S.run(h); } catch (e) { failed = true; console.log('ERR', NAME, e.message.split('\n').slice(0, 3).join(' | ')); }
  console.log(NAME, 'seconds', (Date.now() - t0) / 1000);
  if (!RECORD) await p.screenshot({ path: `${OUT}/${NAME}-end.png` });
  if (ff) { ff.stdin.write('q'); await new Promise((r) => ff.on('close', r)); }
  if (S.after) await S.after(h).catch((e) => console.log('after:', e.message));
  await b.close();
  process.exit(failed ? 1 : 0);
})();
