// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Makes the link preview picture (site/assets/og.jpg, 1200x630) from the
// website's own hero, so it always has the site's current look.
//   node og.js            (run from anywhere; reads site/index.html)
'use strict';
const path = require('path');
const { loadPlaywright, sleep } = require('./common');

const SITE = path.resolve(__dirname, '../../site');
const OUT = process.argv[2] || path.join(SITE, 'assets/og.jpg');

// Keep the logo, the eyebrow, the headline and the stage; drop the rest.
const CSS = `
  *, *::before, *::after { animation: none !important; transition: none !important; }
  .nav nav, .nav__links, header nav, header .btn, header button, .skip, .menu-toggle,
  .hero__lede, .hero__cta, .hero__facts, .stage__card, .stage__sweep { display: none !important; }
  header { position: absolute !important; inset: 0 0 auto 0; background: transparent !important; border: 0 !important; box-shadow: none !important; }
  main > :not(.hero), footer, .hero .tour { display: none !important; }
  .hero { min-height: 630px !important; height: 630px; display: flex; align-items: center; padding: 0 !important; }
  .hero__in { width: 100%; }
  .hero__copy { max-width: 640px !important; }
  .hero__title { font-size: 66px !important; white-space: nowrap; }
`;

(async () => {
  const { chromium } = loadPlaywright();
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1200, height: 630 }, reducedMotion: 'reduce', colorScheme: 'dark' });
  await p.goto('file://' + path.join(SITE, 'index.html'));
  await p.addStyleTag({ content: CSS });
  await p.evaluate(() => document.fonts.ready);
  await sleep(500);
  await p.screenshot({ path: OUT, type: 'jpeg', quality: 88, clip: { x: 0, y: 0, width: 1200, height: 630 } });
  await b.close();
  console.log('wrote', OUT);
})();
