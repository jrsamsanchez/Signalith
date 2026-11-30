// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Applies the saved light or dark choice before the page paints. Without a
// saved choice the page follows the system setting. Same key as the app.
'use strict';
document.documentElement.classList.add('js');
try {
  const t = localStorage.getItem('signalith.theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
} catch (_) { /* storage may be blocked */ }
// Browsers that ask not to be tracked (Do Not Track or Global Privacy
// Control) are not counted: GoatCounter's script reads this before it counts.
if (navigator.globalPrivacyControl === true || navigator.doNotTrack === '1') {
  window.goatcounter = { no_onload: true };
}
