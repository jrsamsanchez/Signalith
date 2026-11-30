// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Browsers that ask not to be tracked (Do Not Track or Global Privacy
// Control) are not counted: GoatCounter's script reads this before it counts.
'use strict';
if (navigator.globalPrivacyControl === true || navigator.doNotTrack === '1') {
  window.goatcounter = { no_onload: true };
}
