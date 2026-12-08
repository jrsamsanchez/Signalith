// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Signalith Fundamentals: the email step. Loaded in the page head, only when
// the course has a sign-up server. A module page shows its lessons once this
// browser holds a course pass: a short signed note from learn.signalith.io
// that says "an address was verified here", with no personal data in it.
//
// This is a courtesy gate, not access control: the course is open source and
// its pages are public files. Anything unexpected here opens the lessons.
'use strict';

(() => {
  const STORE = 'signalith.learn.pass';
  const root = document.documentElement;
  const me = document.currentScript;
  const isModule = me.dataset.page === 'module';

  // Pass checking (kept free of the page, so a test can run it) ----------------
  const DAY = 86400;
  function unb64(s) {
    if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
    try {
      return Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    } catch (_) {
      return null;
    }
  }
  function exactly(text, names) {
    let o;
    try { o = JSON.parse(text); } catch (_) { return null; }
    if (o === null || typeof o !== 'object' || Array.isArray(o)) return null;
    const keys = Object.keys(o).sort();
    if (keys.length !== names.length || keys.some((k, i) => k !== names[i])) return null;
    return o;
  }
  // readPass takes a pass apart and returns what to verify, or null. The key
  // is chosen only by its id, from the list this page was built with.
  function readPass(pass, keys, now) {
    if (typeof pass !== 'string' || pass.length > 600) return null;
    const parts = pass.split('.');
    if (parts.length !== 3) return null;
    const [h, p, sig] = parts.map(unb64);
    if (!h || !p || !sig || sig.length !== 64 || h.length > 200 || p.length > 100) return null;
    const dec = new TextDecoder('utf-8', { fatal: true });
    let head;
    let body;
    try {
      head = exactly(dec.decode(h), ['alg', 'kid', 'typ']);
      body = exactly(dec.decode(p), ['exp', 'iat']);
    } catch (_) {
      return null;
    }
    if (!head || !body) return null;
    if (head.alg !== 'EdDSA' || head.typ !== 'signalith-course-pass' || typeof head.kid !== 'string') return null;
    if (!Number.isSafeInteger(body.iat) || !Number.isSafeInteger(body.exp)) return null;
    if (body.iat > now + 300 || body.exp <= now || body.exp <= body.iat || body.exp - body.iat > 366 * DAY) return null;
    const key = keys.find((k) => k.kid === head.kid);
    if (!key) return null;
    return { x: key.x, sig, signed: new TextEncoder().encode(`${parts[0]}.${parts[1]}`) };
  }
  // checkPass answers 'ok', 'bad', or 'unsupported' when this browser has no
  // Ed25519 to check with.
  async function checkPass(pass, keys, now, subtle) {
    const imported = [];
    try {
      for (const k of keys) imported.push([k.x, await subtle.importKey('raw', unb64(k.x), { name: 'Ed25519' }, false, ['verify'])]);
    } catch (_) {
      return 'unsupported';
    }
    const r = readPass(pass, keys, now);
    if (!r) return 'bad';
    const key = imported.find((k) => k[0] === r.x)[1];
    return (await subtle.verify({ name: 'Ed25519' }, key, r.sig, r.signed)) ? 'ok' : 'bad';
  }
  // End of pass checking ------------------------------------------------------

  function settle(cls) {
    root.classList.remove('gate-wait');
    if (cls) root.classList.add(cls);
  }
  function openStartLinks() {
    const go = () => document.querySelectorAll('a[data-start]').forEach((a) => { a.href = a.dataset.start; });
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', go); else go();
  }

  try {
    // Hide the lessons and the panel until the pass is checked, so neither flashes.
    if (isModule) root.classList.add('gate-wait');
    const keys = JSON.parse(me.dataset.keys);
    const tries = [];
    const m = /^#pass=([A-Za-z0-9_.-]{1,600})$/.exec(location.hash);
    if (m) {
      tries.push(m[1]);
      // Take the pass out of the address bar and the history entry.
      history.replaceState(null, '', location.pathname + location.search);
    }
    // A pass that arrives while the page is already open (same page, new
    // fragment) is read by loading the page again.
    window.addEventListener('hashchange', () => { if (/^#pass=/.test(location.hash)) location.reload(); });
    let stored = null;
    try { stored = localStorage.getItem(STORE); } catch (_) { /* storage may be blocked */ }
    if (stored && !tries.includes(stored)) tries.push(stored);

    (async () => {
      const subtle = window.crypto && window.crypto.subtle;
      if (!subtle) return 'unsupported';
      const now = Math.floor(Date.now() / 1000);
      let last = await checkPass('', keys, now, subtle);
      if (last === 'unsupported') return last;
      for (const pass of tries) {
        last = await checkPass(pass, keys, now, subtle);
        if (last === 'ok') {
          if (pass !== stored) try { localStorage.setItem(STORE, pass); } catch (_) { /* this visit only */ }
          return 'ok';
        }
      }
      if (stored) try { localStorage.removeItem(STORE); } catch (_) { /* nothing to do */ }
      return 'bad';
    })().then((r) => {
      if (r === 'ok') {
        settle('gate-open');
        openStartLinks();
      } else if (r === 'unsupported') {
        settle('gate-unsupported');
        openStartLinks();
      } else {
        settle(isModule ? 'gate-locked' : '');
      }
    }, () => settle(''));
  } catch (_) {
    settle('');
  }
})();
