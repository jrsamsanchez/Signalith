// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Signalith Fundamentals: the badge check (/learn/badge/). A badge is a
// compact JWS signed with Ed25519 by learn.signalith.io after a passed final.
// This page checks it here, in the browser: the form, strictly; the
// signature, against the keys this site publishes (badge-keys.json, chosen
// by kid only); then the issued and revoked lists, which decide: live on
// learn.signalith.io first, and the copies this site publishes
// (/learn/issued.json, /learn/revoked.json) when that cannot answer.
// Every field of a badge is shown as text, never as HTML.
// No dependencies, no visit counter, nothing stored.
'use strict';

(() => {
  const me = document.currentScript;

  // Badge checking (kept free of the page, so a test can run it) ---------------
  const COURSE = 'signalith-fundamentals';
  const COURSE_VERSION = '1';
  const MAX_JWS = 4096;
  const MAX_HEADER = 256;
  const MAX_PAYLOAD = 2048;
  const SKEW = 300; // seconds a badge's iat may be ahead of this clock
  const HEADER_KEYS = ['alg', 'kid', 'typ'];
  const PAYLOAD_KEYS = ['badge_id', 'course', 'course_version', 'iat', 'name', 'statement'];
  const KEY_STATUS = ['active', 'retired', 'compromised'];
  const DENY = ['signalith', 'anthropic', 'admin', 'administrator', 'official', 'support', 'staff', 'moderator', 'verified'];

  // Strict base64url: no padding, and only the one canonical spelling of each
  // byte string, so a badge cannot be changed without changing its text.
  function unb64(s) {
    if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
    let bytes;
    try {
      bytes = Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    } catch (_) {
      return null;
    }
    return b64(bytes) === s ? bytes : null;
  }
  function b64(bytes) {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function hex(buf) {
    return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
  }

  // strictObject reads a flat JSON object whose keys are exactly names, in
  // that order, with string or integer values. It is its own parser, so a
  // key given twice is refused rather than silently overwritten.
  const STR = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
  const INT = /-?(?:0|[1-9][0-9]*)/y;
  function strictObject(text, names) {
    let i = 0;
    const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i += 1; };
    const tok = (re) => {
      re.lastIndex = i;
      const m = re.exec(text);
      if (!m) return null;
      i = re.lastIndex;
      return m[0];
    };
    ws();
    if (text[i] !== '{') return null;
    i += 1;
    const out = {};
    for (let n = 0; n < names.length; n += 1) {
      ws();
      if (n > 0) {
        if (text[i] !== ',') return null;
        i += 1;
        ws();
      }
      const k = tok(STR);
      if (k !== `"${names[n]}"`) return null;
      ws();
      if (text[i] !== ':') return null;
      i += 1;
      ws();
      const s = tok(STR);
      if (s !== null) {
        out[names[n]] = JSON.parse(s);
      } else {
        const d = tok(INT);
        if (d === null) return null;
        const v = Number(d);
        if (!Number.isSafeInteger(v)) return null;
        out[names[n]] = v;
      }
    }
    ws();
    if (text[i] !== '}') return null;
    i += 1;
    ws();
    return i === text.length ? out : null;
  }

  // The statement every badge carries, rebuilt from its name and date.
  function day(iat) {
    return new Date(iat * 1000).toISOString().slice(0, 10);
  }
  function statementFor(name, iat) {
    return `The holder states their name is ${name}. An attempt of the Signalith Fundamentals final, tied to a verified email address, passed on ${day(iat)}. This is a completion badge, not a certification of identity.`;
  }

  // nameOK: the issuing rules, enough to be sure the name is plain text a
  // person could have typed: NFKC, 2 to 64 characters, letters, marks,
  // spaces and . ' - only, at most MAX_MARKS combining marks on one letter,
  // Latin plus at most one other script (Japanese and Korean writing count
  // as one), and no word claiming to be us.
  const SCRIPTS = ['Greek', 'Cyrillic', 'Armenian', 'Hebrew', 'Arabic', 'Syriac', 'Thaana', 'Nko', 'Devanagari', 'Bengali',
    'Gurmukhi', 'Gujarati', 'Oriya', 'Tamil', 'Telugu', 'Kannada', 'Malayalam', 'Sinhala', 'Thai', 'Lao', 'Tibetan',
    'Myanmar', 'Georgian', 'Hangul', 'Ethiopic', 'Cherokee', 'Canadian_Aboriginal', 'Khmer', 'Mongolian', 'Han',
    'Hiragana', 'Katakana', 'Bopomofo', 'Yi', 'Tifinagh', 'Vai', 'Javanese', 'Balinese', 'Sundanese', 'Tagalog'].map((s) => [s, new RegExp(`\\p{sc=${s}}`, 'u')]);
  const CJK = [['Han', 'Hiragana', 'Katakana'], ['Han', 'Hangul'], ['Han', 'Bopomofo']];
  // A few letters from other scripts that pass for Latin ones.
  const LOOKALIKE = { а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', і: 'i', ј: 'j', ѕ: 's', ԁ: 'd', һ: 'h', ӏ: 'l', ԛ: 'q', ԝ: 'w', к: 'k', м: 'm', т: 't', в: 'b', н: 'h', ο: 'o', α: 'a', ι: 'i', ν: 'v', ρ: 'p', τ: 't', κ: 'k', ε: 'e', υ: 'u', χ: 'x', ı: 'i', ɡ: 'g', ſ: 's' };
  function skeleton(word) {
    const s = Array.from(word.toLowerCase(), (c) => LOOKALIKE[c] || c).join('');
    return s.normalize('NFD').replace(/\p{M}/gu, '').replace(/0/g, 'o').replace(/[1|]/g, 'l').replace(/rn/g, 'm').replace(/vv/g, 'w');
  }
  const MAX_MARKS = 3; // the sign-up server refuses more, too
  function nameOK(name) {
    if (typeof name !== 'string' || name !== name.normalize('NFKC')) return false;
    const n = Array.from(name).length;
    if (n < 2 || n > 64) return false;
    if (!/^[\p{L}\p{M} .'-]+$/u.test(name) || !/\p{L}/u.test(name)) return false;
    if (new RegExp(`\\p{M}{${MAX_MARKS + 1}}`, 'u').test(name)) return false;
    const scripts = new Set();
    for (const c of name) {
      if (!/\p{L}/u.test(c) || /\p{sc=Latin}/u.test(c) || /\p{sc=Common}|\p{sc=Inherited}/u.test(c)) continue;
      const hit = SCRIPTS.find(([, re]) => re.test(c));
      scripts.add(hit ? hit[0] : 'other');
    }
    if (scripts.size > 1 && !CJK.some((group) => [...scripts].every((s) => group.includes(s)))) return false;
    const deny = DENY.map(skeleton);
    return !name.split(/[ .'-]+/).some((w) => w && deny.includes(skeleton(w)));
  }

  // parseKeys checks badge-keys.json and returns its keys, or null.
  function parseKeys(text) {
    let o;
    try { o = JSON.parse(text); } catch (_) { return null; }
    if (o === null || typeof o !== 'object' || Array.isArray(o) || Object.keys(o).join() !== 'keys' || !Array.isArray(o.keys)) return null;
    const seen = new Set();
    for (const k of o.keys) {
      if (k === null || typeof k !== 'object' || Array.isArray(k)) return null;
      if (Object.keys(k).sort().join() !== 'kid,not_after,not_before,status,x') return null;
      if (typeof k.kid !== 'string' || !/^[0-9a-f]{16}$/.test(k.kid) || seen.has(k.kid)) return null;
      const raw = unb64(k.x);
      if (!raw || raw.length !== 32 || !KEY_STATUS.includes(k.status)) return null;
      if (!Number.isSafeInteger(k.not_before) || k.not_before < 0) return null;
      if (k.not_after !== null && (!Number.isSafeInteger(k.not_after) || k.not_after <= k.not_before)) return null;
      seen.add(k.kid);
    }
    return o.keys;
  }

  // readBadge takes a badge apart. It returns { ok: true, ... } with what to
  // verify, or { ok: false, why } where why names the first thing wrong.
  function readBadge(jws, keys, now) {
    const no = (why) => ({ ok: false, why });
    if (typeof jws !== 'string' || jws === '') return no('form');
    if (jws.length > MAX_JWS) return no('size');
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(jws)) return no('form');
    const parts = jws.split('.');
    const [h, p, sig] = parts.map(unb64);
    if (!h || !p || !sig) return no('form');
    if (h.length > MAX_HEADER || p.length > MAX_PAYLOAD) return no('size');
    if (sig.length !== 64) return no('form');
    const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    let headText;
    let bodyText;
    try {
      headText = dec.decode(h);
      bodyText = dec.decode(p);
    } catch (_) {
      return no('form');
    }
    const head = strictObject(headText, HEADER_KEYS);
    if (!head || head.alg !== 'EdDSA' || head.typ !== 'JWT' || typeof head.kid !== 'string' || !/^[0-9a-f]{16}$/.test(head.kid)) return no('header');
    const body = strictObject(bodyText, PAYLOAD_KEYS);
    if (!body) return no('payload');
    const id = typeof body.badge_id === 'string' && /^[A-Za-z0-9_-]{22}$/.test(body.badge_id) ? unb64(body.badge_id) : null;
    if (!id || id.length !== 16 || body.course !== COURSE || body.course_version !== COURSE_VERSION) return no('payload');
    if (!Number.isSafeInteger(body.iat) || body.iat <= 0 || typeof body.name !== 'string' || typeof body.statement !== 'string') return no('payload');
    // Before anything formats the date: a date past what Date can hold
    // would throw there.
    if (body.iat > now + SKEW) return no('future');
    if (!nameOK(body.name)) return no('name');
    if (body.statement !== statementFor(body.name, body.iat)) return no('statement');
    const key = keys.find((k) => k.kid === head.kid);
    if (!key) return no(keys.length ? 'key' : 'nokeys');
    if (key.status === 'compromised') {
      // Signed after the last known-good time: the key was no longer ours alone.
      if (key.not_after === null || body.iat > key.not_after || body.iat < key.not_before) return { ok: false, why: 'compromised', key };
    } else if (body.iat < key.not_before || (key.not_after !== null && body.iat > key.not_after)) {
      return no('window');
    }
    return { ok: true, head, body, key, sig, payload: p, signed: new TextEncoder().encode(`${parts[0]}.${parts[1]}`) };
  }

  // checkBadge reads and verifies a badge. Its answer's state is:
  //   'signed'      our key signed it; the issued list decides the rest
  //   'notours'     not a badge we signed (why says what is wrong)
  //   'notvalid'    claims a compromised key, dated after the compromise
  //   'unsupported' this browser cannot check Ed25519 signatures
  async function checkBadge(jws, keys, now, subtle) {
    const r = readBadge(jws, keys, now);
    if (!r.ok) return { state: r.why === 'compromised' ? 'notvalid' : 'notours', why: r.why };
    const raw = unb64(r.key.x);
    if (hex(await subtle.digest('SHA-256', raw)).slice(0, 16) !== r.key.kid) return { state: 'notours', why: 'key' };
    let key;
    try {
      key = await subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
    } catch (_) {
      return { state: 'unsupported' };
    }
    let good;
    try {
      good = await subtle.verify({ name: 'Ed25519' }, key, r.sig, r.signed);
    } catch (_) {
      return { state: 'unsupported' };
    }
    if (!good) return { state: 'notours', why: 'signature' };
    return {
      state: 'signed',
      kid: r.key.kid,
      keyStatus: r.key.status,
      hash: hex(await subtle.digest('SHA-256', r.payload)),
      iat: r.body.iat,
      badge: { name: r.body.name, date: day(r.body.iat), course: r.body.course, courseVersion: r.body.course_version, statement: r.body.statement },
    };
  }

  // listState reads the answer of GET /v1/lists/check: 'issued', 'revoked',
  // 'unknown', 'unavailable' (the server cannot answer yet), or null when it
  // is anything else.
  function listState(status, text) {
    if (status !== 200 || typeof text !== 'string' || text.length > 256) return null;
    const o = strictObject(text, ['state']);
    return o && ['issued', 'revoked', 'unknown', 'unavailable'].includes(o.state) ? o.state : null;
  }

  // parseList reads a published list file (issued.json or revoked.json) in
  // the one form the website workflow writes (.github/scripts/
  // learn-lists.py): {"updated":<unix>,"hashes":[...]}, compact, hashes
  // sorted, unique, lowercase 64-hex. It returns { updated, set } or null.
  const MAX_LIST_FILE = 4 << 20;
  const MAX_LIST = 50000;
  const HEX64 = /^[0-9a-f]{64}$/;
  function parseList(status, text) {
    if (status !== 200 || typeof text !== 'string' || text.length > MAX_LIST_FILE) return null;
    let o;
    try { o = JSON.parse(text); } catch (_) { return null; }
    if (o === null || typeof o !== 'object' || Array.isArray(o) || Object.keys(o).join() !== 'updated,hashes') return null;
    if (!Number.isSafeInteger(o.updated) || o.updated <= 0 || !Array.isArray(o.hashes) || o.hashes.length > MAX_LIST) return null;
    for (let i = 0; i < o.hashes.length; i += 1) {
      const h = o.hashes[i];
      if (typeof h !== 'string' || !HEX64.test(h) || (i > 0 && o.hashes[i - 1] >= h)) return null;
    }
    // Exactly as written, so a key given twice cannot hide.
    if (text !== `${JSON.stringify(o)}\n` && text !== JSON.stringify(o)) return null;
    return { updated: o.updated, set: new Set(o.hashes) };
  }

  // staticState answers from the published lists (parseList's answers, null
  // for a file that did not load): 'issued', 'revoked', 'unknown', or null
  // when either file is missing or broken, revoked is not a subset of
  // issued, or the badge is dated after the lists were made (badges issued
  // since are only on the server).
  const LIST_LAG = 600; // seconds of clock difference allowed for
  function staticState(issued, revoked, hash, iat) {
    if (!issued || !revoked) return null;
    for (const h of revoked.set) if (!issued.set.has(h)) return null;
    if (revoked.set.has(hash)) return 'revoked';
    if (issued.set.has(hash)) return 'issued';
    if (!Number.isSafeInteger(iat) || iat > Math.min(issued.updated, revoked.updated) - LIST_LAG) return null;
    return 'unknown';
  }

  // lookup joins the live answer (listState's) and the static one into one
  // list answer: 'issued', 'revoked', 'unknown', or null (could not check).
  // Revoked in either wins; issued in either otherwise; the live answer
  // decides "unknown" when it gives one, the static lists when it cannot.
  function lookup(live, stat) {
    if (live === 'revoked' || stat === 'revoked') return 'revoked';
    if (live === 'issued' || stat === 'issued') return 'issued';
    if (live === 'unknown') return 'unknown';
    return stat === 'unknown' ? 'unknown' : null;
  }

  // verdict is the one state the page shows: 'valid', 'unchecked' (signature
  // valid but could not check), 'keyunchecked' (a compromised key's badge
  // that could not be checked: shown with none of its fields), 'notours',
  // 'revoked', 'notvalid', or 'unsupported'. list is lookup's answer, or
  // null if neither source could answer.
  function verdict(check, list) {
    if (check.state !== 'signed') return check.state;
    if (list === 'issued') return 'valid';
    if (list === 'revoked') return 'revoked';
    if (list === 'unknown') return 'notours';
    // A compromised key's signature says nothing on its own (its date can be
    // backdated), so without the list the badge stands for nothing.
    if (check.keyStatus !== 'active' && check.keyStatus !== 'retired') return 'keyunchecked';
    return 'unchecked';
  }
  // End of badge checking -----------------------------------------------------

  if (!me) return;
  const $ = (sel) => document.querySelector(sel);
  const result = $('[data-result]');
  const input = $('#badge-in');
  const file = $('[data-file]');
  const busy = $('[data-busy]');
  const checkBtn = $('[data-check]');
  const LISTS = me.dataset.lists;
  const ISSUED = me.dataset.issued;
  const REVOKED = me.dataset.revoked;

  const STATES = {
    valid: ['Valid', 'i-badge-ok', 'We issued this badge, and it has not been revoked. It shows that an attempt of the Signalith Fundamentals final, tied to a verified email address, passed. The name on it is the holder’s own statement.'],
    unchecked: ['Signature valid, but could not check', 'i-badge-warn', 'It is signed with our key, but this page could not check our list of issued and revoked badges, neither on learn.signalith.io nor in the copy this site publishes. So it cannot say the badge was issued or that it has not been revoked. Try again later.'],
    notours: ['Not issued by us', 'i-badge-x', ''],
    revoked: ['Revoked', 'i-badge-ban', 'We issued this badge and later revoked it, so it no longer stands for a pass. A badge is revoked when its holder asks for a new name on it, or when it was issued in error.'],
    notvalid: ['Not valid', 'i-badge-x', 'It names a signing key we have marked as compromised, and is dated after the compromise, so anyone holding that key could have made it. It does not stand for a pass.'],
    unsupported: ['This browser cannot check badges', 'i-badge-warn', 'It cannot check Ed25519 signatures, which every badge uses. Current versions of Chrome, Edge, Firefox and Safari can: open this page in one of them.'],
    error: ['Could not check', 'i-badge-warn', ''],
  };
  const WHY = {
    form: 'It is not a badge in the form we issue: three parts of letters, digits, - and _, separated by dots. If you copied it, check you have all of it.',
    size: 'It is larger than any badge we issue.',
    header: 'Its header is not the one our badges carry.',
    payload: 'Its contents are not in the form our badges use.',
    name: 'The name in it breaks the rules every name on our badges follows.',
    statement: 'Its statement does not match the name and date in it.',
    future: 'It is dated in the future.',
    key: 'It names a signing key we have not published.',
    nokeys: 'The final has not opened yet, so no badge has been issued.',
    window: 'Its date falls outside the time its signing key was in use.',
    signature: 'Its signature does not match its contents: it was changed after signing, or not signed by us.',
    unlisted: 'It is signed with our key, but it is not on our list of issued badges, so it was not issued by us.',
  };

  let keysPromise = null;
  function loadKeys() {
    if (!keysPromise) {
      keysPromise = fetch(me.dataset.keys, { cache: 'no-cache', credentials: 'omit', redirect: 'error' })
        .then((r) => (r.ok ? r.text() : null))
        .then((t) => (t === null ? null : parseKeys(t)))
        .catch(() => null);
      keysPromise.then((k) => { if (!k) keysPromise = null; });
    }
    return keysPromise;
  }

  async function askList(hash) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 8000);
    try {
      const r = await fetch(`${LISTS}?h=${hash}`, {
        method: 'GET', mode: 'cors', credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer', signal: ctl.signal,
      });
      const text = await r.text();
      return listState(r.status, text);
    } catch (_) {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  // The published lists, same origin. null for a file that did not load or
  // is not in the published form.
  async function readList(url) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 8000);
    try {
      const r = await fetch(url, { cache: 'no-cache', credentials: 'omit', redirect: 'error', signal: ctl.signal });
      return parseList(r.status, await r.text());
    } catch (_) {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
  async function askStatic(hash, iat) {
    const [issued, revoked] = await Promise.all([readList(ISSUED), readList(REVOKED)]);
    return staticState(issued, revoked, hash, iat);
  }

  function show(state, text, badge, how) {
    const [title, ic, fallback] = STATES[state];
    const box = $('[data-state]');
    box.className = `vstate vstate--${state}`;
    $('[data-state-icon]').setAttribute('href', `#${ic}`);
    $('[data-state-title]').textContent = title;
    $('[data-state-text]').textContent = text || fallback;
    const fields = $('[data-fields]');
    fields.hidden = !badge;
    for (const dd of fields.querySelectorAll('[data-field]')) dd.textContent = badge ? badge[dd.dataset.field] : '';
    const list = $('[data-how-list]');
    list.replaceChildren(...(how || []).map((t) => {
      const li = document.createElement('li');
      li.textContent = t;
      return li;
    }));
    $('[data-how]').hidden = !(how && how.length);
    result.hidden = false;
    $('[data-check-title]').textContent = 'Check another badge';
    $('[data-state-title]').focus({ preventScroll: true });
    result.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }

  let running = 0;
  async function run(raw) {
    const run_ = ++running;
    let jws = String(raw).trim();
    const link = /^https:\/\/signalith\.io\/learn\/badge\/#(.*)$/s.exec(jws);
    if (link) jws = link[1];
    busy.textContent = 'Checking…';
    checkBtn.disabled = true;
    try {
      const subtle = window.crypto && window.crypto.subtle;
      if (!subtle) {
        show('unsupported');
        return;
      }
      const keys = await loadKeys();
      if (run_ !== running) return;
      if (!keys) {
        show('error', 'This page could not load the list of our badge keys from this site. Check your connection and try again.');
        return;
      }
      const c = await checkBadge(jws, keys, Math.floor(Date.now() / 1000), subtle);
      if (run_ !== running) return;
      if (c.state !== 'signed') {
        show(c.state, c.state === 'notours' ? WHY[c.why] : '');
        return;
      }
      busy.textContent = 'Checking our list of issued badges…';
      // Both sources at once: the live list decides when it can answer,
      // the published copies when it cannot, and revoked in either wins.
      const [live, stat] = await Promise.all([askList(c.hash), askStatic(c.hash, c.iat)]);
      if (run_ !== running) return;
      const v = verdict(c, lookup(live, stat));
      const how = [
        `Signature: valid, made with our key ${c.kid} (${c.keyStatus}).`,
        `Issued list on learn.signalith.io: ${live === null ? 'could not be reached' : { issued: 'issued, not revoked', revoked: 'revoked', unknown: 'not found', unavailable: 'not available right now' }[live]}.`,
        `Published lists on this site: ${stat === null ? 'could not be read, or older than the badge' : { issued: 'issued, not revoked', revoked: 'revoked', unknown: 'not found' }[stat]}.`,
        `Badge hash (SHA-256): ${c.hash}`,
      ];
      if (c.keyStatus === 'compromised') how.splice(1, 0, 'That key was later marked compromised; the badge is dated before that, so the issued list alone decides.');
      if (v === 'notours') {
        show('notours', WHY.unlisted, null, how);
      } else if (v === 'keyunchecked') {
        show('error', 'It names a signing key we have marked as compromised, so only our list of issued badges can say whether we made it, and this page could not check that list, on learn.signalith.io or in the copy this site publishes. Until it can, it does not stand for a pass. Try again later.', null, how);
      } else {
        const b = c.badge;
        show(v, '', { name: b.name, date: b.date, course: `Signalith Fundamentals (${b.course}, version ${b.courseVersion})`, statement: b.statement }, how);
      }
    } catch (_) {
      show('error', 'Something went wrong while checking. Try again.');
    } finally {
      if (run_ === running) {
        busy.textContent = '';
        checkBtn.disabled = false;
      }
    }
  }

  checkBtn.addEventListener('click', () => {
    if (input.value.trim()) run(input.value);
    else input.focus();
  });
  $('[data-choose]').addEventListener('click', () => file.click());
  file.addEventListener('change', async () => {
    const f = file.files && file.files[0];
    file.value = '';
    if (!f) return;
    if (f.size > MAX_JWS + 64) {
      show('notours', WHY.size);
      return;
    }
    const text = await f.text();
    input.value = text.trim();
    run(text);
  });

  // A badge link carries the badge in the fragment, which never reaches a
  // server. Read it, then take it out of the address bar and history.
  function fromHash() {
    if (location.hash.length <= 1) return;
    const jws = location.hash.slice(1);
    history.replaceState(null, '', location.pathname + location.search);
    run(jws.length > MAX_JWS ? 'x'.repeat(MAX_JWS + 1) : jws);
  }
  window.addEventListener('hashchange', fromHash);
  fromHash();
})();
