// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Signalith web UI. Plain JavaScript, no build step, so the server can
// embed it and run on Windows and Linux without Node.
'use strict';

const $ = (id) => document.getElementById(id);
// el builds an element. Text children and text attributes go through
// showText and visibleText, so characters that hide or disguise text are
// shown wherever data appears.
const el = (tag, attrs = {}, ...children) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') n.className = v;
    else if (BOOL_ATTRS.has(k) && (v === false || v == null)) continue; // disabled: false leaves it enabled
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, TEXT_ATTRS.has(k) ? visibleText(v) : v);
  }
  for (const c of children) {
    if (c == null) continue;
    n.append(c instanceof Node ? c : showText(String(c)));
  }
  return n;
};
const TEXT_ATTRS = new Set(['title', 'aria-label', 'data-label']);
// BOOL_ATTRS are on whenever present, whatever their value: false leaves
// them out.
const BOOL_ATTRS = new Set(['disabled', 'hidden', 'checked', 'required', 'readonly', 'open', 'selected', 'multiple']);

// ---------- hidden characters ----------
// Some Unicode characters are invisible or reorder the text around them:
// U+202E makes "invoice\u202Efdp.exe" look like "invoiceexe.pdf", and a
// zero-width space makes "adm\u200Bin" look like "admin". Anyone who can get
// text into a log can use them to disguise a file name, user or address, so
// the UI shows them as a small visible marker such as ⟨U+202E⟩ instead. The
// data itself is unchanged: searches and filters use the real value.
const HIDDEN_CHAR = /[\0-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb]|\ud834[\udd73-\udd7a]|\udb40[\udc00-\udc7f\udd00-\uddef]/;
const HIDDEN_CHARS = new RegExp(HIDDEN_CHAR.source, 'g');
const HIDDEN_NAMES = {
  0x00: 'null', 0x08: 'backspace', 0x1b: 'escape', 0x7f: 'delete', 0xad: 'soft hyphen', 0x61c: 'Arabic letter mark',
  0x200b: 'zero-width space', 0x200c: 'zero-width non-joiner', 0x200d: 'zero-width joiner',
  0x200e: 'left-to-right mark', 0x200f: 'right-to-left mark', 0x2028: 'line separator', 0x2029: 'paragraph separator',
  0x202a: 'left-to-right embedding', 0x202b: 'right-to-left embedding', 0x202c: 'pop directional formatting',
  0x202d: 'left-to-right override', 0x202e: 'right-to-left override', 0x2060: 'word joiner',
  0x2066: 'left-to-right isolate', 0x2067: 'right-to-left isolate', 0x2068: 'first strong isolate', 0x2069: 'pop directional isolate',
  0x3164: 'Hangul filler', 0xfeff: 'zero-width no-break space',
};
const hiddenCode = (ch) => 'U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');

// splitHidden returns s as [text, hidden, text, hidden, ..., text], or
// null when nothing in it needs showing. Joiners and variation selectors
// are part of emoji and of Persian, Arabic and Indic writing, so they are
// shown only next to plain ASCII text, where they have no business.
function splitHidden(s) {
  if (!HIDDEN_CHAR.test(s)) return null;
  const parts = [];
  let last = 0;
  for (const m of s.matchAll(HIDDEN_CHARS)) {
    const ch = m[0];
    const i = m.index;
    const c = ch.charCodeAt(0);
    const prev = s.charCodeAt(i - 1);
    const next = s.charCodeAt(i + ch.length);
    if ((c === 0x200c || c === 0x200d) && prev > 0x7f && next > 0x7f) continue;
    if (c >= 0xfe00 && c <= 0xfe0f && prev > 0x7f) continue;
    parts.push(s.slice(last, i), ch);
    last = i + ch.length;
  }
  if (!parts.length) return null;
  parts.push(s.slice(last));
  return parts;
}

// visibleText returns s with hidden characters written as ⟨U+202E⟩, for
// places that hold plain text only: tooltips, labels and the page title.
function visibleText(s) {
  const parts = splitHidden(String(s));
  return parts ? parts.map((p, i) => (i % 2 ? '⟨' + hiddenCode(p) + '⟩' : p)).join('') : s;
}

// showText returns a text node for s, or a fragment with each hidden
// character as a marked ⟨U+202E⟩ whose tooltip names it.
function showText(s) {
  const parts = splitHidden(s);
  if (!parts) return document.createTextNode(s);
  const frag = document.createDocumentFragment();
  parts.forEach((p, i) => {
    if (i % 2 === 0) {
      if (p) frag.append(document.createTextNode(p));
      return;
    }
    const code = hiddenCode(p);
    const name = HIDDEN_NAMES[p.codePointAt(0)];
    const mark = document.createElement('span');
    mark.className = 'hidden-char';
    mark.title = `Hidden character ${code}${name ? ' (' + name + ')' : ''}. It is shown because it can disguise text.`;
    mark.textContent = '⟨' + code + '⟩';
    frag.append(mark);
  });
  return frag;
}

// icon returns an inline SVG for symbol #i-NAME in the sprite at the top of
// index.html, for example icon('search') or icon('x', 'icon--sm').
function icon(name, extraClass) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('class', 'icon' + (extraClass ? ' ' + extraClass : ''));
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(ns, 'use');
  use.setAttribute('href', '#i-' + name);
  svg.append(use);
  return svg;
}

// ago describes a past time briefly: just now, 5m ago, 3h ago, 2d ago.
function ago(t) {
  const s = (Date.now() - new Date(t).getTime()) / 1000;
  if (!isFinite(s)) return '';
  if (s < 60) return 'just now';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ago';
  return Math.floor(s / 86400) + 'd ago';
}

// looksLikeIP says whether a value is an IPv4 or IPv6 address, so pages
// draw the same globe icon for an address wherever it appears.
const looksLikeIP = (v) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || /^[0-9a-f]*:[0-9a-f:]+$/i.test(v);

// api calls the Signalith API. Paths are relative to the page so the UI
// works behind a proxy; a signed-out session goes to the sign-in page and
// comes back here afterwards.
// A session that ended (idle timeout, maximum age, ended by an admin, a
// password change) signs out as the Sign out button does, so the next
// person to sign in on this browser does not get this user's last query
// or page; a password change or two-step setup the server asks for keeps
// the same user and their state.
let signingIn = false;
const toSignIn = (change, mfa, reauth) => {
  if (signingIn) return;
  signingIn = true;
  if (!change && !mfa) clearUserStorage();
  // reason=ended has the sign-in page say why it is shown, without
  // saying which kind of end it was; sso_error=reauth says a single
  // sign-on session ended because two-step sign-in is now checked.
  const why = reauth ? 'sso_error=reauth&' : 'reason=ended&';
  location.assign('login?' + (change ? 'change=1&' : '') + (mfa ? 'mfa=setup&' : '') + (change || mfa ? '' : why) + 'next=' + encodeURIComponent(location.pathname + location.search + location.hash));
};
// A request made with no one using the page in the last few seconds,
// such as a refresh on a timer, is marked as background so the server does
// not count it as activity: an unattended tab still signs out after the
// idle timeout (Settings > Sign out after).
let lastInput = Date.now();
for (const ev of ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart', 'input', 'scroll']) {
  addEventListener(ev, () => { lastInput = Date.now(); }, { capture: true, passive: true });
}
const backgroundAfter = 10000;

// Behind a load balancer, each request may reach another server. Every
// answer says how far its server has read the shared settings
// (X-Signalith-Config, "<index id>.<number>"); the page keeps the highest
// it has seen, also across reloads, and sends it back, so a server that is
// behind catches up before it answers, and a change saved through one
// server is never shown as the old value by the next. A server that could
// not catch up in time says so (X-Signalith-Stale), and a read is asked
// again once. Every answer also carries the server's build token: a page
// from another build reloads once to match it (see apiVersion).
const PAGE_VERSION = (document.querySelector('meta[name="signalith-version"]') || {}).content || '';
const CONFIG_KEY = 'signalith.config';
const configSeen = (() => {
  try { return JSON.parse(sessionStorage.getItem(CONFIG_KEY)) || {}; } catch (_) { return {}; }
})(); // { id: the config index's id, seq: the highest number seen in it }
function noteConfig(resp) {
  const t = resp.headers.get('X-Signalith-Config') || '';
  const i = t.lastIndexOf('.');
  if (i <= 0) return;
  const id = t.slice(0, i);
  const seq = Number(t.slice(i + 1));
  if (!Number.isFinite(seq)) return;
  // Another id: the shared settings' index was made again, so the
  // numbers start over.
  if (id === configSeen.id && seq <= configSeen.seq) return;
  configSeen.id = id;
  configSeen.seq = seq;
  try { sessionStorage.setItem(CONFIG_KEY, JSON.stringify(configSeen)); } catch (_) { /* storage may be blocked */ }
}

// apiVersion reloads the page once when a server of another version
// answered, so the page and the API match. A second mismatch within 2
// minutes of that reload means servers of both versions answer (an
// upgrade under way): the page says so once instead of reloading again.
const VERSION_KEY = 'signalith.versionReload';
let versionNoted = false;
// The page and the header carry the build token, not the version (the
// sign-in page is public); a server from before build tokens sends only
// X-Signalith-Version, which never matches a token, as it should not.
function apiVersion(resp) {
  const v = resp.headers.get('X-Signalith-Build') || resp.headers.get('X-Signalith-Version');
  if (!v || !PAGE_VERSION || v === PAGE_VERSION || versionNoted) return;
  versionNoted = true;
  let last = 0;
  try { last = Number(sessionStorage.getItem(VERSION_KEY)) || 0; } catch (_) { last = Date.now(); }
  if (Date.now() - last > 120000) {
    try { sessionStorage.setItem(VERSION_KEY, String(Date.now())); } catch (_) { /* no reload without a guard */ }
    location.reload();
    return;
  }
  if (typeof toast === 'function') {
    toast('Some pages may not work until every server runs the same version. This page came from a server of another version than the one that just answered.', null,
      { tone: 'warning', title: 'Signalith is being upgraded' });
  }
}

// apiRaw makes a request with the headers every page sends and returns
// the response as it is: for uploads, streams and text that api() does
// not handle. Paths are relative to the page.
// viewerZone is the browser's IANA time zone, which searches use for @d,
// timechart days, bin and strftime; empty (UTC) when the browser has none.
function viewerZone() {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) { return ''; }
}

async function apiRaw(path, opts) {
  opts = opts || {};
  const method = (opts.method || 'GET').toUpperCase();
  const send = () => {
    const headers = new Headers(opts.headers || {});
    if (configSeen.id) headers.set('X-Signalith-Config-Min', configSeen.id + '.' + configSeen.seq);
    // The tenant this page shows: the server refuses the request if the
    // session has moved to another since (a switch in another tab).
    if (pageTenant) headers.set('X-Signalith-Tenant', pageTenant);
    // fetch fails with the browser's own words ("Failed to fetch", "Load
    // failed", "NetworkError when attempting…"): say it plainly instead.
    // A cancelled request keeps its AbortError, which callers look for.
    return fetch(path.replace(/^\//, ''), { ...opts, headers }).catch((e) => {
      if (e && e.name === 'AbortError') throw e;
      const err = new Error('Signalith could not be reached. Check your connection, then try again.');
      err.status = 0;
      err.code = 'unreachable';
      throw err;
    });
  };
  let resp = await send();
  noteConfig(resp);
  // Only a read is asked again: a change was made already.
  if (resp.headers.get('X-Signalith-Stale') === '1' && (method === 'GET' || method === 'HEAD') && !(opts.signal && opts.signal.aborted)) {
    resp = await send();
    noteConfig(resp);
  }
  apiVersion(resp);
  return resp;
}

// plainStatus says what an answer with no message of its own means (a
// proxy's or load balancer's page, not this server's JSON).
function plainStatus(status) {
  if (status === 401) return 'Your session ended. Sign in again to continue.';
  if (status === 403) return 'Your account can’t do that here.';
  if (status === 404) return 'That was not found. It may have been removed.';
  if (status === 413) return 'That is too large for the server to take.';
  if (status === 429) return 'Too many requests just now. Wait a moment, then try again.';
  if (status >= 500) return 'The server could not answer just now. Try again in a moment; if it keeps happening, an admin can check the server log.';
  return 'The request did not work (HTTP ' + status + '). Try again.';
}

// installLineError says why a pasted line could not be made. A "not
// found" with no message of Signalith's own came from a reverse proxy in
// front of it that closes the route, not from a removed item.
function installLineError(e, route) {
  if (e && e.status === 404 && !(e.data && e.data.error)) {
    return 'Something in front of Signalith, such as a reverse proxy, answered “not found” for ' + route +
      ', so the line could not be made. Let ' + route + ' through to Signalith, or open this page at Signalith’s own address.';
  }
  return (e && e.message) || plainStatus(0);
}

async function api(path, body, method, extraHeaders, signal) {
  const headers = { ...(extraHeaders || {}) };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (document.hidden || Date.now() - lastInput > backgroundAfter) headers['X-Signalith-Background'] = '1';
  const opts = body === undefined ? { method: method || 'GET', headers } : {
    method: method || 'POST', headers, body: JSON.stringify(body),
  };
  if (signal) opts.signal = signal;
  const resp = await apiRaw(path, opts);
  const data = await resp.json().catch(() => ({}));
  // A sensitive change asks for the password or code again (users.js);
  // once given, the request is sent once more.
  if (resp.status === 403 && data.code === 'recheck_required' && typeof window.confirmIdentity === 'function' && !(extraHeaders && extraHeaders['X-Signalith-Rechecked'])) {
    if (await window.confirmIdentity(data)) return api(path, body, method, { ...(extraHeaders || {}), 'X-Signalith-Rechecked': '1' }, signal);
    data.error = 'Nothing was changed: the change needs your password or code.';
  }
  if (resp.status === 401) toSignIn(false, false, data.code === 'sso_reauth');
  // A temporary password must be replaced first; the sign-in page asks for it.
  if (resp.status === 403 && data.code === 'password_change_required') toSignIn(true);
  // Two-step sign-in is required and not set up yet; the sign-in page sets it up.
  if (resp.status === 403 && data.code === 'mfa_setup_required') toSignIn(false, true);
  if (resp.status === 403 && data.code === 'forbidden') {
    // An admin changed this user's role since the page loaded: reload, so
    // every page, menu and button matches the new role at once.
    if (data.role && me && data.role !== me.role) roleChanged(data.role);
    else if (typeof toast === 'function') toast(data.error, null, { tone: 'danger', title: 'Your role can’t do that' });
  }
  if ((resp.status === 409 || resp.status === 503) && data.code === 'tenant_unavailable') tenantUnavailable(resp.status, data.error);
  if (resp.status === 409 && data.code === 'tenant_changed') tenantMoved(data.active);
  // The server could not check the session just now (it restarted while
  // OpenSearch was slow): the session still stands, so the page stays.
  if (resp.status === 503 && data.code === 'session_unchecked') sessionUnchecked(data.error);
  if (!resp.ok) {
    const err = new Error(data.error || plainStatus(resp.status));
    err.status = resp.status;
    err.pos = data.pos;
    err.problems = data.problems;
    err.code = data.code;
    err.field = data.field;
    err.fields = data.fields; // setting name -> problem, to mark form fields
    err.data = data;
    throw err;
  }
  return data;
}

// sessionUnchecked says, at most once in 30 seconds, that the
// server could not check the session; the request can be tried again.
let sessionNoted = false;
function sessionUnchecked(text) {
  if (sessionNoted) return;
  sessionNoted = true;
  setTimeout(() => { sessionNoted = false; }, 30000);
  if (typeof toast === 'function') toast(sentence(text || 'Signalith can’t check your sign-in right now.'), null, { tone: 'danger', title: 'Try again in a few seconds' });
}

// pageTenant is the tenant this page was loaded for (from api/me), sent
// with every request. A switch in another tab moves the whole session,
// so this tab must not go on reading and writing the new tenant's data
// under the old one's name (WF3-02): the server refuses such requests,
// and a switch tells the other tabs at once.
let pageTenant = '';
let tenantMovedShown = false;
const tenantChannel = typeof BroadcastChannel === 'function' ? new BroadcastChannel('signalith-tenant') : null;
if (tenantChannel) tenantChannel.onmessage = (ev) => { if (ev.data && ev.data.active && pageTenant && ev.data.active !== pageTenant) tenantMoved(ev.data.active); };
// tenantMoved asks for a reload, which shows the tenant the session works
// in now; until then nothing on the page is sent.
function tenantMoved(active) {
  if (tenantMovedShown || reloading || typeof modalDialog !== 'function') return;
  tenantMovedShown = true;
  const d = modalDialog('tenant-moved');
  d.onclick = null; // only Reload closes it
  d.addEventListener('cancel', (ev) => ev.preventDefault());
  const go = el('button', { type: 'button', class: 'btn btn--primary', onclick: () => { reloading = true; location.reload(); } }, icon('refresh-cw'), 'Reload this page');
  const where = active && active !== 'default' ? `tenant ${active}` : 'the default tenant';
  fill(d, el('div', { class: 'modal__head' }, el('div', {},
    el('h2', { class: 'modal__title', id: 'tenant-moved-title' }, 'You switched tenants in another tab'),
    el('p', { class: 'modal__desc' }, `You now work in ${where}, but this page still shows ${pageTenant === 'default' ? 'the default tenant' : 'tenant ' + pageTenant}. Reload it to see the tenant you work in, so nothing is read or saved in the wrong one.`))),
  el('div', { class: 'modal__foot' }, go));
  if (!d.open) d.showModal();
  go.focus();
}

// tenantUnavailable tells that the tenant the session works in can't be
// used. 409: it was turned off, and the server moved the session back to
// the default tenant, so the page reloads once to show that tenant's data
// and says why afterwards. 503: the tenant isn't running on the server
// that answered (another server of a cluster); the page says so once.
const TENANT_NOTE_KEY = 'signalith.tenantGone';
let tenantNoted = false;
function tenantUnavailable(status, text) {
  if (tenantNoted || reloading) return;
  tenantNoted = true;
  const msg = sentence(text || 'The tenant you were working in can’t be used now.');
  if (status === 409) {
    let last = 0;
    try { last = Number(JSON.parse(sessionStorage.getItem(TENANT_NOTE_KEY) || '{}').at) || 0; } catch (_) { last = Date.now(); }
    // A second refusal soon after the reload is not reloaded again.
    if (Date.now() - last > 30000) {
      try {
        sessionStorage.setItem(TENANT_NOTE_KEY, JSON.stringify({ at: Date.now(), text: msg }));
        reloading = true;
        location.reload();
        return;
      } catch (_) { /* no reload without a guard */ }
    }
  }
  if (typeof toast === 'function') toast(msg, null, { tone: 'danger', title: 'This tenant can’t be used now' });
}

// followRequest follows work this server asked of the server that runs
// the background jobs (a feed download, a retention run): api/requests/
// <id> every 1.5 seconds, calling onState with each new state (queued,
// running), until it is done or failed, or after 10 minutes. It returns
// the request as last read.
async function followRequest(id, onState) {
  const until = Date.now() + 10 * 60000;
  let last = '';
  let req = null;
  while (Date.now() < until) {
    try {
      req = await api('api/requests/' + encodeURIComponent(id));
    } catch (e) {
      if (e.status === 404) return null;
    }
    if (req && req.state !== last) {
      last = req.state;
      if (onState) onState(req);
    }
    if (req && (req.state === 'done' || req.state === 'failed')) return req;
    await new Promise((r) => setTimeout(r, 1500));
  }
  return req;
}

// ---------- the signed-in user and roles ----------
// me is the reply of api/me. Controls a role cannot use carry
// data-min-role="analyst" or "admin", and CSS hides them unless
// <body data-role> is high enough; code asks can(role). Until the role is
// known every such control stays hidden. The server still decides: a
// refused request shows its message as a toast (see api above).
const ROLE_RANK = { viewer: 1, analyst: 2, admin: 3 };
let me = null;
const can = (role) => !!me && (ROLE_RANK[me.role] || 0) >= (ROLE_RANK[role] || 3);
function setRole(role) {
  if (me) me.role = role;
  document.body.dataset.role = role;
  refreshSecTabs();
}
// roleChanged reloads the app for a new role, and says why once it has.
const ROLE_NOTE_KEY = 'signalith.roleChanged';
// RECOVERY_NOTE_KEY is the sign-in page's note, after a sign-in with a
// recovery code, of the user and how many codes are left.
const RECOVERY_NOTE_KEY = 'signalith.recovery-left';
let reloading = false;
function roleChanged(role) {
  if (reloading) return;
  reloading = true;
  try { sessionStorage.setItem(ROLE_NOTE_KEY, role); } catch (_) { /* storage may be blocked */ }
  location.reload();
}
// Pages about the server itself (Settings > Server, Servers, Security,
// Audit, sign-in setup, tenants and the like) carry data-provider-only:
// only the provider's own users may open them. <body data-scope> is
// "provider" for them and "tenant" for a user who belongs to a tenant,
// and CSS hides such controls unless it is "provider" (see
// docs/multi-tenant.md). The server refuses them to tenant users anyway.
const inTenant = () => !!me && !!me.tenant;
const providerOnly = (name) => !!document.querySelector(`.nav__item[data-page="${name}"][data-provider-only]`);
function setScope(m) {
  document.body.dataset.scope = m.tenant ? 'tenant' : 'provider';
  refreshSecTabs();
  if (!m.tenant) return;
  // Settings at the foot of the sidebar opens the first Settings page a
  // tenant user may open, as Server is the provider's.
  const first = [...document.querySelectorAll('#set-tabs .set-tab[data-page]')].find((t) => pageAllowed(t.dataset.page));
  document.querySelectorAll('[data-settings-home]').forEach((home) => {
    if (!first) return;
    home.dataset.page = first.dataset.page;
    home.href = '#' + first.dataset.page;
  });
}
// meReady resolves once api/me has answered (to null if it failed).
// A server that could not check the session yet is asked again a few
// times before the page gives up.
async function fetchMe(tries) {
  try {
    return await api('api/me');
  } catch (err) {
    if (err.status !== 503 || err.code !== 'session_unchecked' || tries <= 1) throw err;
    await new Promise((resolve) => setTimeout(resolve, 3000));
    return fetchMe(tries - 1);
  }
}
// freshStorage is true when this browser's stored state belonged to
// someone else and was just removed (see claimUserStorage).
let freshStorage = false;
const meReady = fetchMe(5).then((m) => {
  if (m.must_change_password) { toSignIn(true); return m; }
  if (m.must_setup_mfa) { toSignIn(false, true); return m; }
  const name = m.username || m.user || '';
  // The sign-in page's note on recovery codes is read before
  // claimUserStorage, which clears this tab's storage in a new browser or
  // after signing out, and only for the user it names.
  let left = null;
  try {
    const r = JSON.parse(sessionStorage.getItem(RECOVERY_NOTE_KEY) || 'null');
    sessionStorage.removeItem(RECOVERY_NOTE_KEY);
    if (r && typeof r.left === 'number' && r.user === name) left = r.left;
  } catch (_) { /* ignore */ }
  freshStorage = claimUserStorage(name);
  me = m;
  pageTenant = m.active_tenant || '';
  setRole(m.role);
  setScope(m);
  initPins();
  showUser(m);
  // The role note is left by this user's own page just before it reloaded
  // (setRole), so claimUserStorage removes it only when someone else
  // signed in since.
  let note = null;
  try { note = sessionStorage.getItem(ROLE_NOTE_KEY); sessionStorage.removeItem(ROLE_NOTE_KEY); } catch (_) { /* ignore */ }
  if (note && typeof toast === 'function') {
    toast(`An admin changed your role to ${m.role_label || m.role}. The page reloaded to match.`, null, { title: 'Your role changed' });
  }
  let gone = null;
  try { gone = JSON.parse(sessionStorage.getItem(TENANT_NOTE_KEY) || 'null'); } catch (_) { /* ignore */ }
  if (gone && gone.text && typeof toast === 'function') {
    // Left in place (with the text gone) so a refusal right after this
    // reload does not reload again.
    try { sessionStorage.setItem(TENANT_NOTE_KEY, JSON.stringify({ at: gone.at })); } catch (_) { /* ignore */ }
    toast(gone.text, null, { tone: 'danger', title: 'The tenant you were in was turned off' });
  }
  if (left !== null && typeof toast === 'function') {
    // Signed in with a recovery code.
    const n = Number(left);
    toast(n > 0 ? `You have ${n} recovery code${n === 1 ? '' : 's'} left. Make new ones under Two-step sign-in in the account menu.`
      : 'That was your last recovery code. Make new ones under Two-step sign-in in the account menu.', null,
    { title: 'You signed in with a recovery code', tone: n > 0 ? undefined : 'danger' });
  }
  return m;
}).catch(() => null);

// pageRole is the least role a page needs ('' for any), from its nav item.
function pageRole(name) {
  // Not Settings at the foot of the sidebar: for a tenant it points at the
  // first Settings page they may open, which needs no more than that page.
  const item = document.querySelector(`.nav__item[data-page="${name}"][data-min-role]:not([data-settings-home])`);
  return item ? item.dataset.minRole : '';
}
const pageAllowed = (name) => (!pageRole(name) || can(pageRole(name))) && !(inTenant() && providerOnly(name));

// ---------- app shell: navigation ----------
// Each page is a <section id="page-NAME" class="page">; its nav item
// (.nav__item[data-page=NAME]) gives the title and group shown in the top
// bar. The URL hash names the page, so links and Back work.
const appEl = $('app');
const narrow = matchMedia('(max-width: 960px)');
let currentPage = null;

function pageInfo(name) {
  const item = document.querySelector(`.nav__item[data-page="${name}"]`);
  const group = item && item.closest('.nav__group');
  return { title: item ? item.querySelector('span').textContent : name, group: group ? group.dataset.group : 'Help' };
}

// selectPage shows a page without loading its data. The Settings pages
// (the nav group shown only to the jump box) are all marked by Settings
// at the foot of the sidebar, and switch with the tabs above them.
function selectPage(name) {
  currentPage = name;
  const { title, group } = pageInfo(name);
  const inSettings = group === 'Settings';
  document.querySelectorAll('.nav__item[data-page], .set-tab[data-page]').forEach((a) => {
    const here = 'settingsHome' in a.dataset ? inSettings : a.dataset.page === name && !a.closest('.nav__group--jump');
    if (here) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  syncSettingsTabs(inSettings);
  syncSections(name, group);
  document.querySelectorAll('.page').forEach((p) => p.classList.toggle('active', p.id === 'page-' + name));
  // Health has its own strip button, so its crumb names no section.
  const ownButton = !!document.querySelector(`#rail .rail__item[data-standalone][data-page="${name}"]`);
  $('crumb-group').textContent = ownButton ? '' : group;
  $('crumb-group').classList.toggle('hidden', ownButton);
  $('crumb-group').nextElementSibling.classList.toggle('hidden', ownButton);
  $('crumb-page').textContent = title;
  document.title = title + ' · Signalith';
}

// syncSections marks the open section on the menu strip and the phone
// tab bar, and shows the pages of that section as tabs above the page.
// The tabs are copies of the section's items in the full list (#nav), so
// role and scope rules hide the same ones.
function syncSections(name, group) {
  // A page with its own strip button (Health, or one the user pinned)
  // marks that button rather than its section's.
  const own = document.querySelector(`#rail .rail__item[data-page="${name}"]:not([data-section])`);
  document.querySelectorAll('#rail .rail__item[data-page]').forEach((a) => {
    if (own ? a === own : a.dataset.section === group) a.setAttribute('aria-current', 'true');
    else a.removeAttribute('aria-current');
  });
  document.querySelectorAll('#tabbar .tabbar__item[data-page]').forEach((a) => {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  const bar = $('sec-tabs');
  const list = $('sec-tabs-list');
  const g = [...document.querySelectorAll('#nav .nav__group:not(.nav__group--jump)')].find((x) => x.dataset.group === group);
  // Every page of the section gets a tab; the role and scope rules in the
  // stylesheet hide the ones this user cannot open (role and scope can be
  // learnt after the first page shows, so no filtering here).
  const items = g ? [...g.querySelectorAll('.nav__item[data-page]')] : [];
  if (list.dataset.group !== group) {
    list.dataset.group = group;
    list.replaceChildren(...items.map((a) => {
      const tab = el('a', { class: 'sec-tab', href: '#' + a.dataset.page, 'data-page': a.dataset.page });
      for (const k of ['minRole', 'providerOnly']) if (k in a.dataset) tab.dataset[k] = a.dataset[k];
      const ic = a.querySelector('svg');
      if (ic) tab.append(ic.cloneNode(true));
      tab.append(el('span', {}, a.querySelector('span').textContent));
      const count = a.querySelector('.nav__count');
      if (count) tab.append(mirrorCount(count));
      return tab;
    }));
  }
  list.querySelectorAll('.sec-tab').forEach((t) => {
    if (t.dataset.page === name) t.setAttribute('aria-current', 'page');
    else t.removeAttribute('aria-current');
  });
  refreshSecTabs();
  const cur = list.querySelector('.sec-tab[aria-current]');
  if (cur && list.scrollWidth > list.clientWidth) cur.scrollIntoView({ block: 'nearest', inline: 'nearest' });
}
// refreshSecTabs hides the tab row when this user can open fewer than two
// pages of the section; it runs again once the role and scope are known.
function refreshSecTabs() {
  const tabs = [...document.querySelectorAll('#sec-tabs-list .sec-tab[data-page]')];
  $('sec-tabs').classList.toggle('hidden', tabs.filter((t) => pageAllowed(t.dataset.page)).length < 2);
}
// ---------- pinned pages ----------
// Each user may pin up to MAX_PINS pages from the All pages panel. Pinned
// pages get a button on the menu strip and take the first places on the
// phone's tab bar. Pins are kept in this browser only, under a hash of the
// user's name, outside the signalith.* keys that signing out clears; they hold
// page names alone, and only names of pages in the panel are read back.
const MAX_PINS = 5;
const pinItem = (page) => document.querySelector(`#nav .nav__group:not(.nav__group--jump) .nav__item[data-page="${page}"]`);
// The key names the user by a SHA-256 hash of the username, so a shared
// browser does not list who signed in there.
let pinKeyValue = '';
const pinKey = () => pinKeyValue;
async function initPins() {
  const u = me && (me.username || me.user);
  pinKeyValue = '';
  if (u && window.crypto && crypto.subtle) {
    try {
      const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(u)));
      pinKeyValue = 'signalith-pins:' + [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
    } catch (_) { /* no pins without a key */ }
  }
  renderPins();
}
function readPins() {
  const k = pinKey();
  if (!k) return [];
  try {
    const v = JSON.parse(localStorage.getItem(k) || '[]');
    if (!Array.isArray(v)) return [];
    return [...new Set(v.filter((x) => typeof x === 'string' && /^[a-z-]{1,40}$/.test(x) && pinItem(x)))].slice(0, MAX_PINS);
  } catch (_) { return []; }
}
function writePins(list) {
  const k = pinKey();
  if (!k) return;
  try { if (list.length) localStorage.setItem(k, JSON.stringify(list)); else localStorage.removeItem(k); } catch (_) { /* storage may be blocked */ }
}
function copyGate(from, to) {
  for (const k of ['minRole', 'providerOnly']) if (k in from.dataset) to.dataset[k] = from.dataset[k];
}
const pinLabel = (a) => a.querySelector('span').textContent.trim();
function renderPins() {
  const pins = readPins().filter((p) => pageAllowed(p));
  // the strip
  const box = $('rail-pins');
  box.replaceChildren(...pins.map((p) => {
    const a = pinItem(p);
    const b = el('a', { class: 'rail__item rail__item--pin', href: '#' + p, 'data-page': p, title: pinLabel(a) });
    copyGate(a, b);
    const ic = a.querySelector('svg');
    if (ic) b.append(ic.cloneNode(true));
    b.append(el('span', {}, pinLabel(a)));
    return b;
  }));
  box.classList.toggle('hidden', !pins.length);
  // the phone tab bar: pinned pages first, then the usual ones, four in all
  const bar = $('tabbar');
  bar.querySelectorAll('.tabbar__item--pin').forEach((x) => x.remove());
  const defaults = [...bar.querySelectorAll('.tabbar__item[data-default]')];
  const shown = new Set(pins.slice(0, 4));
  let room = 4 - shown.size;
  defaults.forEach((d) => {
    const keep = !shown.has(d.dataset.page) && room > 0;
    if (keep) room--;
    d.classList.toggle('hidden', !keep);
  });
  const first = defaults[0];
  pins.slice(0, 4).forEach((p) => {
    const a = pinItem(p);
    const t = el('a', { class: 'tabbar__item tabbar__item--pin', href: '#' + p, 'data-page': p });
    copyGate(a, t);
    const ic = a.querySelector('svg');
    if (ic) t.append(ic.cloneNode(true));
    t.append(el('span', {}, pinLabel(a)));
    bar.insertBefore(t, first);
  });
  // the panel's pin buttons
  const all = readPins();
  document.querySelectorAll('#nav .nav__pin').forEach((btn) => {
    const on = all.includes(btn.dataset.page);
    btn.setAttribute('aria-pressed', String(on));
    btn.setAttribute('aria-label', (on ? 'Unpin ' : 'Pin ') + btn.dataset.label + (on ? ' from the menu strip' : ' to the menu strip'));
    btn.title = on ? 'Unpin' : 'Pin to the menu strip';
  });
  if (currentPage) syncSections(currentPage, pageInfo(currentPage).group);
}
// Each page in the panel gets a pin button beside its link (a button may
// not sit inside a link), in a row that carries the link's role rules.
document.querySelectorAll('#nav .nav__group:not(.nav__group--jump) .nav__item[data-page]').forEach((a) => {
  const row = el('div', { class: 'nav__row' });
  copyGate(a, row);
  a.replaceWith(row);
  const btn = el('button', { type: 'button', class: 'nav__pin', 'data-page': a.dataset.page, 'data-label': pinLabel(a), 'aria-pressed': 'false' });
  btn.append(icon('pin'));
  row.append(a, btn);
  btn.addEventListener('click', () => {
    const list = readPins();
    const i = list.indexOf(a.dataset.page);
    if (i >= 0) list.splice(i, 1);
    else if (list.length >= MAX_PINS) {
      if (typeof toast === 'function') toast(`Unpin a page first: the strip holds ${MAX_PINS} pinned pages.`, null, { title: 'Strip is full' });
      return;
    } else list.push(a.dataset.page);
    writePins(list);
    renderPins();
  });
});

// mirrorCount returns a count badge that follows another one (the full
// list keeps the real counts, which other code updates by id).
function mirrorCount(src) {
  const copy = el('span', { class: 'nav__count', 'aria-hidden': 'true' });
  const sync = () => {
    copy.textContent = src.textContent;
    copy.classList.toggle('hidden', src.classList.contains('hidden'));
    if ('critical' in src.dataset) copy.dataset.critical = ''; else delete copy.dataset.critical;
  };
  sync();
  new MutationObserver(sync).observe(src, { attributes: true, childList: true, characterData: true, subtree: true });
  return copy;
}
// The strip's dots: criticals in the findings queue (Monitor) and things
// to fix in Settings, following the counts in the full list.
function watchRailDot(srcId, dotId, needCritical) {
  const src = $(srcId);
  const dot = $(dotId);
  if (!src || !dot) return;
  const sync = () => dot.classList.toggle('hidden', src.classList.contains('hidden') || !src.textContent.trim() || (needCritical && !('critical' in src.dataset)));
  sync();
  new MutationObserver(sync).observe(src, { attributes: true, childList: true, characterData: true, subtree: true });
}
watchRailDot('open-count', 'rail-dot-monitor', true);
watchRailDot('settings-count', 'rail-dot-settings', false);

// syncSettingsTabs shows the Settings tabs above a Settings page, when the
// role may open more than one of them, and keeps the open one in view
// where the row scrolls sideways (in a narrow window).
function syncSettingsTabs(inSettings) {
  const bar = $('set-tabs');
  const tabs = [...bar.querySelectorAll('.set-tab[data-page]')].filter((t) => pageAllowed(t.dataset.page));
  bar.classList.toggle('hidden', !inSettings || tabs.length < 2);
  const list = bar.querySelector('.set-tabs__list');
  wireSettingsTabs(bar, list);
  const cur = tabs.find((t) => t.hasAttribute('aria-current'));
  if (inSettings && cur) revealSettingsTab(list, cur, true);
  syncSettingsTabEdges(bar, list);
  // A provider admin working in a tenant is told whether this page is the
  // tenant's own or the whole install's (UI-ADM-19).
  const scope = $('set-scope');
  const working = me && !me.tenant && pageTenant && pageTenant !== 'default';
  scope.classList.toggle('hidden', !(inSettings && cur && working));
  if (inSettings && cur && working) {
    const t = ($('tenant-name') && $('tenant-name').textContent.trim()) || pageTenant;
    scope.replaceChildren(icon(providerOnly(cur.dataset.page) ? 'globe' : 'layers', 'icon--sm'),
      providerOnly(cur.dataset.page) ? 'For every tenant: this page is about the whole install.' : `For ${t} only.`);
  }
}

// revealSettingsTab scrolls the row, when it scrolls, so the tab is
// fully in view clear of the faded edges.
function revealSettingsTab(list, tab, instant) {
  if (list.scrollWidth <= list.clientWidth) return;
  const left = tab.offsetLeft - 52;
  const right = tab.offsetLeft + tab.offsetWidth + 52;
  let to = null;
  if (left < list.scrollLeft) to = left;
  else if (right > list.scrollLeft + list.clientWidth) to = right - list.clientWidth;
  if (to !== null) list.scrollTo({ left: Math.max(0, to), behavior: instant ? 'instant' : undefined });
}

// syncSettingsTabEdges marks each edge of the row that has tabs out of
// view: it fades there, and with a mouse shows an arrow button.
function syncSettingsTabEdges(bar, list) {
  const scrolls = !bar.classList.contains('hidden') && list.scrollWidth > list.clientWidth + 1;
  const prev = scrolls && list.scrollLeft > 1;
  const more = scrolls && list.scrollLeft + list.clientWidth < list.scrollWidth - 1;
  list.classList.toggle('has-prev', prev);
  list.classList.toggle('has-more', more);
  bar.querySelector('.set-tabs__arrow--prev').hidden = !prev;
  bar.querySelector('.set-tabs__arrow--next').hidden = !more;
}

// wireSettingsTabs adds, once, what keeps the row's edges up to date and
// lets a mouse move it: the arrow buttons step it by most of its width,
// and an up-and-down wheel scrolls it sideways. A tab focused from the
// keyboard is scrolled fully into view.
function wireSettingsTabs(bar, list) {
  if (list.dataset.wired) return;
  list.dataset.wired = '1';
  const sync = () => syncSettingsTabEdges(bar, list);
  list.addEventListener('scroll', sync, { passive: true });
  if (typeof ResizeObserver === 'function') new ResizeObserver(sync).observe(list);
  else window.addEventListener('resize', sync);
  bar.querySelectorAll('.set-tabs__arrow').forEach((b) => b.addEventListener('click', () => {
    list.scrollBy({ left: Number(b.dataset.dir) * Math.max(120, list.clientWidth * 0.7) });
  }));
  list.addEventListener('wheel', (e) => {
    if (list.scrollWidth <= list.clientWidth || e.ctrlKey || Math.abs(e.deltaX) >= Math.abs(e.deltaY)) return;
    const step = e.deltaMode === 1 ? e.deltaY * 16 : e.deltaY;
    const room = step < 0 ? list.scrollLeft > 0 : list.scrollLeft + list.clientWidth < list.scrollWidth - 1;
    if (!room) return;
    e.preventDefault();
    list.scrollBy({ left: step, behavior: 'instant' });
  }, { passive: false });
  list.addEventListener('focusin', (e) => {
    const tab = e.target.closest('.set-tab');
    if (tab) revealSettingsTab(list, tab);
  });
}

// leaveGuards can keep the current page open, as the Settings page does
// while it has unsaved changes: a guard that returns false has stopped
// the switch, and opens the page itself (with opts.force) if the person
// still wants to leave.
const leaveGuards = [];

// showPage opens a page and loads its data. opts.replace keeps the
// current history entry instead of adding one.
const OWN_QUERY = new Set(['cases', 'findings', 'search', 'dashboards']);
function showPage(name, opts = {}) {
  if (!$('page-' + name)) return;
  if (!pageAllowed(name)) {
    const who = pageRole(name) === 'admin' ? 'admins' : 'analysts and admins';
    const { title, group } = pageInfo(name);
    const what = group === 'Settings' ? `Settings > ${title}` : title;
    const why = inTenant() && providerOnly(name) ? `${what} is about the server itself, which your provider manages.` : `${what} is only for ${who}.`;
    if (me && typeof toast === 'function') toast(why, null, { tone: 'danger' });
    name = 'search';
    opts = { ...opts, replace: true };
  }
  if (currentPage && name !== currentPage && !opts.force && leaveGuards.some((g) => g(currentPage, name, opts) === false)) {
    // Back or a link may already have changed the address: put it back.
    if (location.hash !== '#' + currentPage) {
      try { history.replaceState(null, '', '#' + currentPage); } catch (_) { /* sandboxed */ }
    }
    return;
  }
  const switching = name !== currentPage;
  // A dialog left open on the page being hidden would keep the whole app
  // inert while showing nothing (for example after Back), so close it.
  if (switching) document.querySelectorAll(`.page:not(#page-${name}) dialog[open]`).forEach((d) => d.close());
  selectPage(name);
  // Picking a page in the phone drawer: focus goes to the new page's title,
  // not to the drawer that just closed.
  const fromDrawer = appEl.hasAttribute('data-nav-open');
  setNavOpen(false);
  if (fromDrawer) $('crumb-page').focus({ preventScroll: true });
  // Pages that keep what is open in the address (#cases?id=…) keep it.
  const ownQuery = OWN_QUERY.has(name) && location.hash.startsWith('#' + name + '?');
  if (location.hash !== '#' + name && !ownQuery) {
    try { history[opts.replace || hashSource ? 'replaceState' : 'pushState'](null, '', '#' + name); } catch (_) { /* sandboxed */ }
  }
  hashSource = false;
  if (switching) window.scrollTo(0, 0);
  if (name === 'data') { setSourcePicking(false); loadDataSource(); if (typeof loadSampleCard === 'function') loadSampleCard(); }
  if (name === 'health') loadHealth();
  if (typeof onPageShown === 'function') onPageShown(name);
  try { localStorage.setItem('signalith.page', name); } catch (_) { /* storage may be blocked */ }
}

// pageFromHash reads the page from the address. Add data takes the source
// to show, as in #data?source=antivirus; it is selected here and the
// address goes back to #data once the page opens. Hunting notebooks take
// the notebook to open, as in #notebooks?id=NB-20261016-..., which
// notebooks.js picks up from hashNotebook, and Investigations the case to
// open, as in #cases?id=…, which cases.js picks up from hashCase.
let hashSource = false;
// pageQuery is the rest of an address such as #storyline?type=user&object=bob,
// for the page to read when it opens (and clear).
let pageQuery = '';
let hashNotebook = null;
let hashCase = '';
// copyLink copies the address of something on a page (#findings?id=…),
// which opens it for anyone who signs in and may see it.
function copyLink(hash) {
  const url = location.href.split('#')[0] + hash;
  const shown = () => { if (typeof toast === 'function') toast(url, null, { title: 'Copy this link' }); };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(url).then(() => { if (typeof toast === 'function') toast('Link copied.'); }, shown);
  } else shown();
}

function pageFromHash() {
  let name = location.hash.slice(1);
  let query = '';
  const q = name.indexOf('?');
  if (q >= 0) [name, query] = [name.slice(0, q), name.slice(q + 1)];
  try { name = decodeURIComponent(name); } catch (_) { return null; }
  if (!name || !$('page-' + name)) return null;
  hashSource = name === 'data' && pickDataSource(new URLSearchParams(query).get('source') || '');
  pageQuery = name === 'data' ? '' : query;
  if (name === 'notebooks') {
    hashNotebook = new URLSearchParams(query).get('id') || null;
    hashSource = !!hashNotebook;
  }
  hashCase = name === 'cases' ? (new URLSearchParams(query).get('id') || '').slice(0, 200) : '';
  return name;
}
const followHash = () => {
  const name = pageFromHash();
  if (name && (name !== currentPage || hashSource || hashCase)) showPage(name, { replace: true });
};
window.addEventListener('hashchange', followHash);
window.addEventListener('popstate', followHash);

// Links to pages (nav items, the logo, the health card) switch in place.
document.addEventListener('click', (ev) => {
  const link = ev.target.closest('a[data-page]');
  if (!link || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
  ev.preventDefault();
  showPage(link.dataset.page);
});

// ---------- app shell: phone drawer ----------
function setNavOpen(open) {
  appEl.toggleAttribute('data-nav-open', open);
  for (const id of ['rail-all', 'tabbar-more']) $(id).setAttribute('aria-expanded', String(open));
  syncDrawer();
}
// Off screen, the closed drawer must not take keyboard focus; while it is
// open, the page behind the scrim must not either.
const mainEl = document.querySelector('.main');
function syncDrawer() {
  const open = appEl.hasAttribute('data-nav-open');
  // an open slide-over inspector keeps the sidebar inert too (see below)
  // The full list is a panel over the page at every width.
  $('sidebar').inert = !open || $('sidebar').hasAttribute('data-inspect-inert');
  mainEl.inert = open;
  $('rail').inert = open || $('rail').hasAttribute('data-inspect-inert');
}
$('crumb-page').tabIndex = -1;
narrow.addEventListener('change', syncDrawer);
syncDrawer();
// All pages (menu strip) and More (phone
// tab bar) open the full list with the jump box.
let navOpener = 'rail-all';
for (const id of ['rail-all', 'tabbar-more']) {
  $(id).addEventListener('click', () => {
    navOpener = id;
    setNavOpen(true);
    $('jump').focus();
  });
}
// The skip link moves focus to the page without changing the address,
// which names the page.
$('skip-link').addEventListener('click', (ev) => {
  ev.preventDefault();
  $('content').focus();
});

// focusOpener puts focus back on whichever button opened the full list,
// or on one that is shown at this width.
function focusOpener() {
  const b = [$(navOpener), $('rail-all'), $('tabbar-more')].find((x) => x && x.offsetParent);
  if (b) b.focus();
}
document.querySelectorAll('[data-nav-close]').forEach((b) => b.addEventListener('click', () => {
  setNavOpen(false);
  focusOpener();
}));
// The scrim sits behind the drawer and behind slide-over inspectors
// (.app[data-inspect]); clicking it closes both.
$('scrim').addEventListener('click', () => {
  setNavOpen(false);
  appEl.removeAttribute('data-inspect');
});

// ---------- app shell: slide-over inspectors ----------
// Below 1360px an open inspector (.app[data-inspect]) slides over the page
// behind a scrim, so it is modal: everything around it is made inert and
// Tab stays in the panel. Dialogs (and the toast, outside .app) stay usable.
const slideOver = matchMedia('(max-width: 1359px)');
function syncInspectInert() {
  document.querySelectorAll('[data-inspect-inert]').forEach((n) => { n.inert = false; n.removeAttribute('data-inspect-inert'); });
  const panel = slideOver.matches && appEl.hasAttribute('data-inspect') && document.querySelector('.page.active .inspector:not([hidden]):not(.hidden)');
  if (panel) {
    const mark = (n) => {
      if (n.inert || n.matches('dialog, .scrim, script, template, datalist')) return;
      if (n.querySelector('dialog')) { for (const c of n.children) mark(c); return; }
      n.inert = true;
      n.setAttribute('data-inspect-inert', '');
    };
    for (let n = panel; n !== appEl && n.parentElement; n = n.parentElement) {
      for (const sib of n.parentElement.children) if (sib !== n) mark(sib);
    }
  }
  syncDrawer();
}
new MutationObserver(syncInspectInert).observe(appEl, { attributes: true, attributeFilter: ['data-inspect'] });
slideOver.addEventListener('change', syncInspectInert);

// ---------- app shell: side panel size ----------
// Every panel that opens at the side (the inspectors, a server's panel) can
// be made wider: drag its left edge (or focus the edge and use the arrow
// keys; a double click goes back to the normal width), or use the expand
// button in its bar to fill the page and back. Each panel keeps its own
// size in this browser. On a phone the panel already fills the screen, so
// neither control shows.
const PANEL_MIN = 320;
const PANEL_LIST_MIN = 560;   // a docked panel leaves the list beside it this much (app.css .split)
const panelPhone = matchMedia('(max-width: 640px)');
function sidePanel(panel, key) {
  if (panel.dataset.panelKey) return;
  panel.dataset.panelKey = key;
  const store = 'signalith.panel.' + key;
  let pref = {};
  try { pref = JSON.parse(localStorage.getItem(store)) || {}; } catch (_) { /* storage may be blocked */ }
  const save = () => { try { localStorage.setItem(store, JSON.stringify(pref)); } catch (_) { /* storage may be blocked */ } };
  const split = () => (panel.parentElement && panel.parentElement.classList.contains('split') ? panel.parentElement : null);
  const docked = () => !!split() && !slideOver.matches;
  const maxW = () => {
    const s = split();
    const w = docked() ? s.getBoundingClientRect().width - PANEL_LIST_MIN - 16 : window.innerWidth - 16;
    return Math.max(PANEL_MIN, Math.round(w));
  };
  const btn = el('button', { class: 'btn btn--ghost btn--icon btn--sm panel-size', type: 'button', onclick: () => {
    pref.wide = !pref.wide;
    save();
    apply();
  } });
  const grip = el('div', { class: 'panel-grip', role: 'separator', tabindex: '0', 'aria-orientation': 'vertical',
    'aria-label': 'Panel width', title: 'Drag to resize; double-click for the normal width' });
  function apply() {
    const wide = !!pref.wide;
    for (const n of [panel, split()]) {
      if (!n) continue;
      n.toggleAttribute('data-panel-wide', wide);
      if (pref.w) n.style.setProperty('--panel-w', pref.w + 'px'); else n.style.removeProperty('--panel-w');
    }
    const label = wide ? 'Restore panel width' : 'Expand panel';
    btn.replaceChildren(icon(wide ? 'minimize-2' : 'maximize-2'));
    btn.setAttribute('aria-label', label);
    btn.title = label;
    btn.setAttribute('aria-pressed', String(wide));
    grip.hidden = wide;
    grip.setAttribute('aria-valuemin', String(PANEL_MIN));
    grip.setAttribute('aria-valuemax', String(maxW()));
    grip.setAttribute('aria-valuenow', String(Math.round(panel.getBoundingClientRect().width) || pref.w || PANEL_MIN));
  }
  // crowded: the list beside a docked panel no longer fits and would spill under it
  const crowded = () => {
    const s = docked() && split();
    const list = s && [...s.children].find((c) => c !== panel);
    return !!list && list.scrollWidth > list.clientWidth + 1;
  };
  const setW = (w) => {
    const floor = Math.min(Math.round(w), pref.w || PANEL_MIN);
    pref.w = Math.min(maxW(), Math.max(PANEL_MIN, Math.round(w)));
    pref.wide = false;
    apply();
    while (crowded() && pref.w - 8 >= floor) { pref.w -= 8; apply(); }
  };
  grip.addEventListener('pointerdown', (ev) => {
    if (ev.button !== 0) return;
    ev.preventDefault();
    grip.setPointerCapture(ev.pointerId);
    const right = panel.getBoundingClientRect().right;
    document.documentElement.classList.add('panel-resizing');
    const move = (e) => setW(right - e.clientX);
    const up = () => {
      grip.removeEventListener('pointermove', move);
      document.documentElement.classList.remove('panel-resizing');
      save();
    };
    grip.addEventListener('pointermove', move);
    grip.addEventListener('pointerup', up, { once: true });
    grip.addEventListener('pointercancel', up, { once: true });
  });
  grip.addEventListener('dblclick', () => {
    delete pref.w;
    pref.wide = false;
    save();
    apply();
  });
  grip.addEventListener('keydown', (ev) => {
    const now = panel.getBoundingClientRect().width;
    const to = { ArrowLeft: now + 32, ArrowRight: now - 32, Home: PANEL_MIN, End: maxW() }[ev.key];
    if (to === undefined) return;
    ev.preventDefault();
    setW(to);
    save();
  });
  // Pages redraw their panels, so the controls go back in whenever they are missing.
  const place = () => {
    if (!grip.isConnected) panel.append(grip);
    if (btn.isConnected && panel.contains(btn)) return;
    const bar = panel.querySelector(':scope > .inspector__bar, :scope > .modal__head');
    if (!bar) return;
    const close = bar.querySelector(':scope > .modal__close') || bar.lastElementChild;
    bar.insertBefore(btn, close);
    apply();
  };
  new MutationObserver(place).observe(panel, { childList: true });
  place();
  apply();
}
[['f-detail', 'finding'], ['d-detail', 'detection'], ['r-detail', 'risk'], ['ti-detail', 'indicator']].forEach(([id, key]) => {
  if ($(id)) sidePanel($(id), key);
});

// ---------- app shell: scroll boxes a keyboard can reach ----------
// A table or code block wider than the screen scrolls sideways in its
// box. When it does, the box takes focus (so arrow keys scroll it) and is
// a named region; when it fits, it is left out of the Tab order.
const SCROLL_BOXES = '.table-wrap, pre.mt-snippet, pre.code-block';
function markScrollBox(box) {
  const scrolls = box.scrollWidth > box.clientWidth + 1;
  if (scrolls && !box.hasAttribute('tabindex')) {
    const t = box.querySelector('table');
    const cap = t && (t.getAttribute('aria-label') || (t.caption && t.caption.textContent));
    const sec = box.closest('section, .card, .page');
    const head = sec && sec.querySelector('h1, h2, h3, h4');
    box.setAttribute('tabindex', '0');
    box.setAttribute('role', 'region');
    box.setAttribute('aria-label', (cap || (head && head.textContent) || 'Table').trim() + ', scrolls sideways');
    box.dataset.scrollBox = '';
  } else if (!scrolls && 'scrollBox' in box.dataset) {
    ['tabindex', 'role', 'aria-label', 'data-scroll-box'].forEach((a) => box.removeAttribute(a));
  }
}
let scrollBoxTimer = null;
const markScrollBoxes = () => {
  if (scrollBoxTimer) return;
  scrollBoxTimer = setTimeout(() => { scrollBoxTimer = null; document.querySelectorAll(SCROLL_BOXES).forEach(markScrollBox); }, 300);
};
new MutationObserver(markScrollBoxes).observe(document.body, { childList: true, subtree: true });
addEventListener('resize', markScrollBoxes);
addEventListener('hashchange', markScrollBoxes);

// ---------- app shell: page jumper ----------
// Typing in the sidebar box filters the nav; Enter opens the first match.
// Ctrl+K (Cmd+K on a Mac), or / when not typing, focuses it.
const JUMP_WORDS = {
  dashboards: 'home overview posture charts', findings: 'alerts incidents queue triage', cases: 'cases investigations',
  risk: 'risk scores', storyline: 'attack story kill chain timeline graph mitre att&ck tactics intrusion entities incident', vulns: 'vulnerabilities cve scan scanner nmap ports open services patch exposure kev exploited', search: 'query events logs hunt', intel: 'threat intel ioc indicators feeds',
  detections: 'rules sigma alerts', coverage: 'mitre attack matrix techniques tactics',
  compliance: 'compliance audit auditor evidence report controls framework nist 800-53 cis pci dss iso 27001 hipaa soc 2 soc2 nis2 nis 2 gdpr dsgvo rgpd privacy personal data breach notification eu', assets: 'hosts users identities cmdb priority',
  data: 'ingest agents fluent bit sources onboarding syslog firewall switch router cisco wazuh ossec alerts sample demo test data try example zeek suricata ids ips network sensor span mirror pfsense opnsense security onion', retention: 'retention rotation archive restore delete storage disk guard policies',
  health: 'status opensearch ingest', sources: 'data sources feeds log sources hosts senders silent quiet stopped volume events per minute eps last event', help: 'help syntax language commands',
  servers: 'cluster nodes servers background jobs leader failover standby readyz',
  tenants: 'tenants customers organizations clients msp mssp multi-tenant switch',
  users: 'accounts people roles permissions ldap active directory sign-in passwords',
  notify: 'notifications alerts email slack teams webhook smtp channels rules paging',
  respond: 'response actions respond block ip firewall opnsense pfsense webhook shuffle script isolate disable account soar playbook',
  playbooks: 'playbooks automation soar workflow runbook automatic response steps',
  approvals: 'approvals approve reject pending waiting playbook runs',
  sensors: 'network sensors zeek suricata ids rules tuning disable threshold suppress local rules sid packet drops capture span mirror',
  baselines: 'ueba behavior behaviour baselines anomaly anomalies first seen rare new country unusual hour impossible travel data volume exfiltration',
  lookuptables: 'lookup lookups tables csv reference owners enrichment context',
  security: 'hardening encryption certificate authority ca tls https keys permissions bitlocker luks',
  settings: 'configuration config server opensearch syslog listen address port tls certificate ai assistant model api key restart yaml',
};
const jump = $('jump');
$('jump-key').textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? '\u2318K' : 'Ctrl K';

function jumpMatches() {
  const q = jump.value.trim().toLowerCase();
  const hits = [];
  document.querySelectorAll('#sidebar .nav__item[data-page]').forEach((a) => {
    const words = [a.textContent, a.dataset.page, JUMP_WORDS[a.dataset.page] || ''].join(' ').toLowerCase();
    // The Settings pages show one by one only while something is typed;
    // Settings itself then stands aside for them.
    const shown = q ? !('settingsHome' in a.dataset) : !a.closest('.nav__group--jump');
    const hit = shown && pageAllowed(a.dataset.page) && (!q || words.includes(q));
    a.classList.toggle('hidden', !hit);
    if (hit) hits.push(a);
  });
  document.querySelectorAll('#sidebar .nav__group').forEach((g) => g.classList.toggle('hidden', !g.querySelector('.nav__item:not(.hidden)')));
  $('jump-empty').classList.toggle('hidden', hits.length > 0);
  // Enter opens the best match: a page named exactly what was typed, then
  // one whose name starts with it, then one with a word that does, then
  // the rest in nav order. It is marked, so Enter's target is visible.
  const rank = (a) => {
    const t = a.textContent.trim().toLowerCase();
    if (t === q) return 0;
    if (t.startsWith(q)) return 1;
    if (t.split(/[\s&,]+/).some((w) => w.startsWith(q))) return 2;
    return 3;
  };
  const best = q ? hits.reduce((b, a) => (rank(a) < rank(b) ? a : b), hits[0]) : null;
  document.querySelectorAll('#sidebar .nav__item.is-best').forEach((a) => a.classList.remove('is-best'));
  if (best) best.classList.add('is-best');
  // Screen readers hear how many pages match, once typing pauses.
  clearTimeout(jumpSayTimer);
  jumpSayTimer = setTimeout(() => {
    $('jump-count').textContent = !q ? '' : hits.length === 0 ? 'No page matches.'
      : `${hits.length} ${hits.length === 1 ? 'page matches' : 'pages match'}. Enter opens ${best.textContent.trim()}.`;
  }, 400);
  return q && best ? [best, ...hits.filter((a) => a !== best)] : hits;
}
let jumpSayTimer = null;
function clearJump() {
  jump.value = '';
  jumpMatches();
}
jump.addEventListener('input', jumpMatches);
jump.addEventListener('keydown', (ev) => {
  if (ev.key === 'Enter') {
    ev.preventDefault();
    const first = jumpMatches()[0];
    if (first) {
      clearJump();
      jump.blur();
      showPage(first.dataset.page);
    }
  } else if (ev.key === 'ArrowDown') {
    const first = visibleNavItems()[0];
    if (first) { ev.preventDefault(); first.focus(); }
  } else if (ev.key === 'Escape') {
    ev.stopPropagation();
    // An empty box closes the All pages panel it opened with.
    if (jump.value) clearJump();
    else if (appEl.hasAttribute('data-nav-open')) { setNavOpen(false); focusOpener(); }
    else jump.blur();
  }
});
// Up and Down move through the pages shown while something is typed; Up
// from the first goes back to the box.
const visibleNavItems = () => [...document.querySelectorAll('#sidebar .nav__item[data-page]:not(.hidden)')].filter((a) => !a.closest('.nav__group.hidden'));
$('nav').addEventListener('keydown', (ev) => {
  if (!jump.value || (ev.key !== 'ArrowDown' && ev.key !== 'ArrowUp')) return;
  const items = visibleNavItems();
  const i = items.indexOf(document.activeElement);
  if (i < 0) return;
  ev.preventDefault();
  if (ev.key === 'ArrowUp' && i === 0) jump.focus();
  else (items[i + (ev.key === 'ArrowDown' ? 1 : -1)] || items[i]).focus();
});
jump.addEventListener('blur', () => { setTimeout(() => { if (document.activeElement !== jump && !$('sidebar').contains(document.activeElement)) clearJump(); }, 150); });

function focusJump() {
  setNavOpen(true);
  jump.focus();
  jump.select();
}
const isTyping = (t) => !!(t && t.closest && t.closest('input, textarea, select, [contenteditable]:not([contenteditable="false"])'));

// ---------- app shell: theme ----------
// The saved choice lives under signalith.theme (see assets/theme.js);
// no saved choice follows the system setting.
function setTheme(t) {
  const root = document.documentElement;
  if (t) root.dataset.theme = t; else delete root.dataset.theme;
  try {
    if (t) localStorage.setItem('signalith.theme', t); else localStorage.removeItem('signalith.theme');
  } catch (_) { /* storage may be blocked */ }
  syncThemeButtons();
}
function syncThemeButtons() {
  const t = document.documentElement.dataset.theme || '';
  document.querySelectorAll('[data-set-theme]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.setTheme === t)));
}
const prefersDark = matchMedia('(prefers-color-scheme: dark)');
document.querySelectorAll('[data-theme-toggle]').forEach((b) => b.addEventListener('click', () => {
  const t = document.documentElement.dataset.theme;
  setTheme((t ? t === 'dark' : prefersDark.matches) ? 'light' : 'dark');
}));
document.querySelectorAll('[data-set-theme]').forEach((b) => b.addEventListener('click', () => setTheme(b.dataset.setTheme)));
syncThemeButtons();

// ---------- app shell: stored settings ----------
// Display preferences stay in this browser after signing out. Everything
// else stored under signalith.* (the last query, its time range, the last
// page) belongs to whoever is signed in, so signing out removes it.
const KEEP_ON_SIGN_OUT = new Set(['signalith.theme', 'signalith.builder', 'signalith.agentServer', 'signalith.serversUpgradeNote',
  'signalith.dashRange', 'signalith.dashAuto', 'signalith.dashRefresh']);
function clearUserStorage() {
  try {
    const keys = [];
    for (let i = 0; i < localStorage.length; i++) keys.push(localStorage.key(i));
    keys.filter((k) => k && k.startsWith('signalith.') && !KEEP_ON_SIGN_OUT.has(k)).forEach((k) => localStorage.removeItem(k));
    sessionStorage.clear();
  } catch (_) { /* storage may be blocked */ }
}
// claimUserStorage keys what is stored to the user signed in: the
// username is kept beside it (signalith.user), and when someone else
// signs in on this browser, say after a session that ended with the tab
// closed, the last user's state is removed first. It says whether it was.
const USER_STORAGE_KEY = 'signalith.user';
function claimUserStorage(name) {
  try {
    const was = localStorage.getItem(USER_STORAGE_KEY);
    const other = was !== name;
    if (other) clearUserStorage();
    localStorage.setItem(USER_STORAGE_KEY, name);
    return other;
  } catch (_) { return false; /* storage may be blocked */ }
}

// ---------- app shell: menus and keys ----------
// details.menu closes on a click outside it, on Esc, and when Tab moves
// focus out of it (a click on its plain header moves focus nowhere, so a
// focusout without a new target leaves it open).
document.addEventListener('click', (ev) => {
  document.querySelectorAll('details.menu[open]').forEach((d) => { if (!d.contains(ev.target)) d.removeAttribute('open'); });
});
document.addEventListener('focusout', (ev) => {
  const menu = ev.target.closest && ev.target.closest('details.menu[open]');
  if (menu && ev.relatedTarget && !menu.contains(ev.relatedTarget)) menu.removeAttribute('open');
});
// On a phone the pill rows scroll sideways; a pill that gets focus is
// brought fully into view (browsers leave a half-visible one where it is).
document.addEventListener('focusin', (ev) => {
  const pill = ev.target.parentElement && ev.target.parentElement.classList.contains('pills') ? ev.target : null;
  if (pill && pill.parentElement.scrollWidth > pill.parentElement.clientWidth) pill.scrollIntoView({ block: 'nearest', inline: 'nearest' });
});
document.addEventListener('keydown', (ev) => {
  if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && ev.key.toLowerCase() === 'k') {
    ev.preventDefault();
    focusJump();
    return;
  }
  if (ev.key === '/' && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !isTyping(ev.target) && !document.querySelector('dialog[open]')) {
    ev.preventDefault();
    focusJump();
    return;
  }
  if (ev.key !== 'Escape' || ev.defaultPrevented) return;
  const menu = document.querySelector('details.menu[open]');
  if (menu) {
    menu.removeAttribute('open');
    menu.querySelector('summary').focus();
  } else if (appEl.hasAttribute('data-nav-open')) {
    setNavOpen(false);
    focusOpener();
  } else if (appEl.hasAttribute('data-inspect')) {
    appEl.removeAttribute('data-inspect');
  }
});

// ---------- app shell: user menu ----------
// showUser fills the top bar and the account menu from api/me: the
// display name (or username), and the username and role under it.
const SOURCE_NOTE = { builtin: 'built-in account', directory: 'directory account', demo: 'public demo, read-only' };
function showUser(m) {
  const name = m.name || m.username || m.user || '';
  const initial = (name.replace(/^[^a-z0-9]+/i, '').charAt(0) || '?').toUpperCase();
  $('user-avatar').textContent = initial;
  $('user-avatar-lg').textContent = initial;
  $('user-name').textContent = name;
  $('user-menu-name').textContent = name;
  const meta = [m.name && m.name !== m.username ? m.username : '', m.role_label, SOURCE_NOTE[m.source] || ''].filter(Boolean);
  $('user-menu-meta').textContent = meta.join(' · ');
  $('user-menu').querySelector('summary').setAttribute('aria-label', `${name}, account menu, ${m.role_label || m.role}`);
  $('change-password').classList.toggle('hidden', !m.can_change_password);
  // Single sign-on users get the second step from where they sign in.
  $('mfa-open').classList.toggle('hidden', !['local', 'builtin', 'directory'].includes(m.source) || m.auth === 'token');
  $('mfa-hint').textContent = m.mfa ? 'On' : 'Off';
  // The browsers signed in as this user, for a session's own user.
  $('sessions-open').classList.toggle('hidden', m.auth !== 'session');
  // A browser that signed in with HTTP Basic auth keeps sending the
  // password, so signing out would not stick.
  const basic = m.auth === 'basic';
  $('sign-out').classList.toggle('hidden', basic);
  $('basic-note').classList.toggle('hidden', !basic);
  jumpMatches();
}
$('sign-out').addEventListener('click', async () => {
  $('sign-out').disabled = true;
  clearUserStorage();
  try { await apiRaw('api/logout', { method: 'POST' }); } catch (_) { /* the session ends when it expires */ }
  location.replace('login?signedout');
});

// About Signalith: who made it and where its code lives. The version
// comes from api/health (renderHealthCard). Esc, the close button and a
// click on the backdrop close it, and focus goes back to the account menu.
// The click must also start on the backdrop: a text selection dragged
// out past the card's edge ends with a click on the dialog itself.
const aboutBox = $('about');
let aboutPressedBackdrop = false;
$('about-open').addEventListener('click', () => {
  $('user-menu').removeAttribute('open');
  aboutBox.showModal();
});
aboutBox.querySelector('[data-close]').addEventListener('click', () => aboutBox.close());
aboutBox.addEventListener('pointerdown', (ev) => { aboutPressedBackdrop = ev.target === aboutBox; });
aboutBox.addEventListener('click', (ev) => { if (aboutPressedBackdrop && ev.target === aboutBox) aboutBox.close(); });
aboutBox.addEventListener('close', () => $('user-menu').querySelector('summary').focus());

// The other dialogs opened from the account menu (Change password,
// Signed-in sessions, Two-step sign-in, AI accounts) do the same: when the
// dialog closes and focus would fall to the page itself, it goes back to
// the account menu, so a keyboard user does not start again from the top.
// Close events don't bubble, so this listens in the capture phase.
let menuDialog = false;
$('user-menu').addEventListener('click', (ev) => { if (ev.target.closest('button')) menuDialog = true; });
document.addEventListener('close', (ev) => {
  if (!menuDialog || !(ev.target instanceof HTMLDialogElement)) return;
  setTimeout(() => {
    if (document.querySelector('dialog[open]')) return;
    menuDialog = false;
    const a = document.activeElement;
    if (!a || a === document.body) $('user-menu').querySelector('summary').focus();
  }, 0);
}, true);

// ---------- app shell: sidebar health ----------
// One calm line about OpenSearch and when the last event arrived; the
// dot turns amber or red when something needs a look on the Health page.
async function refreshHealthCard() {
  if (document.hidden) return;
  let h;
  try { h = await api('api/health'); } catch (_) { return; }
  renderHealthCard(h);
}
// OS_TROUBLE words what is wrong with OpenSearch, from the problem
// api/health and api/cluster give: how it turned Signalith away (status
// "refused"), or timeout (status "unreachable", but it was reached: it
// took the request and didn't answer in time). Each is [title for the
// Health card and the Servers page, short status, what it means].
const OS_TROUBLE = {
  timeout: ['OpenSearch didn’t answer in time', 'No answer in time', 'OpenSearch didn’t answer Signalith in time.'],
  // Not "not ready": it stays so until someone loads them.
  not_initialized: ['OpenSearch security not loaded', 'Security not loaded', 'OpenSearch is running, but its security settings aren’t loaded, so it refuses Signalith.'],
  busy: ['OpenSearch too busy', 'Too busy', 'OpenSearch is too busy to answer in time.'],
  auth: ['OpenSearch refuses the sign-in', 'Sign-in refused', 'OpenSearch refuses Signalith’s sign-in.'],
  forbidden: ['OpenSearch refuses Signalith', 'Not allowed', 'OpenSearch refuses Signalith’s requests.'],
  blocked: ['OpenSearch refuses writes', 'Refuses writes', 'OpenSearch refuses writes.'],
  unavailable: ['OpenSearch not ready', 'Not ready', 'OpenSearch isn’t ready.'],
};
// osProblem words a problem; any other refusal is an error answer.
const osProblem = (problem) => OS_TROUBLE[problem] || ['OpenSearch answers with an error', 'Answers with an error', 'OpenSearch answers Signalith with an error.'];
// osTitle is OpenSearch's state in a few words: "OpenSearch green",
// "OpenSearch unreachable", "OpenSearch too busy".
const osTitle = (os) => (os.status === 'refused' || os.problem === 'timeout' ? osProblem(os.problem)[0] : 'OpenSearch ' + (os.status || 'unknown'));
// osDetail is what a problem means, then what to do (for admins) or the
// error.
const osDetail = (os) => withCode([osProblem(os.problem)[2], os.advice || (os.error ? 'The error was: ' + os.error : '')].filter(Boolean).join(' '));

// docsRef is the version of the docs links go to: this release's tag,
// else main (renderHealthCard sets it).
let docsRef = 'main';
// withCode sets the commands and file names in a message from the server
// as code, so it is plain what to type, and links the docs it names: a
// list of text, <code> and <a> parts.
const CODE_IN_TEXT = /docker compose -f deploy\/docker\/docker-compose\.yml (?:up -d|logs opensearch(?:-security)?|exec opensearch sh snapshot\.sh [a-z]+)|securityadmin\.sh|\/var\/log\/opensearch|cluster\.blocks\.read_only|docs\/[a-z-]+\.md(?:#[a-z0-9-]+)?/g;
function withCode(text) {
  text = String(text);
  const parts = [];
  let last = 0;
  for (const m of text.matchAll(CODE_IN_TEXT)) {
    if (m.index > last) parts.push(text.slice(last, m.index));
    const code = el('code', {}, m[0]);
    parts.push(m[0].startsWith('docs/')
      ? el('a', { href: 'https://github.com/jrsamsanchez/signalith/blob/' + docsRef + '/' + m[0], target: '_blank', rel: 'noopener noreferrer' }, code)
      : code);
    last = m.index + m[0].length;
  }
  parts.push(text.slice(last));
  return parts;
}

function showVersion(v) {
  if (/^v\d+\.\d+\.\d+$/.test(v || '')) docsRef = v;
  if (!v) return;
  $('user-menu-version').textContent = v;
  $('about-version').textContent = 'Version ' + v;
  $('about-version').classList.remove('hidden');
}

// renderHealthCard draws the card from an api/health reply. The Health page
// passes its own replies here too, so the card and the page never disagree.
function renderHealthCard(h) {
  if (h.tenant) {
    // A tenant's users get no word on the provider's server (api/health
    // gives them the version only), so there is no card to show.
    $('health-card').classList.add('hidden');
    $('rail-health').classList.add('hidden');
    showVersion(h.version);
    return;
  }
  const os = h.opensearch || {};
  const ing = h.ingest || {};
  const warnings = h.warnings || [];
  const banners = h.cluster_banners || [];
  const failed = ing.failed || 0;
  // Yellow is normal on a single node, so only red, unreachable, failed
  // events, the servers' red problems or config warnings change the card.
  let state = '';
  let title = 'Healthy';
  if (!os.status || os.status === 'red' || os.status === 'unreachable' || os.status === 'refused') {
    // Too busy is amber, as on the Health page, unless something is down.
    state = os.status === 'refused' && os.problem === 'busy' && !banners.length ? 'warn' : 'down';
    title = osTitle(os);
  } else if (banners.length || (h.backup && h.backup.alert)) {
    // Late or failing scheduled snapshots are red too: a backup that
    // silently stopped is found when it is needed.
    state = 'down';
    title = 'Needs attention';
  } else if (failed > 0 || warnings.length || (h.backup && h.backup.warning)) {
    // An overdue scheduled snapshot is amber until it is late.
    state = 'warn';
    title = 'Needs attention';
  }
  const pulse = $('health-pulse');
  if (state) pulse.dataset.state = state; else delete pulse.dataset.state;
  const railPulse = $('rail-pulse');
  if (state) railPulse.dataset.state = state; else delete railPulse.dataset.state;
  $('rail-health').title = 'Health: ' + title;
  $('rail-health').setAttribute('aria-label', 'Health: ' + title);
  $('rail-health').classList.remove('hidden');
  $('health-title').textContent = title;
  // The counts are of events this server received since it started:
  // loaded sample data and events stored before a restart aren't in them.
  const sampleOn = typeof sampleInfo !== 'undefined' && sampleInfo && sampleInfo.loaded;
  const meta = [ing.last_seen ? 'Last event ' + ago(ing.last_seen) : sampleOn ? 'Sample data only, none received' : 'None received since start'];
  if (failed) meta.push(failed.toLocaleString() + ' failed');
  $('health-meta').textContent = meta.join(' · ');
  const card = $('health-card');
  card.title = visibleText([osTitle(os), os.error, ...banners, h.backup && h.backup.alert, h.backup && h.backup.warning, ...warnings].filter(Boolean).join('\n'));
  // The name starts with what the card shows, so voice control finds it.
  card.setAttribute('aria-label', `${title}, ${meta.join(', ')}. Health: ${osTitle(os)}`);
  card.classList.remove('hidden');
  showVersion(h.version);
  clusterBanner.list = banners;
  meReady.then(renderClusterBanner);
  renderSecurityCount(h.security);
}

// renderSecurityCount shows how many security checks are at risk on the
// Security menu item, for admins (api/health has it only for them), and
// only when there are any: needing attention or can't tell never shows
// outside the Security page.
function renderSecurityCount(sec) {
  const n = sec && sec.risk > 0 ? sec.risk : 0;
  // On the Security tab, and on Settings in the sidebar, which leads there.
  for (const count of [$('security-count'), $('settings-count')]) {
    if (!count) continue;
    count.classList.toggle('hidden', !n);
    const what = count.id === 'settings-count' ? ` security ${n === 1 ? 'check' : 'checks'} at risk` : ' at risk';
    count.replaceChildren(String(n), el('span', { class: 'sr-only' }, what));
    count.title = n ? `${n} security ${n === 1 ? 'check' : 'checks'} at risk` : '';
  }
}

// ---------- app shell: the servers' red problems ----------
// No server running detections, OpenSearch's disk full: everyone sees
// them on every page but Servers, which says the same at more length, and
// Health, which lists them among its own alerts. Admins get a link there;
// it says why and what to do.
const clusterBanner = { list: [], key: '' };
function renderClusterBanner() {
  const box = $('cluster-banner');
  const list = currentPage === 'servers' || currentPage === 'health' ? [] : clusterBanner.list;
  const key = list.join('\n') + '|' + can('admin');
  if (key === clusterBanner.key) return;
  clusterBanner.key = key;
  box.replaceChildren(...list.map((text) => el('div', { class: 'alert', 'data-tone': 'danger' }, icon('circle-alert'),
    el('p', {}, el('b', {}, text), ' ', can('admin')
      ? el('a', { href: '#servers', 'data-page': 'servers' }, 'See why on the Servers page')
      : 'An admin needs to look.'))));
  box.classList.toggle('hidden', !list.length);
}
refreshHealthCard();
setInterval(refreshHealthCard, 30000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refreshHealthCard(); });

// The first page: the URL hash, else the last page used, else the home
// page, Dashboards (where the logo goes too). Signing in always names one
// (see assets/login.js). No page is marked active in index.html, so none
// shows before this picks one: picking it now, before the first paint,
// means nothing flashes; its data loads once every script is in.
const HOME_PAGE = 'dashboards';
let firstPage = pageFromHash();
try { firstPage = firstPage || localStorage.getItem('signalith.page'); } catch (_) { /* ignore */ }
if (!firstPage || !$('page-' + firstPage)) firstPage = HOME_PAGE;
// A page only some roles may open waits for the role.
if (!pageRole(firstPage)) selectPage(firstPage);
// A page remembered for another user gives way to the home page.
document.addEventListener('DOMContentLoaded', () => meReady.then(() => {
  showPage(freshStorage && firstPage !== pageFromHash() ? HOME_PAGE : firstPage, { replace: true });
}));

// ---------- query text helpers ----------
// splitPipes returns [search, rest] split at the first | outside quotes.
function splitPipes(q) {
  let inQ = false;
  for (let i = 0; i < q.length; i++) {
    const c = q[i];
    if (c === '\\' && inQ) { i++; continue; }
    if (c === '"') inQ = !inQ;
    if (c === '|' && !inQ) return [q.slice(0, i), q.slice(i)];
  }
  return [q, ''];
}
// pipeSegments splits a query at every | outside quotes: the search, then
// one segment per command.
function pipeSegments(q) {
  const out = [];
  let inQ = false;
  let start = 0;
  for (let i = 0; i < q.length; i++) {
    const c = q[i];
    if (c === '\\' && inQ) { i++; continue; }
    if (c === '"') inQ = !inQ;
    if (c === '|' && !inQ) { out.push(q.slice(start, i)); start = i + 1; }
  }
  out.push(q.slice(start));
  return out;
}
const commandOf = (seg) => ((seg || '').trim().match(/^[a-z_]+/i) || [''])[0].toLowerCase();
// eventsPart returns the part of a query that picks the events a stats,
// top or timechart command summarises, or null when nothing summarises them.
function eventsPart(q) {
  const segs = pipeSegments(q);
  const i = segs.findIndex((s, n) => n > 0 && ['stats', 'timechart', 'top'].includes(commandOf(s)));
  // The events behind the numbers; an outputlookup among them wrote its
  // table already and is not run again.
  return i < 0 ? null : segs.slice(0, i).filter((s, n) => n === 0 || commandOf(s) !== 'outputlookup').map((s) => s.trim()).join('\n| ') || '*';
}
function quoteValue(v) {
  v = String(v);
  return /^[^\s|()=!<>,"]+$/.test(v) && !/^(AND|OR|NOT|IN)$/i.test(v) ? v : '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}
// ---------- drilldown: from a number to the events behind it ----------
// A drill (query.Drill on the server) is a query's search, the commands
// before its stats, top or timechart, and which result columns name event
// fields. drillTerm filters on one value; a missing value matches the
// events without the field.
function drillTerm(f, v) {
  if (v == null || v === '') return `NOT ${f}=*`;
  return f + '=' + filterValue(v);
}
// filterValue is a value as a search term reads it: a backslash, as in a
// Windows path or CORP\user, is only kept inside quotes.
function filterValue(v) {
  const s = String(v);
  return s.includes('\\') ? '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"' : quoteValue(s);
}
// drillQuery adds [field, value] filters to a drill: in the search, or in a
// where after the commands that make the fields.
function drillQuery(dr, pairs = []) {
  const terms = pairs.filter(([, v]) => v == null || typeof v !== 'object').map(([f, v]) => drillTerm(f, v));
  let search = dr.search || '';
  if (terms.length && !dr.where) search = [search, ...terms].filter(Boolean).join(' ');
  let q = (search || '*') + (dr.pipe || '');
  if (terms.length && dr.where) q += '\n| where ' + terms.join(' AND ');
  return q;
}
// drillBucket: the start and end of timechart row i, or null when the rows
// do not say how long a bucket is.
function drillBucket(rows, i) {
  if (i == null || !rows[i] || rows.length < 2) return null;
  const t = (k) => new Date(rows[k]._time).getTime();
  const start = t(i);
  const step = i + 1 < rows.length ? t(i + 1) - start : start - t(i - 1);
  if (!(step > 0)) return null;
  return [new Date(start).toISOString(), new Date(start + step - 1).toISOString()];
}
// drillTarget: the filters and time bucket behind the number in column col
// of row i of a summary.
function drillTarget(dr, res, i, col) {
  const rows = res.rows || [];
  if (res.kind === 'timechart') return { pairs: dr.series && col && col !== '_time' ? [[dr.series, col]] : [], bucket: drillBucket(rows, i) };
  const row = rows[i] || {};
  return { pairs: Object.entries(dr.fields || {}).filter(([c]) => (res.columns || []).includes(c)).map(([c, f]) => [f, row[c]]), bucket: null };
}
// drillEvent: the query for one row of an events result, by the values it
// shows (the caller searches its exact _time). Commands that only filter or
// shape the table are left out, so Search shows the whole event.
function drillEvent(dr, row, cols) {
  const pairs = cols.filter((c) => c !== '_time' && c !== '_raw').map((c) => [c, row[c]]);
  return drillQuery(dr.where ? dr : { search: dr.search }, pairs);
}

function addSearchTerm(term) {
  const [search, rest] = splitPipes($('query').value);
  let s = search.trim();
  if (s === '*' || s === '') s = term; else s = s + ' ' + term;
  setQuery(s + (rest ? '\n' + rest.trim() : ''));
  runSearch();
}
// newSearchFor starts a search for one term alone, as Splunk's "New
// search" does, keeping the time range written in the current search.
function newSearchFor(term) {
  const times = splitPipes($('query').value)[0].match(/\b(?:earliest|latest)\s*=\s*("[^"]*"|\S+)/gi) || [];
  setQuery([term, ...times].join(' '));
  runSearch();
}
function currentDatamodel() {
  const m = splitPipes($('query').value)[0].match(/datamodel\s*=\s*"?([\w-]+)"?/i);
  return m ? m[1] : '';
}
const isMac = /Mac|iPhone|iPad/.test(navigator.platform);

// ---------- query colouring ----------
// The query box is a textarea over a coloured copy of its text
// (#query-hl), so the analyst types plain text and still sees commands,
// functions, keywords and values apart. The Query guide uses the same
// colouring for its examples.
const lang = {
  commands: ['search', 'stats', 'eventstats', 'timechart', 'top', 'rare', 'where', 'eval', 'rex', 'dedup', 'fillnull', 'sort', 'head', 'table', 'rename', 'lookup', 'inputlookup', 'transaction', 'join', 'enrich', 'threatmatch', 'intel', 'streamstats', 'bin', 'bucket', 'fields', 'regex', 'makeresults', 'append', 'appendpipe', 'tstats', 'chart', 'xyseries', 'untable', 'spath', 'mvexpand', 'makemv', 'reverse', 'addtotals', 'addcoltotals', 'convert', 'tail', 'uniq', 'fromjson', 'nomv', 'mvcombine', 'strcat', 'rangemap', 'fieldformat', 'foreach', 'replace', 'xmlkv', 'iplocation', 'map', 'accum', 'delta', 'autoregress', 'fieldsummary', 'transpose', 'filldown', 'addinfo', 'trendline', 'concurrency', 'contingency', 'format', 'return', 'makecontinuous', 'union', 'geostats', 'extract', 'outlier', 'gauge', 'multisearch', 'timewrap', 'cluster', 'xpath', 'abstract', 'highlight', 'anomalydetection', 'correlate', 'predict', 'set', 'setfields', 'kmeans', 'eventcount', 'outputlookup', 'from'],
  functions: ['count', 'dc', 'sum', 'avg', 'min', 'max', 'median', 'perc95', 'stdev', 'stdevp', 'var', 'varp', 'sumsq', 'range', 'mode', 'values', 'list', 'first', 'last', 'earliest', 'latest'],
  // eval and where expression functions (query.EvalFuncs).
  evalFunctions: ['abs', 'acos', 'acosh', 'asin', 'asinh', 'atan', 'atan2', 'atanh', 'bit_and', 'bit_not', 'bit_or', 'bit_shift_left', 'bit_shift_right', 'bit_xor', 'case', 'ceil', 'ceiling', 'cidrmatch', 'coalesce', 'cos', 'cosh', 'exact', 'exp', 'false', 'floor', 'hypot', 'if', 'in', 'ipmask', 'isbool', 'isint', 'isnotnull', 'isnull', 'isnum', 'isstr', 'json_array', 'json_array_to_mv', 'json_extract', 'json_keys', 'json_object', 'json_valid', 'len', 'like', 'ln', 'log', 'lower', 'ltrim', 'match', 'max', 'md5', 'min', 'mvappend', 'mvcount', 'mvdedup', 'mvfilter', 'mvfind', 'mvindex', 'mvjoin', 'mvmap', 'mvrange', 'mvsort', 'mvzip', 'now', 'null', 'nullif', 'pi', 'pow', 'printf', 'random', 'relative_time', 'replace', 'round', 'rtrim', 'sha1', 'sha256', 'sha512', 'sin', 'sinh', 'spath', 'split', 'sqrt', 'strftime', 'strptime', 'substr', 'tan', 'tanh', 'time', 'tonumber', 'tostring', 'trim', 'true', 'typeof', 'upper', 'urldecode', 'validate'],
};
const QL_KEYWORDS = new Set(['and', 'or', 'not', 'in', 'as', 'by', 'over', 'xor', 'like', 'output', 'outputnew']);
const QL_FUNCS = new Set(lang.functions);
const QL_EVAL_FUNCS = new Set(lang.evalFunctions);
const QL_KEYS = new Set(['datamodel', 'index', 'earliest', 'latest']);

// tokenizeQuery splits query text into [text, class] pieces.
function tokenizeQuery(text) {
  const toks = [];
  const n = text.length;
  let i = 0;
  let cmd = '';
  let afterPipe = false;
  let afterOp = false;
  while (i < n) {
    const c = text[i];
    let j = i + 1;
    let cls = '';
    let op = false;
    if (c === '"') {
      while (j < n && text[j] !== '"') { if (text[j] === '\\') j++; j++; }
      j = Math.min(n, j + 1);
      cls = 'tok-str';
    } else if (c === '|') {
      cls = 'tok-pipe';
      afterPipe = true;
    } else if (/\s/.test(c)) {
      while (j < n && /\s/.test(text[j])) j++;
      toks.push([text.slice(i, j), '']);
      i = j;
      continue;
    } else if ('=!<>'.includes(c)) {
      while (j < n && '=<>'.includes(text[j])) j++;
      op = true;
    } else if (!'(),'.includes(c)) {
      while (j < n && !/[\s|()=!<>,"]/.test(text[j])) j++;
      const w = text.slice(i, j);
      const lw = w.toLowerCase();
      const next = (text.slice(j).match(/^\s*(\S)/) || [])[1];
      if (afterPipe) { cls = 'tok-cmd'; cmd = lw; } else if (QL_KEYWORDS.has(lw) && (cmd || w === w.toUpperCase())) cls = 'tok-kw';
      else if ((QL_FUNCS.has(lw) || /^perc\d{1,2}$/.test(lw)) && (next === '(' || (lw === 'count' && ['stats', 'eventstats', 'streamstats', 'timechart', 'tstats', 'chart'].includes(cmd)))) cls = 'tok-fn';
      else if (QL_EVAL_FUNCS.has(lw) && next === '(' && (cmd === 'eval' || cmd === 'where')) cls = 'tok-fn';
      else if (!cmd && QL_KEYS.has(lw) && next === '=') cls = 'tok-cmd';
      else if (afterOp) cls = 'tok-str';
      afterPipe = false;
    }
    afterOp = op;
    toks.push([text.slice(i, j), cls]);
    i = j;
  }
  return toks;
}

// renderQuery fills box with coloured query text. opts.lines draws one
// .ln number and one .src span per logical line (the .editor grid), so
// wrapped lines stay next to their number. opts.errorAt marks the token at
// that character offset.
function renderQuery(box, text, opts = {}) {
  const toks = tokenizeQuery(text);
  let mark = -1;
  if (typeof opts.errorAt === 'number') {
    let pos = 0;
    mark = toks.findIndex(([t, cls]) => { pos += t.length; return pos > opts.errorAt && (cls || t.trim()); });
  }
  const lines = [[]];
  toks.forEach(([t, cls], k) => {
    const c = k === mark ? (cls + ' tok-err').trim() : cls;
    t.split('\n').forEach((part, p) => {
      if (p > 0) lines.push([]);
      if (part) lines[lines.length - 1].push(c ? el('span', { class: c }, part) : document.createTextNode(part));
    });
  });
  if (typeof opts.errorAt === 'number' && mark < 0) lines[lines.length - 1].push(el('span', { class: 'tok-err-end' }));
  if (!opts.lines) {
    box.replaceChildren(...lines.flatMap((l, k) => (k ? ['\n', ...l] : l)));
    return;
  }
  box.replaceChildren(...lines.flatMap((l, k) => [el('span', { class: 'ln', 'aria-hidden': 'true' }, String(k + 1)), el('span', { class: 'src' }, ...l)]));
}

const queryBox = $('query');
// linkQuery is the query a link filled in, until the analyst edits it
// (searchFromLink).
let linkQuery = null;
let queryErrorAt = null;
function renderEditor() {
  renderQuery($('query-hl'), queryBox.value, { lines: true, errorAt: queryErrorAt });
}
// A click on the line numbers still puts the cursor in the query.
$('editor').addEventListener('mousedown', (ev) => {
  if (ev.target !== queryBox && !ev.target.closest('#suggest')) { ev.preventDefault(); queryBox.focus(); }
});

// ---------- state ----------
let fields = [];
let fieldsFor = null;
let syncingBuilder = false;

function setQuery(text, fromBuilder) {
  queryBox.value = text;
  clearQueryError();
  hideExplanation();
  if (!fromBuilder) parseIntoBuilder();
  saveDraft();
  syncTimePicker();
}
function saveDraft() {
  try { localStorage.setItem('signalith.query', queryBox.value); } catch (_) { /* ignore */ }
}

// ---------- fields rail ----------
// Fields seen in the stored data come first; fields the data model knows
// but the data has not shown yet fold away underneath.
const FTYPE = { string: ['a', 'text'], text: ['¶', 'free text'], number: ['#', 'number'], ip: ['ip', 'IP address'], time: ['t', 'time'] };
const fieldValuesBox = $('field-values');
let openField = null;
let showUnseen = false;

async function loadFields() {
  const dm = currentDatamodel();
  if (dm === fieldsFor) return;
  fieldsFor = dm;
  openField = null;
  try {
    fields = await api('api/fields?datamodel=' + encodeURIComponent(dm));
  } catch (e) {
    fields = [];
  }
  renderFields();
  $('field-names').replaceChildren(...fields.map((f) => el('option', { value: f.name })));
}

function fieldRow(f) {
  const [glyph, label] = FTYPE[f.type] || [String(f.type || '?').charAt(0), f.type];
  const row = el('button', {
    type: 'button', class: 'field-row' + (f.indexed ? '' : ' is-unseen'), 'aria-expanded': String(openField === f.name),
    title: (f.description || f.name) + (f.indexed ? '' : ' (not seen in your data yet)'),
  }, el('span', { class: 'ftype', 'aria-hidden': 'true' }, glyph), el('span', { class: 'name' }, f.name), el('span', { class: 'sr-only' }, ', ' + label));
  row.dataset.field = f.name;
  row.addEventListener('click', () => toggleField(f));
  return row;
}

function renderFields() {
  const filter = $('field-filter').value.trim().toLowerCase();
  const shown = fields.filter((f) => !filter || f.name.toLowerCase().includes(filter));
  const seen = shown.filter((f) => f.indexed);
  const unseen = shown.filter((f) => !f.indexed);
  $('field-count').textContent = fields.length;
  $('field-count').classList.toggle('hidden', !fields.length);
  const groups = [];
  if (seen.length) groups.push(el('div', { class: 'fields__group' }, el('div', { class: 'section-title' }, 'In your data'), ...seen.map(fieldRow)));
  if (unseen.length && !seen.length) {
    groups.push(el('div', { class: 'fields__group' }, el('div', { class: 'section-title' }, fields.some((f) => f.indexed) ? 'Not seen yet' : 'Data model fields'), ...unseen.map(fieldRow)));
  } else if (unseen.length) {
    const more = el('details', { class: 'fields__group fields__more' },
      el('summary', { class: 'section-title' }, 'Not seen yet', el('span', { class: 'count' }, String(unseen.length)), icon('chevron-down', 'icon--xs chev')),
      ...unseen.map(fieldRow));
    more.open = showUnseen || !!filter || unseen.some((f) => f.name === openField);
    more.addEventListener('toggle', () => { if (!filter) showUnseen = more.open; });
    groups.push(more);
  }
  if (!shown.length) groups.push(el('p', { class: 'fields__empty' }, filter ? 'No field matches.' : 'No fields to show.'));
  fieldValuesBox.remove();
  $('field-list').replaceChildren(...groups);
  placeFieldValues();
}
$('field-filter').addEventListener('input', renderFields);

// placeFieldValues puts the values box under the open field's row.
function placeFieldValues() {
  const row = openField && [...document.querySelectorAll('#field-list .field-row')].find((r) => r.dataset.field === openField);
  if (row) row.after(fieldValuesBox); else $('field-list').after(fieldValuesBox);
  fieldValuesBox.classList.toggle('hidden', !row);
}

async function toggleField(f) {
  openField = openField === f.name ? null : f.name;
  document.querySelectorAll('#field-list .field-row').forEach((r) => r.setAttribute('aria-expanded', String(r.dataset.field === openField)));
  placeFieldValues();
  if (!openField) return;
  const box = fieldValuesBox;
  const desc = f.description ? el('p', { class: 'fv-desc' }, f.description) : null;
  box.setAttribute('aria-busy', 'true');
  box.replaceChildren(...[desc, ...[72, 54, 38].map((w) => el('div', { class: 'fv fv--skeleton' }, el('span', { class: 'skeleton', style: `width:${w}%` })))].filter(Boolean));
  try {
    // After an events search, the top values are those of its events, so
    // they match the results on screen; otherwise they are counted over
    // the data model in the time range, and the box says so.
    const evs = lastSearch && lastSearch.events && lastSearch.query === (queryBox.value.trim() || '*') ? lastSearch.events.rows || [] : [];
    let rows;
    let scope;
    if (evs.length) {
      const counts = new Map();
      for (const ev of evs) {
        for (const v of [].concat(ev[f.name] ?? [])) {
          if (v === '' || (typeof v === 'object' && v !== null)) continue;
          counts.set(v, (counts.get(v) || 0) + 1);
        }
      }
      rows = [...counts].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([v, c]) => ({ [f.name]: v, count: c, percent: 100 * c / evs.length }));
      scope = evs.length === 1 ? 'In the one event of this search' : `In the ${evs.length.toLocaleString()} events of this search`;
    } else {
      const q = new URLSearchParams({ field: f.name, datamodel: currentDatamodel(), earliest: timeEarliest() });
      rows = await api('api/fields/values?' + q);
      scope = `Across all ${currentDatamodel() ? currentDatamodel().replaceAll('_', ' ') + ' ' : ''}data in this time range, not only this search`;
    }
    if (openField !== f.name) return;
    const total = rows.reduce((s, r) => s + (Number(r.count) || 0), 0) || 1;
    const items = rows.map((r) => {
      const v = r[f.name];
      const pct = typeof r.percent === 'number' ? r.percent : 100 * (Number(r.count) || 0) / total;
      return el('button', { type: 'button', class: 'fv', title: `Filter on ${f.name}=${fmtValue(v)} (${Number(r.count).toLocaleString()} event${Number(r.count) === 1 ? '' : 's'})`, onclick: () => addSearchTerm(f.name + '=' + quoteValue(v)) },
        el('code', {}, fmtValue(v)), el('span', { class: 'num' }, (pct < 1 && pct > 0 ? '<1' : Math.round(pct)) + '%'),
        el('span', { class: 'bar' }, el('span', { style: `--w:${Math.max(1, Math.min(100, pct)).toFixed(1)}%` })));
    });
    box.replaceChildren(...[desc, el('p', { class: 'fv-desc fv-scope' }, scope),
      ...(items.length ? items : [el('p', { class: 'fv-desc' }, evs.length ? 'None of these events has this field.' : 'No values in this time range.')]),
      el('button', { type: 'button', class: 'link-btn fv-more', onclick: () => { setQuery(splitPipes(queryBox.value)[0].trim() + '\n| top limit=20 ' + f.name); runSearch(); } }, 'Top values as a table')].filter(Boolean));
  } catch (e) {
    if (openField !== f.name) return;
    box.replaceChildren(...[desc, el('p', { class: 'field-error' }, icon('circle-alert'), e.message)].filter(Boolean));
  } finally {
    box.removeAttribute('aria-busy');
  }
}

// ---------- autocomplete ----------
let suggestions = [];
let suggestIndex = 0;
// suggestPicked is set once the arrow keys move through the suggestions.
let suggestPicked = false;

function currentWord() {
  const ta = queryBox;
  const upto = ta.value.slice(0, ta.selectionStart);
  const m = upto.match(/[^\s|()=!<>,"]*$/);
  return { word: m[0], start: ta.selectionStart - m[0].length, before: upto.slice(0, ta.selectionStart - m[0].length) };
}
function updateSuggestions() {
  const { word, before } = currentWord();
  const trimmed = before.trimEnd();
  let items = [];
  if (/\|\s*$/.test(before)) {
    items = lang.commands.map((c) => ({ text: c + ' ', kind: 'command' }));
  } else if (/(stats|timechart|,)\s*$/.test(trimmed) && /\|[^|]*(stats|timechart)[^|]*$/.test(before) && !/\bby\b[^|]*$/.test(before)) {
    items = lang.functions.map((f) => ({ text: f === 'count' ? 'count' : f + '(', kind: 'function' }));
  } else if (word.length > 0 && !/[=<>]\s*$/.test(before)) {
    const inSearch = !before.includes('|');
    items = fields.map((f) => ({ text: f.name + (inSearch ? '=' : ''), kind: f.type }));
    // eval and where take functions too: len(, lower(, if( ...
    if (/\|\s*(eval|where)\b[^|]*$/i.test(before)) items.push(...lang.evalFunctions.map((f) => ({ text: f + '(', kind: 'function' })));
    if (inSearch) items.push({ text: 'datamodel=', kind: 'source' }, { text: 'earliest=', kind: 'time' });
  } else if (/datamodel=$/i.test(before)) {
    items = ['Authentication', 'Endpoint', 'Network_Traffic', 'Change', 'Malware', 'Filesystem', 'Registry', 'Network_Resolution', 'Intrusion_Detection', 'Web', 'Certificates', 'File_Transfers', 'Industrial', 'Image_Load', 'Script', 'Inventory', 'Configuration_Check', 'Alerts', 'Other'].map((m) => ({ text: m + ' ', kind: 'model' }));
  }
  const w = word.toLowerCase();
  suggestions = items.filter((i) => i.text.toLowerCase().startsWith(w) && i.text.toLowerCase() !== w).slice(0, 8);
  suggestIndex = 0;
  suggestPicked = false;
  renderSuggestions();
}
function renderSuggestions() {
  const ul = $('suggest');
  if (!suggestions.length) {
    ul.classList.add('hidden');
    queryBox.removeAttribute('aria-activedescendant');
    return;
  }
  ul.replaceChildren(...suggestions.map((s, i) => el('li', {
    id: 'suggest-' + i, role: 'option', 'aria-selected': String(i === suggestIndex),
    onmousedown: (ev) => { ev.preventDefault(); acceptSuggestion(i); },
  }, el('span', {}, s.text.trim()), el('span', { class: 'kind' }, s.kind))));
  queryBox.setAttribute('aria-activedescendant', 'suggest-' + suggestIndex);
  ul.classList.remove('hidden');
  placeSuggestions();
}
// placeSuggestions opens the list under the line being typed, near the
// cursor.
const measureCtx = document.createElement('canvas').getContext('2d');
function placeSuggestions() {
  const ul = $('suggest');
  const text = queryBox.value.slice(0, queryBox.selectionStart);
  const line = (text.match(/\n/g) || []).length;
  const src = $('query-hl').children[line * 2 + 1];
  if (!src) return;
  measureCtx.font = getComputedStyle(queryBox).font;
  const charWidth = measureCtx.measureText('x').width || 7.8;
  const col = text.length - text.lastIndexOf('\n') - 1;
  const usable = Math.max(1, src.clientWidth - 30);
  const perRow = Math.max(1, Math.floor(usable / charWidth));
  const row = Math.floor(col / perRow);
  const left = src.offsetLeft + 14 + (col % perRow) * charWidth - 8;
  const editor = $('editor');
  ul.style.top = (src.offsetTop + (row + 1) * 22 + 4) + 'px';
  ul.style.left = Math.max(8, Math.min(left, editor.clientWidth - ul.offsetWidth - 8)) + 'px';
}
function acceptSuggestion(i) {
  const s = suggestions[i];
  const ta = queryBox;
  const { start } = currentWord();
  const end = ta.selectionStart;
  ta.value = ta.value.slice(0, start) + s.text + ta.value.slice(end);
  ta.selectionStart = ta.selectionEnd = start + s.text.length;
  suggestions = [];
  renderSuggestions();
  ta.focus();
  onQueryInput();
}
// Enter runs the search, as in other search tools; Shift+Enter starts a
// new line. With suggestions open, Tab takes the highlighted one, and so
// does Enter once the arrow keys picked one.
queryBox.addEventListener('keydown', (ev) => {
  const enter = ev.key === 'Enter' && !ev.isComposing && !ev.altKey;
  if (enter && !ev.shiftKey && (ev.ctrlKey || ev.metaKey || !(suggestions.length && suggestPicked))) {
    ev.preventDefault(); suggestions = []; renderSuggestions(); runSearch({ writeLookups: mayWriteLookups() }); return;
  }
  if (!suggestions.length) return;
  if (ev.key === 'ArrowDown') { ev.preventDefault(); suggestIndex = (suggestIndex + 1) % suggestions.length; suggestPicked = true; renderSuggestions(); }
  else if (ev.key === 'ArrowUp') { ev.preventDefault(); suggestIndex = (suggestIndex + suggestions.length - 1) % suggestions.length; suggestPicked = true; renderSuggestions(); }
  else if (ev.key === 'Tab' || (enter && !ev.shiftKey)) { ev.preventDefault(); acceptSuggestion(suggestIndex); }
  else if (enter || ev.key === 'Escape') {
    if (ev.key === 'Escape') ev.preventDefault();
    suggestions = []; renderSuggestions();
  }
});
queryBox.addEventListener('blur', () => setTimeout(() => { suggestions = []; renderSuggestions(); }, 100));

let parseTimer = null;
function onQueryInput() {
  if (linkQuery !== null && queryBox.value !== linkQuery) linkQuery = null;
  clearQueryError();
  hideExplanation();
  saveDraft();
  syncTimePicker();
  clearTimeout(parseTimer);
  parseTimer = setTimeout(() => { parseIntoBuilder(); loadFields(); }, 300);
}
queryBox.addEventListener('input', () => { onQueryInput(); updateSuggestions(); });

// ---------- builder ----------
function filterRow(f = { field: '', op: '=', value: '' }) {
  const ops = ['=', '!=', '>', '>=', '<', '<='];
  const row = el('div', { class: 'b-filter-row' },
    el('input', { type: 'text', list: 'field-names', placeholder: 'Field', value: f.field, class: 'input bf-field', 'aria-label': 'Field' }),
    el('select', { class: 'select bf-op', 'aria-label': 'Comparison' }, ...ops.map((o) => {
      const opt = el('option', { value: o }, o);
      if (o === f.op) opt.selected = true;
      return opt;
    })),
    el('input', { type: 'text', placeholder: 'Value, * as a wildcard', value: f.value, class: 'input bf-value', 'aria-label': 'Value' }),
    el('button', {
      type: 'button', class: 'btn btn--ghost btn--icon btn--sm', title: 'Remove condition', 'aria-label': 'Remove condition',
      onclick: () => { row.remove(); builderChanged(); },
    }, icon('x')));
  row.addEventListener('input', builderChanged);
  row.addEventListener('change', builderChanged);
  return row;
}
$('b-add-filter').addEventListener('click', () => {
  const row = filterRow();
  $('b-filter-rows').append(row);
  row.querySelector('input').focus();
});

function readSpec() {
  const mode = $('b-mode').value;
  const spec = {
    datamodel: $('b-datamodel').value,
    text: $('b-text').value.trim(),
    filters: [...document.querySelectorAll('.b-filter-row')].map((r) => ({
      field: r.querySelector('.bf-field').value.trim(),
      op: r.querySelector('.bf-op').value,
      value: r.querySelector('.bf-value').value,
    })).filter((f) => f.field),
    mode,
    sort: $('b-sort').value.trim(),
    limit: parseInt($('b-limit').value, 10) || 0,
  };
  if (mode !== 'events') {
    spec.agg_func = $('b-agg').value;
    spec.agg_field = $('b-agg-field').value.trim();
    spec.by = $('b-by').value.split(',').map((s) => s.trim()).filter(Boolean);
  }
  return spec;
}
function updateBuilderVisibility() {
  const mode = $('b-mode').value;
  $('b-agg-group').classList.toggle('hidden', mode === 'events');
  // "The latest event for each" only needs the fields (dedup).
  $('b-agg-func-wrap').classList.toggle('hidden', mode === 'latest');
  $('b-agg-field-wrap').classList.toggle('hidden', mode === 'latest' || $('b-agg').value === 'count');
  $('b-by-label').textContent = mode === 'latest' ? 'Fields' : 'Split by';
}
let buildTimer = null;
function builderChanged() {
  updateBuilderVisibility();
  if (syncingBuilder) return;
  clearTimeout(buildTimer);
  buildTimer = setTimeout(async () => {
    try {
      const { query } = await api('api/build', readSpec());
      setQuery(query, true);
      $('builder-note').textContent = '';
      loadFields();
    } catch (e) { /* the text editor keeps working */ }
  }, 150);
}
['b-datamodel', 'b-text', 'b-mode', 'b-agg', 'b-agg-field', 'b-by', 'b-sort', 'b-limit'].forEach((id) => {
  $(id).addEventListener('input', builderChanged);
  $(id).addEventListener('change', builderChanged);
});
// The builder stays as the analyst left it.
$('builder').addEventListener('toggle', () => {
  try { localStorage.setItem('signalith.builder', $('builder').open ? 'open' : ''); } catch (_) { /* ignore */ }
});

async function parseIntoBuilder() {
  const text = queryBox.value.trim();
  if (!text) return;
  try {
    const res = await api('api/parse', { query: text });
    if (queryBox.value.trim() !== text) return;
    clearQueryError();
    if (!res.builder_ok) {
      $('builder-note').textContent = 'The builder cannot show this query. Edit the text instead.';
      return;
    }
    $('builder-note').textContent = '';
    const s = res.spec;
    syncingBuilder = true;
    $('b-datamodel').value = s.datamodel || '';
    $('b-text').value = s.text || '';
    $('b-filter-rows').replaceChildren(...(s.filters || []).map(filterRow));
    $('b-mode').value = s.mode || 'events';
    $('b-agg').value = s.agg_func || 'count';
    $('b-agg-field').value = s.agg_field || '';
    $('b-by').value = (s.by || []).join(', ');
    $('b-sort').value = s.sort || '';
    $('b-limit').value = s.limit || '';
    updateBuilderVisibility();
    syncingBuilder = false;
  } catch (e) {
    // While typing, only mark the spot; Search shows the whole message.
    if (queryBox.value.trim() === text) markQueryError(e);
  }
}

// ---------- query errors ----------
// markQueryError underlines the spot the server pointed at;
// showQueryError also explains it under the query box.
function markQueryError(e) {
  queryErrorAt = typeof e.pos === 'number' ? e.pos : null;
  queryBox.setAttribute('aria-invalid', 'true');
  renderEditor();
}
function showQueryError(e) {
  markQueryError(e);
  const box = $('query-error');
  const body = [el('b', {}, e.message)];
  if (typeof e.pos === 'number') {
    const text = queryBox.value;
    const lineStart = text.lastIndexOf('\n', e.pos - 1) + 1;
    let lineEnd = text.indexOf('\n', e.pos);
    if (lineEnd < 0) lineEnd = text.length;
    // Keep the caret in view on long lines: show only the end before it.
    const from = e.pos - lineStart > 28 ? e.pos - 24 : lineStart;
    const lead = from > lineStart ? '…' : '';
    body.push(el('pre', {}, lead + text.slice(from, lineEnd) + '\n' + ' '.repeat(Math.max(0, lead.length + e.pos - from)) + '^'));
  }
  box.replaceChildren(icon('circle-alert'), el('div', {}, ...body));
  box.classList.remove('hidden');
}
function clearQueryError() {
  queryErrorAt = null;
  queryBox.removeAttribute('aria-invalid');
  $('query-error').classList.add('hidden');
  renderEditor();
}

// ---------- running searches ----------
// One results card: tabs for Statistics, Events and Visualize (only the
// ones the result has), an events-over-time histogram and the table.
let searchSeq = 0;
let lastSearch = null; // { query, earliest, res, tab, events, eventsQuery }
// timeEarliest is the time picker's range for the server: "0" for All
// time, which the default time range set on the Settings page never
// replaces (it fills in only an empty one).
const timeEarliest = () => ($('time').value === QUERY_TIME ? pickedTime : $('time').value);

// The time picker always shows the range a search covers. A query can set
// its own with earliest= and latest= (a pivot from a finding or an entity
// searches the last 7 days, and Ask writes the range a question names), and
// that range wins over the picker's, so the picker then shows it: the
// matching choice, or "Set in query" (named when it can be, such as "Last
// 2 hours") for one it has no choice for. Without one it goes back to the
// range the person picked, which is what is kept for next time. Picking a
// range takes the query's own out, so the picker's applies.
const QUERY_TIME = 'query';
let pickedTime = $('time').value;
const queryTimePattern = () => /(^|[\s(])(earliest|latest)\s*=\s*("(?:[^"\\]|\\.)*"|[^\s()|]+)/gi;
function queryTime(query) {
  const out = {};
  for (const m of splitPipes(query || '')[0].matchAll(queryTimePattern())) {
    out[m[2].toLowerCase()] = m[3].replace(/^"(.*)"$/, '$1').replace(/\\(.)/g, '$1');
  }
  return out;
}
function withoutQueryTime(query) {
  const [search, rest] = splitPipes(query);
  const s = search.replace(queryTimePattern(), '$1').replace(/[ \t]+/g, ' ').replace(/\(\s*\)/g, '').trim() || '*';
  return s + (rest ? '\n' + rest.trim() : '');
}
function queryTimeLabel(t) {
  const units = { s: ['second', 'seconds'], m: ['minute', 'minutes'], h: ['hour', 'hours'], d: ['day', 'days'], w: ['week', 'weeks'] };
  const m = !t.latest && t.earliest && t.earliest.match(/^-(\d+)([smhdw])$/);
  // A custom range (ISO times): its start and end in this browser's time.
  const a = t.earliest && /^\d{4}-/.test(t.earliest) ? new Date(t.earliest) : null;
  const b = t.latest && /^\d{4}-/.test(t.latest) ? new Date(t.latest) : null;
  if (a && b && !isNaN(a) && !isNaN(b)) {
    const day = (d) => d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
    const hm = (d) => d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
    return `${day(a)} ${hm(a)} – ${a.toDateString() === b.toDateString() ? '' : day(b) + ' '}${hm(b)}`;
  }
  if (!m) return 'Set in query';
  const n = Number(m[1]);
  return n === 1 ? 'Last ' + units[m[2]][0] : `Last ${n} ${units[m[2]][1]}`;
}
function syncTimePicker() {
  const sel = $('time');
  let opt = sel.querySelector(`option[value="${QUERY_TIME}"]`);
  if (!opt) {
    opt = el('option', { value: QUERY_TIME, hidden: '' });
    sel.append(opt);
  }
  const t = queryTime(queryBox.value);
  const own = t.earliest != null || t.latest != null;
  const match = own && t.latest == null && [...sel.options].find((o) => o !== opt && o.value === t.earliest);
  opt.hidden = !own || !!match;
  if (!own) sel.value = pickedTime;
  else if (match) sel.value = match.value;
  else {
    opt.textContent = queryTimeLabel(t);
    sel.value = QUERY_TIME;
  }
  sel.title = own ? 'The query sets this time range with ' + Object.keys(t).map((k) => k + '=').join(' and ') + '. Pick another range to replace it.' : '';
}

// runSearch runs the query box's search. Only Run and Enter pass
// writeLookups, so an outputlookup in the query writes its table when the
// user runs it, not again when a time change, sort, filter or drilldown
// re-runs it, nor when the Ask box runs a query it wrote.
// searchAbort stops the search that runs: Stop, Esc in the query box, or
// a new search. The server stops working on it too, as the request ends.
let searchAbort = null;
async function runSearch(opts) {
  const query = queryBox.value.trim() || '*';
  const writeLookups = !!(opts && opts.writeLookups);
  const earliest = timeEarliest();
  const seq = ++searchSeq;
  if (searchAbort) searchAbort.abort();
  const abort = searchAbort = new AbortController();
  $('query-error').classList.add('hidden');
  hideExplanation();
  hideCellMenu();
  $('starter').classList.add('hidden');
  showResultsLoading();
  try {
    const res = await api('api/search', writeLookups ? { query, earliest, time_zone: viewerZone(), write_lookups: true } : { query, earliest, time_zone: viewerZone() }, undefined, undefined, abort.signal);
    if (seq !== searchSeq) return;
    lastSearch = { query, earliest, res, events: res.kind === 'events' ? res : null, eventsQuery: res.kind === 'events' ? null : eventsPart(query) };
    lastSearch.tab = res.kind === 'timechart' && (res.rows || []).length ? 'viz' : res.kind === 'events' ? 'events' : 'stats';
    noteRecentSearch(query, earliest);
    setSearching(false);
    try {
      renderResult();
    } catch (e) {
      // Never leave the loading skeleton up: say what went wrong.
      showResultsError(new Error('The results came back but could not be shown (' + e.message + '). Narrow the search, or add | head to choose how many.'));
    }
    // The histogram is a second, smaller search; run it once the query is
    // known to be valid and to match something.
    if (res.matched || (res.rows || []).length) loadHistogram(seq, query, earliest);
    else hideHistogram();
  } catch (e) {
    if (seq !== searchSeq) return;
    lastSearch = null;
    hideHistogram();
    if (e.name === 'AbortError') {
      showResultsStopped();
    } else if (typeof e.pos === 'number') {
      showQueryError(e);
      $('results-card').classList.add('hidden');
    } else {
      showResultsError(e);
    }
  } finally {
    if (seq === searchSeq) setSearching(false);
    if (searchAbort === abort) searchAbort = null;
  }
}
$('run').addEventListener('click', () => runSearch({ writeLookups: mayWriteLookups() }));
function stopSearch() {
  if (searchAbort) searchAbort.abort();
}
$('stop').addEventListener('click', stopSearch);
queryBox.addEventListener('keydown', (ev) => {
  if (ev.key === 'Escape' && searchAbort) {
    ev.preventDefault();
    stopSearch();
  }
});

// A search as a link: #search?q=…&earliest=-24h fills in the search.
// Opening one only reads: lookups the query writes are not written.
function searchLink(query, e) {
  const p = new URLSearchParams({ q: query || '*' });
  if (e) p.set('earliest', e);
  return '#search?' + p;
}
const mayWriteLookups = () => linkQuery === null || queryBox.value !== linkQuery;
function searchFromLink(query) {
  const p = new URLSearchParams(query);
  const q = (p.get('q') || '').slice(0, 20000);
  if (!q) return;
  const e = p.get('earliest');
  const sel = $('time');
  if (e != null && e !== QUERY_TIME && [...sel.options].some((o) => o.value === e)) {
    sel.value = e;
    pickedTime = e;
    try { localStorage.setItem('signalith.time', e); } catch (_) { /* ignore */ }
  }
  // The linked query is not kept as this browser's draft, so a reload
  // does not turn it into the analyst's own query.
  let draft = null;
  try { draft = localStorage.getItem('signalith.query'); } catch (_) { /* ignore */ }
  setQuery(q);
  try { if (draft == null) localStorage.removeItem('signalith.query'); else localStorage.setItem('signalith.query', draft); } catch (_) { /* ignore */ }
  linkQuery = queryBox.value;
  syncTimePicker();
  // A link fills the search but does not run it: a link from someone
  // else should not start a heavy search, or a lookup at an outside
  // provider, before the analyst has read the query. Nor does pressing
  // Search write the lookups its outputlookup names until the analyst
  // edits the query and makes it their own (mayWriteLookups).
  $('run').focus();
  toast('Opened from a link. Read the query, then press Search to run it. Lookups it would write are not written unless you edit it first.', null, { title: 'Search not run yet' });
}
$('time').addEventListener('change', () => {
  const v = $('time').value;
  if (v === QUERY_TIME) return;
  if (v === 'custom') {
    syncTimePicker(); // back to the range in use until the dialog sets one
    openCustomRange();
    return;
  }
  pickedTime = v;
  try { localStorage.setItem('signalith.time', v); } catch (_) { /* ignore */ }
  const t = queryTime(queryBox.value);
  if (t.earliest != null || t.latest != null) setQuery(withoutQueryTime(queryBox.value));
  runSearch();
});

// ---------- search: saved and recent searches ----------
// Saved searches are the user's own, kept on the server so they follow
// them to any browser (api/me/search-views); recent ones stay in this
// browser, and go when someone signs out.
const RECENT_KEY = 'signalith.searches.recent';
const savedSearches = { list: null, error: '' };
function recentSearches() {
  try { return JSON.parse(localStorage.getItem(RECENT_KEY) || '[]').filter((r) => r && typeof r.q === 'string'); } catch (_) { return []; }
}
function noteRecentSearch(q, earliest) {
  const list = recentSearches().filter((r) => !(r.q === q && r.earliest === earliest));
  list.unshift({ q, earliest, at: Date.now() });
  try { localStorage.setItem(RECENT_KEY, JSON.stringify(list.slice(0, 15))); } catch (_) { /* storage may be blocked */ }
}
function viewParams(v) {
  const p = new URLSearchParams(v.query);
  return { q: p.get('q') || '', earliest: p.get('earliest') || '' };
}
function openSavedSearch(q, earliest) {
  $('search-saved').removeAttribute('open');
  const sel = $('time');
  if (earliest && earliest !== QUERY_TIME && [...sel.options].some((o) => o.value === earliest)) {
    sel.value = earliest;
    pickedTime = earliest;
  }
  setQuery(q);
  syncTimePicker();
  runSearch();
}
const rangeName = (e) => ([...$('time').options].find((o) => o.value === e && e !== 'custom') || {}).textContent || '';
async function putSavedSearches(list) {
  const out = await api('api/me/search-views', { views: list }, 'PUT');
  savedSearches.list = out.views || [];
}
function renderSavedMenu() {
  const panel = $('search-saved-panel');
  const item = (q, earliest, name, extra) => el('div', { class: 'search-saved__row' },
    el('button', { type: 'button', class: 'menu__item', role: 'menuitem', title: q, onclick: () => openSavedSearch(q, earliest) },
      el('span', { class: 'search-saved__name' }, name || q.split('\n')[0]),
      el('span', { class: 'search-saved__q' }, (name ? q.replace(/\s+/g, ' ') + ' · ' : '') + (rangeName(earliest) || 'Range set in the query'))),
    extra || null);
  const saved = savedSearches.list;
  const kids = [el('div', { class: 'search-saved__group' }, 'Saved searches')];
  if (saved === null) kids.push(el('p', { class: 'search-saved__empty' }, savedSearches.error || 'Loading…'));
  else if (!saved.length) kids.push(el('p', { class: 'search-saved__empty' }, 'None yet. Name this search below to keep it.'));
  else {
    kids.push(...saved.map((v) => {
      const { q, earliest } = viewParams(v);
      const del = el('button', { type: 'button', class: 'btn btn--ghost btn--icon btn--sm', title: `Delete ${v.name}`, 'aria-label': `Delete the saved search ${v.name}`, onclick: async (ev) => {
        ev.stopPropagation();
        try { await putSavedSearches(saved.filter((x) => x.id !== v.id)); } catch (e) { toast(sentence(e.message), null, { tone: 'danger', title: 'Couldn’t delete it' }); }
        renderSavedMenu();
      } }, icon('trash-2'));
      return item(q, earliest, v.name, del);
    }));
  }
  const recent = recentSearches();
  if (recent.length) {
    kids.push(el('div', { class: 'search-saved__group' }, 'Recent'), ...recent.slice(0, 8).map((r) => item(r.q, r.earliest, '')));
  }
  const name = el('input', { class: 'input input--sm', type: 'text', maxlength: '60', placeholder: 'Name this search', 'aria-label': 'Name for this search' });
  const form = el('form', { class: 'search-saved__save' }, name, el('button', { type: 'submit', class: 'btn btn--secondary btn--sm' }, 'Save'));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const n = name.value.trim();
    const q = queryBox.value.trim();
    if (!n || !q) { name.focus(); return; }
    const list = (savedSearches.list || []).filter((v) => v.name.toLowerCase() !== n.toLowerCase());
    const id = 's-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const p = new URLSearchParams({ q });
    const e = timeEarliest();
    if (e) p.set('earliest', e);
    try {
      await putSavedSearches([{ id, name: n, query: p.toString() }, ...list]);
      toast(`Saved as “${n}”.`);
    } catch (e2) {
      toast(sentence(e2.message), null, { tone: 'danger', title: 'Couldn’t save the search' });
    }
    renderSavedMenu();
  });
  kids.push(form);
  panel.replaceChildren(...kids);
}
$('search-saved').addEventListener('toggle', async () => {
  if (!$('search-saved').open) return;
  renderSavedMenu();
  if (savedSearches.list !== null) return;
  try {
    savedSearches.list = (await api('api/me/search-views')).views || [];
    savedSearches.error = '';
  } catch (e) {
    savedSearches.error = 'Couldn’t load your saved searches: ' + e.message;
  }
  renderSavedMenu();
});

// ---------- search: custom time range ----------
// setQueryRange searches from one time to another: the query gets its own
// earliest= and latest= (ISO times in UTC), which the picker then shows.
function setQueryRange(from, to) {
  const iso = (t) => new Date(t).toISOString().replace(/\.000Z$/, 'Z');
  const [search, rest] = splitPipes(withoutQueryTime(queryBox.value.trim() || '*'));
  setQuery(`${search.trim()} earliest=${iso(from)} latest=${iso(to)}` + (rest ? '\n' + rest.trim() : ''));
  syncTimePicker();
  runSearch();
}

// openCustomRange asks for a start and an end, in this browser's time.
function openCustomRange() {
  let d = $('custom-range');
  if (!d) {
    d = el('dialog', { id: 'custom-range', class: 'modal', 'aria-labelledby': 'custom-range-title' });
    document.body.append(d);
    d.addEventListener('click', (ev) => { if (ev.target === d) d.close(); });
  }
  const pad = (n) => String(n).padStart(2, '0');
  const local = (t) => { const x = new Date(t); return `${x.getFullYear()}-${pad(x.getMonth() + 1)}-${pad(x.getDate())}T${pad(x.getHours())}:${pad(x.getMinutes())}`; };
  const t = queryTime(queryBox.value);
  const now = Date.now();
  const parsed = (v) => { const x = v && /^\d{4}-/.test(v) ? Date.parse(v) : NaN; return isNaN(x) ? null : x; };
  const from = el('input', { type: 'datetime-local', id: 'cr-from', class: 'input', required: '', value: local(parsed(t.earliest) ?? now - 3600e3) });
  const to = el('input', { type: 'datetime-local', id: 'cr-to', class: 'input', required: '', value: local(parsed(t.latest) ?? now) });
  const err = el('p', { class: 'field-error hidden', id: 'cr-error', role: 'alert' });
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'this browser’s time zone';
  const form = el('form', { method: 'dialog' },
    el('div', { class: 'modal__head' }, el('div', {}, el('h2', { class: 'modal__title', id: 'custom-range-title' }, 'Custom time range'),
      el('p', { class: 'modal__desc' }, `Times are in ${zone}.`)),
    el('button', { type: 'button', class: 'btn btn--ghost btn--icon btn--sm modal__close', 'aria-label': 'Close', onclick: () => d.close() }, icon('x'))),
    el('div', { class: 'modal__body' },
      el('div', { class: 'field' }, el('label', { class: 'label', for: 'cr-from' }, 'From'), from),
      el('div', { class: 'field' }, el('label', { class: 'label', for: 'cr-to' }, 'To'), to), err),
    el('div', { class: 'modal__foot' },
      el('button', { type: 'button', class: 'btn btn--ghost', onclick: () => d.close() }, 'Cancel'),
      el('button', { type: 'submit', class: 'btn btn--primary' }, 'Search this range')));
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const a = Date.parse(from.value);
    const b = Date.parse(to.value);
    const bad = isNaN(a) || isNaN(b) ? 'Enter a start and an end.' : a >= b ? 'The end must be after the start.' : '';
    err.textContent = bad;
    err.classList.toggle('hidden', !bad);
    (isNaN(a) ? from : to).setAttribute('aria-invalid', String(!!bad));
    if (bad) return;
    d.close();
    setQueryRange(a, b);
  });
  d.replaceChildren(form);
  d.showModal();
  from.focus();
}

// While a search runs, Stop takes Search's place and the status line
// counts the seconds, from the second one on.
let searchTimer = 0;
function setSearching(on) {
  const hadFocus = document.activeElement === $('stop') || document.activeElement === $('run');
  $('run').disabled = on;
  $('run').classList.toggle('hidden', on);
  $('stop').classList.toggle('hidden', !on);
  if (hadFocus) (on ? $('stop') : $('run')).focus();
  if (on) $('results-card').setAttribute('aria-busy', 'true');
  else $('results-card').removeAttribute('aria-busy');
  if (on) $('histogram').classList.add('is-loading');
  clearInterval(searchTimer);
  searchTimer = 0;
  if (on) {
    const start = Date.now();
    searchTimer = setInterval(() => {
      const secs = Math.round((Date.now() - start) / 1000);
      const st = $('status').querySelector('.searching');
      if (st && secs >= 2) st.textContent = `Searching… ${secs} s`;
    }, 1000);
  }
}

function showResultsStopped() {
  $('result-tabs').replaceChildren();
  $('status').replaceChildren();
  $('results-card').querySelector('.results-head').classList.add('hidden');
  $('histogram').classList.add('hidden');
  $('chart').classList.add('hidden');
  $('results').classList.remove('hidden');
  $('results').replaceChildren(stateBox({ iconName: 'circle-x', title: 'Search stopped', text: 'Nothing was kept from it. Narrow the search or the time range, then search again.',
    action: el('button', { type: 'button', class: 'btn btn--secondary btn--sm', onclick: () => runSearch() }, icon('play'), 'Search again') }));
}

// skeletonTable keeps the card's shape while a search runs.
function skeletonTable(cols = 4, rows = 6) {
  const widths = [72, 48, 60, 36, 54, 42];
  return el('div', { class: 'table-wrap' }, el('table', { class: 'table', 'aria-busy': 'true', 'aria-label': 'Loading results' }, el('tbody', {},
    ...Array.from({ length: rows }, (_, r) => el('tr', {}, ...Array.from({ length: cols }, (__, c) => el('td', {},
      el('span', { class: 'skeleton', style: `width:${widths[(r + c * 2) % widths.length]}%` }))))))));
}

function showResultsLoading() {
  setSearching(true);
  const card = $('results-card');
  card.classList.remove('hidden');
  card.querySelector('.results-head').classList.remove('hidden');
  $('status').replaceChildren(el('span', { class: 'searching' }, 'Searching…'));
  $('chart').classList.add('hidden');
  releaseCharts($('chart'));
  $('results').classList.remove('hidden');
  $('results').replaceChildren(skeletonTable());
}

// stateBox draws the .empty block used for no results and for errors.
function stateBox({ tone, iconName, title, text, action, hint }) {
  const box = el('div', { class: 'empty' },
    el('span', { class: 'empty__icon' }, icon(iconName)), el('div', { class: 'empty__title' }, title),
    el('p', { class: 'empty__text' }, ...[].concat(text)),
    action ? el('div', { class: 'empty__actions' }, action) : null,
    hint ? el('p', { class: 'empty__hint' }, hint) : null);
  if (tone) box.dataset.tone = tone;
  return box;
}
function retryButton(onclick) {
  return el('button', { type: 'button', class: 'btn btn--secondary btn--sm', onclick }, icon('refresh-cw'), 'Try again');
}

function showResultsError(e) {
  $('result-tabs').replaceChildren();
  $('status').replaceChildren();
  $('results-card').querySelector('.results-head').classList.add('hidden');
  $('histogram').classList.add('hidden');
  $('chart').classList.add('hidden');
  $('results').classList.remove('hidden');
  $('results').replaceChildren(stateBox({ tone: 'danger', iconName: 'circle-alert', title: 'The search failed', text: e.message, action: retryButton(runSearch) }));
}

// searchRangeText says which time range a search covered, for messages.
function searchRangeText(query) {
  if (/\b(earliest|latest)\s*=/i.test(splitPipes(query)[0])) return 'in this time range';
  const opt = $('time').selectedOptions[0];
  return $('time').value === '0' ? 'at any time' : 'in the ' + opt.textContent.toLowerCase();
}
// bareWord returns the first plain word searched as text (not field=value,
// a keyword or a wildcard) in a query's search, or ''.
function bareWord(query) {
  const words = (splitPipes(query)[0] || '').trim().split(/\s+/);
  return words.find((w) => /^[\p{L}\p{N}_]+$/u.test(w) && !/^(AND|OR|NOT|IN)$/.test(w)) || '';
}
function noResults(query, matched) {
  const opts = [...$('time').options];
  let next = /\b(earliest|latest)\s*=/i.test(splitPipes(query)[0]) ? null : opts[$('time').selectedIndex + 1];
  if (next && (next.value === QUERY_TIME || next.hidden)) next = null; // All time is the last range
  // Events matched, but the commands after the search made no rows: a
  // longer range or the Health page won't help, the commands will.
  if (matched > 0) {
    const by = [...new Set([...(splitPipes(query)[1] || '').matchAll(/\bby\s+([\w.,\s]+?)(?=\s*(\||$|\n))/gi)]
      .flatMap((m) => m[1].split(/[\s,]+/)).filter(Boolean))];
    return stateBox({
      iconName: 'search', title: 'No rows',
      text: [`${matched.toLocaleString()} ${matched === 1 ? 'event' : 'events'} matched, but the commands after the search made no rows.` +
        (by.length ? ` Rows are grouped by ${by.join(', ')}: events without ${by.length === 1 ? 'that field' : 'those fields'} are left out. Check the names on the Events tab.` : '')],
    });
  }
  return stateBox({
    iconName: 'search', title: 'No matching events',
    text: bareWord(query)
      // LP-04: a word that finds nothing is more often part of a longer
      // word than out of range.
      ? ['Nothing matched ' + searchRangeText(query) + `. A word matches whole words in the event text, and the start of names such as ${bareWord(query)}.exe, but not text inside a word: try *${bareWord(query)}* to find it anywhere, or a longer range.`]
      : pageAllowed('health')
        ? ['Nothing matched ' + searchRangeText(query) + '. Try a longer range, or check on the ', el('a', { href: '#health', 'data-page': 'health' }, 'Health'), ' page that data is arriving.']
        : ['Nothing matched ' + searchRangeText(query) + '. Try a longer range.'],
    hint: typeof samplePointer === 'function' ? samplePointer() : null,
    action: next ? el('button', {
      type: 'button', class: 'btn btn--secondary btn--sm',
      onclick: () => { $('time').value = next.value; $('time').dispatchEvent(new Event('change')); },
    }, 'Search ' + (next.value === '0' ? 'all time' : next.textContent.toLowerCase())) : null,
  });
}

// vizInfo says how a result can be charted: a timechart over time, or a
// table as bars of its first number column. Null when it cannot be.
function vizInfo(res) {
  const rows = res.rows || [];
  if (!rows.length) return null;
  if (res.kind === 'timechart') return { kind: 'time' };
  if (res.kind !== 'table') return null;
  const cols = res.columns || [];
  const value = cols.find((c) => c !== 'percent' && rows.every((r) => r[c] == null || typeof r[c] === 'number') && rows.some((r) => typeof r[c] === 'number'));
  if (!value) return null;
  const labels = cols.filter((c) => c !== value && c !== 'percent' && !rows.every((r) => typeof r[c] === 'number'));
  return { kind: 'bars', value, labels };
}

function renderResult() {
  const res = lastSearch.res;
  $('results-card').classList.remove('hidden');
  $('results-card').querySelector('.results-head').classList.remove('hidden');
  const n = res.matched || 0;
  const stats = [
    el('span', {}, el('b', {}, n.toLocaleString()), n === 1 ? ' event' : ' events', el('span', { class: 'hide-sm' }, ' matched')),
    el('span', { class: 'hide-sm', 'aria-hidden': 'true' }, '·'),
    el('span', { class: 'hide-sm' }, `${(res.took_ms || 0).toLocaleString()} ms`),
  ];
  if ((res.summaries || []).length) {
    stats.push(el('span', { class: 'badge hide-sm', title: `Read the summaries of ${res.summaries.map((m) => m.replaceAll('_', ' ')).join(', ')} for most of the time range and events for the rest, which is faster on long ranges.` }, 'Summarized'));
  }
  if (res.time_zone) stats.push(el('span', { class: 'badge hide-sm', title: `Days, weeks, @d and strftime use your browser's time zone, ${res.time_zone}.` }, res.time_zone));
  if (res.sampled) stats.push(el('span', { class: 'badge badge--warning', title: `${(res.matched || 0).toLocaleString()} events matched, but the commands after the search ran over only the newest ${res.sampled.toLocaleString()}, so these results cover only those. Narrow the search, or put stats right after it to count every event.` }, 'Sampled'));
  if (res.approximate) stats.push(el('span', { class: 'badge badge--warning', title: 'The series were picked from each shard\'s most common values, and some shard had more than it sends, so a series near the cut may be missing. Narrow the search or the time range for exact series.' }, 'Approximate'));
  if (res.estimated) stats.push(el('span', { class: 'badge badge--warning', title: 'OpenSearch estimated some numbers: percentiles and medians come from a summary of the values, and distinct counts above 3,000 are close but not exact.' }, 'Estimated'));
  if (res.mixed_fields && res.mixed_fields.length) stats.push(el('span', { class: 'badge badge--warning', title: 'Some days store ' + res.mixed_fields.join(', ') + ' as a number or true/false and others as text. Text compared with these fields matched nothing on the days it could not run, groups by them use their values as text, and sums and averages read numbers written as text. Send them the same way every day.' }, 'Mixed field types'));
  if (res.skipped_indices && res.skipped_indices.length) stats.push(el('span', { class: 'badge badge--warning', title: 'The search failed on ' + res.skipped_indices.join(', ') + ', usually because a field there is stored as another type, and ran without them: these results leave those indices out.' }, 'Partial'));
  if (res.truncated) {
    const why = res.ranked
      ? 'There were more groups than the server keeps, so it kept those with the most events (or that rank first in the sort that follows). Narrow the search to see the rest.'
      : 'The server stopped at its row limit, so some rows are missing, and a sort or top over these rows may rank the wrong ones. Narrow the search to see them all.';
    stats.push(el('span', { class: 'badge badge--warning', title: why }, 'Truncated'));
  } else if (res.ranked) {
    stats.push(el('span', { class: 'badge hide-sm', title: 'There were more groups than the server keeps, so OpenSearch ranked them and returned the top ones. With several shards, counts of groups near the cut can be slightly low.' }, 'Ranked'));
  }
  stats.push(el('button', {
    type: 'button', class: 'btn btn--ghost btn--icon btn--sm', title: 'Copy a link that opens this search with its time range', 'aria-label': 'Copy a link to this search', onclick: () => copyLink(searchLink(lastSearch.query, lastSearch.earliest)),
  }, icon('link')));
  if ((res.rows || []).length) {
    stats.push(el('button', {
      type: 'button', class: 'btn btn--ghost btn--icon btn--sm', title: 'Download as CSV', 'aria-label': 'Download results as CSV', onclick: exportResults,
    }, icon('download')));
  }
  $('status').replaceChildren(...stats);
  renderTabs();
  showTab(lastSearch.tab);
}

function renderTabs() {
  const res = lastSearch.res;
  const tabs = [];
  if (res.kind !== 'events') tabs.push(['stats', 'Statistics', (res.rows || []).length]);
  if (res.kind === 'events' || lastSearch.eventsQuery) tabs.push(['events', 'Events', res.matched || 0]);
  if (vizInfo(res)) tabs.push(['viz', 'Visualize', null]);
  $('result-tabs').replaceChildren(...tabs.map(([id, label, count]) => el('button', {
    type: 'button', class: 'tab', role: 'tab', id: 'rtab-' + id, 'aria-selected': String(id === lastSearch.tab), tabindex: id === lastSearch.tab ? '0' : '-1',
    onclick: () => showTab(id),
  }, label, count == null ? null : el('span', { class: 'count' }, count.toLocaleString()))));
}
$('result-tabs').addEventListener('keydown', (ev) => {
  if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
  const tabs = [...$('result-tabs').children];
  const i = tabs.indexOf(document.activeElement);
  if (i < 0) return;
  const t = tabs[(i + (ev.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
  t.focus();
  t.click();
});

async function showTab(id) {
  const run = lastSearch;
  if (!run) return;
  run.tab = id;
  [...$('result-tabs').children].forEach((t) => {
    const on = t.id === 'rtab-' + id;
    t.setAttribute('aria-selected', String(on));
    t.tabIndex = on ? 0 : -1;
  });
  const res = run.res;
  const chart = $('chart');
  const box = $('results');
  hideCellMenu();
  chart.setAttribute('aria-labelledby', 'rtab-' + id);
  box.setAttribute('aria-labelledby', 'rtab-' + id);
  if (id === 'viz') {
    box.classList.add('hidden');
    chart.classList.remove('hidden');
    const v = vizInfo(res);
    if (v.kind === 'time') {
      drawTimeChart(chart, res, { legend: true, label: 'Search results over time' });
    } else {
      drawBars(chart, res.rows.slice(0, 25).map((r) => ({
        label: v.labels.length ? v.labels.map((c) => fmtValue(r[c])).join(' · ') : v.value,
        value: Number(r[v.value]) || 0,
        filter: v.labels.length === 1 && r[v.labels[0]] != null ? v.labels[0] + '=' + quoteValue(r[v.labels[0]]) : null,
      })), v.value);
    }
    return;
  }
  releaseCharts(chart);
  chart.classList.add('hidden');
  box.classList.remove('hidden');
  if (id === 'stats') {
    renderTable(box, res, { kind: res.kind, sortable: true });
    return;
  }
  // Events: the result itself, or the events behind a summary, fetched
  // the first time the tab opens.
  if (run.events) {
    renderTable(box, run.events, { kind: 'events', sortable: res.kind === 'events', matched: res.matched });
    return;
  }
  box.replaceChildren(skeletonTable());
  try {
    run.events = await api('api/search', { query: run.eventsQuery, earliest: run.earliest, time_zone: viewerZone() });
  } catch (e) {
    if (lastSearch !== run || run.tab !== 'events') return;
    box.replaceChildren(stateBox({ tone: 'danger', iconName: 'circle-alert', title: 'Could not load the events', text: e.message, action: retryButton(() => showTab('events')) }));
    return;
  }
  if (lastSearch === run && run.tab === 'events') renderTable(box, run.events, { kind: 'events', sortable: false, matched: res.matched });
}

// Entity values read as chips, as everywhere else in Signalith.
const SEARCH_ENTITY_FIELDS = {
  user: 'user', src_user: 'user', dest_user: 'user', user_name: 'user', risk_object: null,
  host: 'host', dest_host: 'host', src_host: 'host', dvc: 'host',
  process_name: 'process', parent_process_name: 'process',
  file_name: 'file', file_path: 'file', domain: 'domain', url: 'domain', query: 'domain',
  hash: 'hash', file_hash: 'hash', md5: 'hash', sha1: 'hash', sha256: 'hash',
};
const SEARCH_IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f]*:[0-9a-f:]+$/i;
function searchEntityKind(col, v) {
  if (typeof v !== 'string' || !v || v.length > 80) return null;
  if (SEARCH_IP_RE.test(v)) return 'ip';
  if (SEARCH_ENTITY_FIELDS[col]) return SEARCH_ENTITY_FIELDS[col];
  const f = fields.find((x) => x.name === col);
  return f && f.type === 'ip' ? 'ip' : null;
}

// currentSort reads a trailing "| sort [-]field" so the header can show it.
function currentSort(q) {
  const m = q.match(/\n?\|\s*sort\s+(-?)([^\s|,]+)\s*$/);
  return m ? { col: m[2], desc: m[1] === '-' } : null;
}

// drawBars charts a summary as one row per value: label, a bar, the
// number. A row with a filter adds it to the search when clicked.
function drawBars(box, items, valueName) {
  const max = Math.max(...items.map((it) => it.value), 0) || 1;
  releaseCharts(box);
  box.replaceChildren(el('ol', { class: 'hbars', 'aria-label': 'Chart of ' + valueName }, ...items.map((it) => {
    const pct = Math.max(0.5, 100 * it.value / max).toFixed(1);
    const kids = [el('span', { class: 'hbar__label' }, it.label), el('span', { class: 'hbar__track', 'aria-hidden': 'true' }, el('span', { style: `--w:${pct}%` })), el('span', { class: 'hbar__value' }, fmtCompact(it.value))];
    const row = it.filter
      ? el('button', { type: 'button', class: 'hbar', title: `${it.label}: ${fmtValue(it.value)}. Click to filter on it.`, onclick: () => addSearchTerm(it.filter) }, ...kids)
      : el('div', { class: 'hbar', title: `${it.label}: ${fmtValue(it.value)}` }, ...kids);
    return el('li', {}, row);
  })));
}

// Events read best as a list: the time, then the raw text with the key
// fields under it. Columns added by | enrich follow the field they describe.
const EVENT_FIELDS = ['host', 'sourcetype', 'action', 'user', 'src', 'dest', 'process_name', 'signature', 'ja4', 'ja3', 'ja3s', 'ja4s'];
// PIVOTS are fields whose value names the same thing in every event that
// has it, whatever the search: a TLS fingerprint (one client program, or
// one server's answer) or one connection seen by Zeek and Suricata. The
// cell menu searches everything with the value, and who has it.
const PIVOTS = {
  ja3: { what: 'TLS client fingerprint', by: 'src', who: 'clients', other: 'dest', others: 'servers' },
  ja4: { what: 'TLS client fingerprint', by: 'src', who: 'clients', other: 'dest', others: 'servers' },
  ja3s: { what: 'TLS server fingerprint', by: 'dest', who: 'servers', other: 'src', others: 'clients' },
  ja4s: { what: 'TLS server fingerprint', by: 'dest', who: 'servers', other: 'src', others: 'clients' },
  community_id: { what: 'connection', conn: true },
};
function pivotItems(item, field, value) {
  const p = PIVOTS[field];
  if (!p || value == null || value === '') return [];
  const term = field + '=' + quoteValue(value);
  const run = (q) => { setQuery(q); runSearch(); };
  if (p.conn) return [item('network', 'Show this connection in every log', () => run(term + '\n| sort _time'))];
  return [
    item('fingerprint', `Search every event with this ${p.what}`, () => run(term)),
    item('chart-bar', `List the ${p.who} with this ${p.what}`, () => run(`${term}\n| stats count, dc(${p.other}) as ${p.others} by ${p.by}\n| sort -count`)),
  ];
}
// An open event lists every field it has, like an event viewer: the
// event's own fields first, then where and when it came from. Each value
// can be added to the search or excluded from it in one click, and a click
// on the value opens the same menu as the chips.
const EVENT_DEFAULT_FIELDS = ['_time', 'host', 'source', 'sourcetype', 'index', 'datamodel'];
const SAFE_FIELD_RE = /^[A-Za-z_][\w.:@-]*$/;
function eventDetail(r, opts) {
  const isDefault = (k) => EVENT_DEFAULT_FIELDS.includes(k) || k.startsWith('signalith_');
  const has = (k) => k !== '_raw' && r[k] != null && r[k] !== '';
  const keys = Object.keys(r).filter(has);
  const byName = (a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' });
  const own = keys.filter((k) => !isDefault(k)).sort(byName);
  const dflt = [...EVENT_DEFAULT_FIELDS.filter((k) => keys.includes(k)), ...keys.filter((k) => k.startsWith('signalith_')).sort(byName)];
  const show = (k, v) => (k === '_time' ? fmtTime(v) : v !== null && typeof v === 'object' && !Array.isArray(v) ? JSON.stringify(v) : fmtValue(v));
  const act = (iconName, label, term) => el('button', {
    type: 'button', class: 'btn btn--ghost btn--icon btn--sm ev-kv__act', title: label, 'aria-label': label,
    onclick: (ev) => { ev.stopPropagation(); addSearchTerm(term); },
  }, icon(iconName));
  const row = (k) => {
    const v = r[k];
    const text = show(k, v);
    // A filter needs one plain value and a field name the query language reads.
    const filterable = k !== '_time' && SAFE_FIELD_RE.test(k) && (typeof v !== 'object' || v === null);
    const value = el('button', { type: 'button', class: 'ev-kv__v', title: text }, text);
    value.addEventListener('click', (ev) => showCellMenu(ev, k, v, 'events', r, opts.sortable));
    return el('tr', {},
      el('th', { scope: 'row', class: 'ev-kv__k', title: k }, k),
      el('td', {}, value),
      el('td', { class: 'ev-kv__acts' }, ...(filterable ? [
        act('filter', `Add ${k}=${text} to the search`, k + '=' + filterValue(v)),
        act('filter-x', `Exclude ${k}=${text} from the search`, k + '!=' + filterValue(v)),
      ] : [])));
  };
  const group = (title, ks) => (ks.length ? [el('tr', { class: 'ev-kv__group' }, el('th', { colspan: '3', scope: 'colgroup' }, title)), ...ks.map(row)] : []);
  const pin = can('analyst') && typeof pinEventToCase === 'function'
    ? el('button', { type: 'button', class: 'btn btn--ghost btn--sm', onclick: () => pinEventToCase(r) }, icon('pin'), 'Pin to a case') : null;
  const copy = el('button', {
    type: 'button', class: 'btn btn--ghost btn--sm',
    onclick: () => navigator.clipboard.writeText(JSON.stringify(r, null, 2)).then(() => { if (typeof toast === 'function') toast('Copied the event as JSON.'); }, () => {}),
  }, icon('copy'), 'Copy as JSON');
  return el('div', { class: 'ev-detail__body' },
    el('div', { class: 'ev-detail__head' },
      el('span', { class: 'ev-detail__count' }, `${keys.length} field${keys.length === 1 ? '' : 's'}`),
      el('span', { class: 'ev-detail__actions' }, copy, pin)),
    el('table', { class: 'ev-kv' }, el('colgroup', {}, el('col', { class: 'ev-kv__kc' }), el('col'), el('col', { class: 'ev-kv__ac' })), el('tbody', {}, ...group('Event', own), ...group('Time and source', dflt))));
}
function renderEvents(box, res, opts) {
  const rows = res.rows || [];
  if (!rows.length) {
    box.replaceChildren(noResults(lastSearch.query));
    return;
  }
  const cols = res.columns || [];
  const enriched = (c) => cols.filter((x) => x.startsWith(c + '_') && /_(name|owner|priority|category|watchlist)$/.test(x));
  const keys = EVENT_FIELDS.filter((c) => cols.includes(c)).flatMap((c) => [c, ...enriched(c)]);
  const timeHead = el('th', { scope: 'col', class: 'time' });
  if (opts.sortable) {
    const sort = currentSort(lastSearch.query);
    const on = sort && sort.col === '_time';
    timeHead.setAttribute('aria-sort', on ? (sort.desc ? 'descending' : 'ascending') : 'none');
    timeHead.append(el('button', { type: 'button', class: 'th-sort', title: 'Sort by time', onclick: () => sortBy('_time') }, 'Time',
      icon(on ? (sort.desc ? 'arrow-down' : 'arrow-up') : 'arrow-up-down', on ? 'is-on' : '')));
  } else {
    timeHead.append('Time');
  }
  // Which events are open, kept while the same results are shown again.
  const open = res.openEvents || (res.openEvents = new Set());
  const row = (r, ri) => {
    const d = new Date(r._time);
    const time = el('td', { class: 'time' });
    if (r._time != null) {
      time.append(...(isNaN(d) ? [showText(fmtValue(r._time))] : [
        el('span', { class: 'ev-date' }, fmtDay(d)),
        el('span', { class: 'ev-clock' }, d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }))]));
      time.title = fmtTime(r._time);
      time.addEventListener('click', (ev) => showCellMenu(ev, '_time', r._time, 'events', r, opts.sortable));
    }
    const event = el('td', { class: 'event' });
    if (r._raw != null && r._raw !== '') {
      const raw = el('div', { class: 'ev-raw', title: 'Click to show every field' }, fmtValue(r._raw));
      // A click opens the event's fields; dragging to select text does not.
      raw.addEventListener('click', () => { if (!String(window.getSelection() || '')) toggle(); });
      event.append(raw);
    }
    const chips = keys.filter((k) => r[k] != null && r[k] !== '').map((k) => {
      const v = fmtValue(r[k]);
      const b = el('button', { type: 'button', class: 'ev-field', title: `${k}=${v}` }, el('span', { class: 'ev-field__k' }, k + '='), el('span', { class: 'ev-field__v' }, v));
      b.addEventListener('click', (ev) => showCellMenu(ev, k, r[k], 'events', r, opts.sortable));
      return b;
    });
    if (chips.length) event.append(el('div', { class: 'ev-fields' }, ...chips));
    const detailId = 'ev-detail-' + ri;
    const btn = el('button', { type: 'button', class: 'ev-toggle', 'aria-expanded': 'false', 'aria-controls': detailId, 'aria-label': 'Show every field of this event', title: 'Show every field' }, icon('chevron-right', 'icon--sm'));
    const detail = el('tr', { class: 'ev-detail', id: detailId, hidden: true });
    const tr = el('tr', { class: 'ev-row' }, el('td', { class: 'ev-tog' }, btn), time, event);
    function toggle(on = detail.hidden) {
      if (on && !detail.firstChild) detail.append(el('td', { colspan: '3' }, eventDetail(r, opts)));
      detail.hidden = !on;
      tr.classList.toggle('is-open', on);
      btn.setAttribute('aria-expanded', String(on));
      btn.setAttribute('aria-label', on ? 'Hide the fields of this event' : 'Show every field of this event');
      btn.title = on ? 'Hide the fields' : 'Show every field';
      if (on) open.add(ri); else open.delete(ri);
    }
    btn.addEventListener('click', () => toggle());
    if (open.has(ri)) toggle(true);
    return [tr, detail];
  };
  const tbody = el('tbody');
  const kids = [el('div', { class: 'table-wrap' }, el('table', { class: 'table table--compact res-events' },
    el('thead', {}, el('tr', {}, el('th', { scope: 'col', class: 'ev-tog' }, el('span', { class: 'sr-only' }, 'Fields')), timeHead, el('th', { scope: 'col' }, 'Event'))), tbody))];
  const matched = opts.matched || res.matched || 0;
  const foot = el('div', { class: 'table-foot' });
  kids.push(foot);
  pagedRows(res, rows, tbody, foot, row, (done) => {
    const n = (x) => x.toLocaleString();
    if (matched > rows.length) {
      return (done < rows.length ? `Showing ${n(done)} of the first ${n(rows.length)}` : `Showing the first ${n(rows.length)}`) +
        ` of ${n(matched)} matching events. Narrow the search, or add | head to choose how many.`;
    }
    return done < rows.length ? `Showing ${n(done)} of ${n(rows.length)} events.` : '';
  }, 'events');
  box.replaceChildren(...kids);
}

// pagedRows fills a results table a page at a time, so a big result
// doesn't hold the tab up while every row is drawn: the first page, then a
// "Show more" button for the next. How far it got is kept on the result, so
// switching tabs shows the same rows again. Rows are appended one by one:
// a spread of thousands of
// rows into one call overflows the stack. note(done) is the footer's text.
const RESULT_PAGE = 200;
function pagedRows(res, rows, tbody, foot, make, note, what) {
  const key = 'shown_' + what;
  res[key] = Math.min(rows.length, Math.max(res[key] || 0, RESULT_PAGE));
  let done = 0;
  const fill = () => {
    const frag = document.createDocumentFragment();
    for (; done < res[key]; done++) {
      const made = make(rows[done], done);
      for (const n of [].concat(made)) frag.append(n);
    }
    tbody.append(frag);
    const left = rows.length - done;
    const text = note(done);
    const parts = text ? [el('span', {}, text)] : [];
    if (left > 0) {
      parts.push(el('button', { type: 'button', class: 'link-btn table-foot__more', onclick: () => { res[key] = Math.min(rows.length, done + RESULT_PAGE * 5); fill(); } },
        `Show ${Math.min(left, RESULT_PAGE * 5).toLocaleString()} more`));
    }
    foot.replaceChildren(...parts);
    foot.classList.toggle('hidden', !parts.length);
  };
  fill();
}

function renderTable(box, res, opts) {
  releaseCharts($('chart'));
  if (opts.kind === 'events') {
    renderEvents(box, res, opts);
    return;
  }
  const rows = res.rows || [];
  const cols = res.columns || [];
  if (!rows.length) {
    box.replaceChildren(noResults(lastSearch.query, res.matched || 0));
    return;
  }
  const isNum = (c) => rows.every((r) => r[c] == null || typeof r[c] === 'number') && rows.some((r) => typeof r[c] === 'number');
  const numCols = new Set(cols.filter((c) => isNum(c) && !timeCol(c)));
  // A short bar beside the first count of a summary table, so the big
  // values stand out.
  const barCol = opts.kind === 'table' && rows.length > 1 ? cols.find((c) => numCols.has(c) && c !== 'percent') : null;
  const barMax = barCol ? rows.reduce((m, r) => Math.max(m, Number(r[barCol]) || 0), 0) || 1 : 1;
  const sort = opts.sortable ? currentSort(lastSearch.query) : null;
  const head = cols.map((c) => {
    const th = el('th', { scope: 'col' });
    if (numCols.has(c)) th.className = 'num';
    if (!opts.sortable) { th.append(showText(String(c))); return th; }
    const on = sort && sort.col === c;
    th.setAttribute('aria-sort', on ? (sort.desc ? 'descending' : 'ascending') : 'none');
    th.append(
      el('button', { type: 'button', class: 'th-sort', title: `Sort by ${c}`, onclick: () => sortBy(c) }, c,
        icon(on ? (sort.desc ? 'arrow-down' : 'arrow-up') : 'arrow-up-down', on ? 'is-on' : '')));
    return th;
  });
  const drill = res.drill && opts.kind !== 'events' ? res.drill : null;
  const row = (r, ri) => el('tr', {}, ...cols.map((c) => {
    const v = r[c];
    const td = el('td', { 'data-label': c });
    if (numCols.has(c)) td.className = 'num';
    if (c === '_raw') td.className = 'raw';
    if (c === '_time') td.className = 'time';
    const go = drill ? () => searchDrill(res, ri, c) : null;
    if (go && numCols.has(c) && c !== 'percent' && v != null) {
      td.classList.add('drill');
      td.title = DRILL_TITLE;
      td.addEventListener('click', (ev) => { ev.stopPropagation(); go(); });
    } else td.addEventListener('click', (ev) => showCellMenu(ev, c, v, opts.kind, r, false, go));
    if (v == null || v === '') return td;
    const text = c === '_time' || timeCol(c) ? fmtTime(v) : fmtValue(v);
    const kind = searchEntityKind(c, v);
    if (c === barCol) {
      td.append(el('div', { class: 'bar-cell' }, el('span', {}, text), el('span', { class: 'bar', 'aria-hidden': 'true' }, el('span', { style: `--w:${Math.max(1, 100 * (Number(v) || 0) / barMax).toFixed(1)}%` }))));
    } else if (kind) {
      td.append(el('span', { class: 'chip', 'data-kind': kind, title: text }, el('span', {}, text)));
    } else {
      td.append(showText(text));
    }
    return td;
  }));
  const tbody = el('tbody');
  const table = el('table', { class: 'table' + (cols.length > 3 ? ' res-stack' : '') },
    el('thead', {}, el('tr', {}, ...head)), tbody);
  const foot = el('div', { class: 'table-foot' });
  box.replaceChildren(el('div', { class: 'table-wrap' }, table), foot);
  pagedRows(res, rows, tbody, foot, row, (done) => (done < rows.length ? `Showing ${done.toLocaleString()} of ${rows.length.toLocaleString()} rows.` : ''), 'rows');
}

function sortBy(col) {
  const q = queryBox.value.trim();
  const m = q.match(/\n?\|\s*sort\s+(-?)([^\s|]+)\s*$/);
  let desc = true;
  let base = q;
  if (m && m[2] === col) { desc = m[1] !== '-'; base = q.slice(0, m.index); }
  else if (m) base = q.slice(0, m.index);
  setQuery(base + '\n| sort ' + (desc ? '-' : '') + col);
  runSearch();
}

function fmtValue(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'number' && !Number.isInteger(v)) return v.toLocaleString(undefined, { maximumFractionDigits: 2 });
  if (Array.isArray(v)) return v.join(', ');
  return String(v);
}

// timeCol is true for a stats column that holds a time in epoch seconds:
// min(_time), max(_time), latest(_time), first_seen, lastTime and the like.
const timeCol = (c) => /\(_time\)$|^(first|last)_?(seen|time)$/i.test(c);

// fmtTime is how every page shows a time: the date and a 24-hour clock
// in the browser's time zone, which timeTitle names. opts.seconds false
// leaves out the seconds.
function fmtTime(v, opts) {
  // Numbers from stats, such as min(_time) or first_seen, are epoch
  // seconds; a JavaScript time is in milliseconds.
  if (typeof v === 'string' && /^\d+(\.\d+)?$/.test(v)) v = Number(v);
  if (typeof v === 'number' && Math.abs(v) < 1e12) v *= 1000;
  const d = v instanceof Date ? v : new Date(v);
  if (isNaN(d)) return fmtValue(v);
  const o = { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' };
  if (!opts || opts.seconds !== false) o.second = '2-digit';
  return d.toLocaleString(undefined, o);
}

// fmtDay is a date without the time, the same way on every page.
function fmtDay(v) {
  const d = v instanceof Date ? v : new Date(v);
  return isNaN(d) ? '' : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

// zoneName is the short name of the browser's time zone at a time (EST,
// GMT+1), which every page uses for the times it shows.
function zoneName(v) {
  try {
    const part = new Intl.DateTimeFormat(undefined, { timeZoneName: 'short' }).formatToParts(v ? new Date(v) : new Date()).find((x) => x.type === 'timeZoneName');
    return part ? part.value : '';
  } catch (_) { return ''; }
}

// timeTitle is the tooltip for a time: the full time and its zone.
function timeTitle(v) {
  const d = new Date(v);
  if (isNaN(d)) return '';
  const iana = viewerZone();
  return `${fmtTime(d)} ${zoneName(d)}${iana ? ' (' + iana + ')' : ''}`;
}

// ---------- export ----------
// csvCell writes one value as a CSV cell. A cell that a spreadsheet would
// run as a formula gets a leading quote. The test is on the text written,
// so a multivalue field is checked after its values are joined; only a
// number is left as it is, so a negative count stays a number.
function csvCell(v) {
  let s = v == null ? '' : Array.isArray(v) ? v.join(', ') : String(v);
  if (typeof v !== 'number' && /^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

// exportResults downloads what the open tab shows as CSV (see csvCell).
function exportResults() {
  const run = lastSearch;
  if (!run) return;
  const res = run.tab === 'events' && run.events ? run.events : run.res;
  const cols = res.columns || [];
  const cell = csvCell;
  const csv = [cols.map(cell).join(','), ...(res.rows || []).map((r) => cols.map((c) => cell(r[c])).join(','))].join('\r\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  const a = el('a', { href: url, download: `signalith-search-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}.csv` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

// ---------- histogram ----------
// Events over time for the search part of the query, as a strip of bars
// above the results. Skipped when a command before any summary drops
// events (where, threatmatch, head, dedup), since the bars would overcount.
const HIST_SPAN = { '-15m': '30s', '-1h': '1m', '-4h': '5m', '-24h': '30m', '-7d': '3h', '-30d': '12h' };
function hideHistogram() {
  const box = $('histogram');
  box.classList.add('hidden');
  box.classList.remove('is-loading');
  box.replaceChildren();
}
async function loadHistogram(seq, query, earliest) {
  const box = $('histogram');
  const segs = pipeSegments(query);
  if (['where', 'threatmatch', 'head', 'dedup'].includes(commandOf(segs[1]))) { hideHistogram(); return; }
  const search = segs[0].trim() || '*';
  const ownTime = /\b(earliest|latest)\s*=/i.test(search);
  const fetchHist = (span) => api('api/search', { query: search + '\n| timechart ' + (span ? 'span=' + span + ' ' : '') + 'count', earliest, time_zone: viewerZone() });
  let res;
  try {
    res = await fetchHist(ownTime ? '' : HIST_SPAN[$('time').value] || '1d');
    if (!ownTime && earliest === '0' && (res.rows || []).length < 3) res = await fetchHist('1h');
  } catch (_) {
    if (seq === searchSeq) hideHistogram();
    return;
  }
  if (seq !== searchSeq) return;
  box.classList.remove('is-loading');
  const dur = { m: 60e3, h: 3600e3, d: 86400e3 };
  const m = !ownTime && earliest.match(/^-(\d+)([mhd])$/);
  drawHistogram(box, res.rows || [], m ? [Date.now() - m[1] * dur[m[2]], Date.now()] : null);
}

function drawHistogram(box, rows, range) {
  const pts = rows.map((r) => [Date.parse(r._time), Number(r.count) || 0]).filter((p) => isFinite(p[0])).sort((a, b) => a[0] - b[0]);
  if (!pts.some((p) => p[1] > 0)) { hideHistogram(); return; }
  let step = Infinity;
  for (let k = 1; k < pts.length; k++) if (pts[k][0] > pts[k - 1][0]) step = Math.min(step, pts[k][0] - pts[k - 1][0]);
  if (!isFinite(step)) step = range ? Math.max(60e3, (range[1] - range[0]) / 24) : 3600e3;
  // Fill the gaps and stretch to the chosen range, so quiet hours show.
  let start = pts[0][0];
  let end = pts[pts.length - 1][0];
  if (range && (range[1] - range[0]) / step <= 2000) {
    start -= Math.max(0, Math.ceil((start - range[0]) / step)) * step;
    end += Math.max(0, Math.floor((range[1] - end) / step)) * step;
  }
  const n = Math.min(4000, Math.round((end - start) / step) + 1);
  const counts = new Array(n).fill(0);
  for (const [t, c] of pts) {
    const i = Math.round((t - start) / step);
    if (i >= 0 && i < n) counts[i] += c;
  }
  // Merge neighbours so bars stay at least a few pixels wide.
  const width = $('results-card').clientWidth - 32;
  const maxBars = width > 0 ? Math.max(12, Math.min(72, Math.floor(width / 10))) : 60;
  const group = Math.ceil(n / maxBars);
  const bars = [];
  for (let i = 0; i < n; i += group) {
    bars.push({ t0: start + i * step, t1: start + Math.min(n, i + group) * step, c: counts.slice(i, i + group).reduce((a, b) => a + b, 0) });
  }
  const max = Math.max(...bars.map((b) => b.c)) || 1;
  const total = bars.reduce((a, b) => a + b.c, 0);
  const t0 = bars[0].t0;
  const t1 = bars[bars.length - 1].t1;
  const day = (d) => d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  const hm = (d) => d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const tip = (b) => {
    const a = new Date(b.t0);
    const z = new Date(b.t1);
    const same = a.toDateString() === z.toDateString();
    return `${day(a)}, ${hm(a)} – ${same ? '' : day(z) + ', '}${hm(z)} · ${b.c.toLocaleString()} event${b.c === 1 ? '' : 's'}`;
  };
  // Axis labels sit at round times (every 6 hours, every day...), placed by
  // time, about one per 110px; midnight shows the date.
  const label = (t) => {
    const d = new Date(t);
    const pos = (100 * (t - t0)) / (t1 - t0);
    const attrs = { style: `left:${pos.toFixed(2)}%` };
    if (pos < 4) attrs['data-edge'] = 'start';
    else if (pos > 96) attrs['data-edge'] = 'end';
    return el('span', attrs, d.getHours() + d.getMinutes() === 0 && t1 - t0 >= 6 * 3600e3 ? day(d) : hm(d));
  };
  box.replaceChildren(
    el('div', { class: 'histogram__bars', role: 'img', 'aria-label': `Events over time: ${total.toLocaleString()} events from ${fmtTime(t0)} to ${fmtTime(t1)}` },
      ...bars.map((b) => el('span', b.c
        ? { title: tip(b) + ' · click to search only this time', style: `--h:${Math.max(4, 100 * b.c / max).toFixed(1)}%`, onclick: () => setQueryRange(b.t0, b.t1) }
        : { title: tip(b), 'data-zero': '' }))),
    el('div', { class: 'histogram__axis', 'aria-hidden': 'true' }, ...timeTicks(t0, t1, Math.max(2, Math.min(5, Math.floor(width / 110)))).map(label)));
  box.classList.remove('hidden');
}

// timeTicks picks at most max round times between t0 and t1 (local time):
// whole minutes, hours or days with the smallest step that fits.
function timeTicks(t0, t1, max) {
  const M = 60e3, H = 3600e3, D = 86400e3;
  const steps = [M, 2 * M, 5 * M, 10 * M, 15 * M, 30 * M, H, 2 * H, 3 * H, 6 * H, 12 * H, D, 2 * D, 7 * D, 14 * D, 30 * D];
  const step = steps.find((s) => (t1 - t0) / s <= max) || 30 * D;
  const d = new Date(t0);
  if (step < H) {
    d.setSeconds(0, 0);
    const m = step / M;
    d.setMinutes(Math.ceil((d.getMinutes() + (+d < t0 ? 1 : 0)) / m) * m);
  } else if (step < D) {
    d.setMinutes(0, 0, 0);
    if (+d < t0) d.setHours(d.getHours() + 1);
    const h = step / H;
    while (d.getHours() % h) d.setHours(d.getHours() + 1);
  } else {
    d.setHours(0, 0, 0, 0);
    if (+d < t0) d.setDate(d.getDate() + 1);
  }
  const out = [];
  // add by calendar fields, so a daylight-saving change keeps ticks on the hour
  for (let i = 0; i < 64 && +d <= t1; i++) {
    out.push(+d);
    if (step < H) d.setMinutes(d.getMinutes() + step / M);
    else if (step < D) d.setHours(d.getHours() + step / H);
    else d.setDate(d.getDate() + step / D);
  }
  return out;
}

// ---------- cell actions ----------
// searchDrill opens the events behind row i's number in column col of a
// summary in Search.
const DRILL_TITLE = 'Click to see the events behind this number';
function searchDrill(res, i, col) {
  const dr = res.drill;
  const t = drillTarget(dr, res, i, col);
  const [from, to] = t.bucket || [dr.earliest || (lastSearch && lastSearch.earliest) || undefined, dr.latest || undefined];
  openSearch(drillQuery(dr, t.pairs), from, to);
}

function showCellMenu(ev, col, value, kind, row, canSort, drill) {
  hideCellMenu();
  const item = (iconName, label, act) => el('button', {
    type: 'button', class: 'menu__item', role: 'menuitem', title: label,
    onclick: (e) => { e.stopPropagation(); hideCellMenu(); act(); },
  }, icon(iconName), el('span', {}, label));
  const show = drill ? item('list', 'Show the events behind this row', drill) : null;
  if (show && (value === null || value === undefined || col === 'count' || col === 'percent')) {
    openCellMenu(ev, [show]);
    return;
  }
  const pin = kind === 'events' && row && can('analyst') && typeof pinEventToCase === 'function' ? item('pin', 'Pin this event to a case', () => pinEventToCase(row)) : null;
  if (value === null || value === undefined || col === 'count' || col === 'percent' || (col === '_raw' && !pin)) return;
  if (col === '_raw') {
    openCellMenu(ev, [pin]);
    return;
  }
  const field = col === '_time' ? null : col;
  const items = show ? [show] : [];
  if (field && kind !== 'timechart') {
    items.push(...pivotItems(item, field, value));
    items.push(item('filter', `Filter to ${field}=${fmtValue(value)}`, () => addSearchTerm(field + '=' + filterValue(value))));
    items.push(item('filter-x', `Exclude ${field}=${fmtValue(value)}`, () => addSearchTerm(field + '!=' + filterValue(value))));
    items.push(item('search', `New search for ${field}=${fmtValue(value)}`, () => newSearchFor(field + '=' + filterValue(value))));
    items.push(item('chart-bar', `Count events by ${field}`, () => {
      setQuery(splitPipes(queryBox.value)[0].trim() + '\n| stats count by ' + field + '\n| sort -count');
      runSearch();
    }));
    items.push(item('chart-line', `Chart ${field} over time`, () => {
      setQuery(splitPipes(queryBox.value)[0].trim() + '\n| timechart count by ' + field);
      runSearch();
    }));
    if (canSort) items.push(item('arrow-up-down', `Sort events by ${field}`, () => sortBy(field)));
  }
  if (col === '_time' && canSort) items.push(item('arrow-up-down', 'Sort events by time', () => sortBy('_time')));
  items.push(item('copy', 'Copy value', () => {
    navigator.clipboard.writeText(fmtValue(value)).then(() => { if (typeof toast === 'function') toast('Copied to the clipboard.'); }, () => {});
  }));
  if (pin) items.push(pin);
  openCellMenu(ev, items);
}
// openCellMenu shows the menu where the click was, or under the control
// when it was opened from the keyboard (then focus moves into the menu).
let cellMenuFrom = null;
function openCellMenu(ev, items) {
  const menu = $('cell-menu');
  menu.replaceChildren(...items);
  menu.classList.remove('hidden');
  const keyboard = ev.detail === 0;
  const r = ev.target.getBoundingClientRect();
  const x = keyboard ? r.left + window.scrollX : ev.pageX;
  const y = keyboard ? r.bottom + window.scrollY + 4 : ev.pageY;
  const maxLeft = window.scrollX + document.documentElement.clientWidth - menu.offsetWidth - 8;
  menu.style.left = Math.max(window.scrollX + 8, Math.min(x, maxLeft)) + 'px';
  menu.style.top = y + 'px';
  cellMenuFrom = keyboard ? ev.target.closest('button') : null;
  if (keyboard) menu.querySelector('button').focus();
  ev.stopPropagation();
}
function hideCellMenu() { $('cell-menu').classList.add('hidden'); }
document.addEventListener('click', hideCellMenu);
$('cell-menu').addEventListener('keydown', (ev) => {
  const items = [...$('cell-menu').querySelectorAll('button')];
  const i = items.indexOf(document.activeElement);
  if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
    ev.preventDefault();
    items[(i + (ev.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length].focus();
  } else if (ev.key === 'Tab') {
    hideCellMenu();
  }
});
document.addEventListener('keydown', (ev) => {
  if (ev.key !== 'Escape' || $('cell-menu').classList.contains('hidden')) return;
  hideCellMenu();
  if (cellMenuFrom && document.contains(cellMenuFrom)) cellMenuFrom.focus();
});

// ---------- charts ----------
// Charts are plain SVG drawn at the container's pixel width, so text stays
// crisp at any size; they redraw when the container is resized. Colors
// come from CSS variables so they follow the light or dark theme.
const SERIES = 8;
const seriesColor = (i) => `var(--series-${(i % SERIES) + 1})`;
const SVGNS = 'http://www.w3.org/2000/svg';

function svgEl(parent, tag, attrs, text) {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, TEXT_ATTRS.has(k) ? visibleText(v) : v);
  if (text !== undefined) n.textContent = visibleText(text);
  if (parent) parent.append(n);
  return n;
}

// fmtCompact shortens big numbers: 12.3k, 4.5M.
function fmtCompact(v) {
  const n = Number(v);
  if (!isFinite(n)) return fmtValue(v);
  const a = Math.abs(n);
  if (a >= 1e9) return (n / 1e9).toFixed(a >= 1e10 ? 0 : 1) + 'B';
  if (a >= 1e6) return (n / 1e6).toFixed(a >= 1e7 ? 0 : 1) + 'M';
  if (a >= 1e4) return (n / 1e3).toFixed(a >= 1e5 ? 0 : 1) + 'k';
  return Number.isInteger(n) ? n.toLocaleString() : n.toLocaleString(undefined, { maximumFractionDigits: 2 });
}

// niceMax rounds a maximum up to 1, 2 or 5 times a power of ten.
function niceMax(v) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

const chartObserver = typeof ResizeObserver === 'function' ? new ResizeObserver((entries) => {
  for (const e of entries) {
    const box = e.target;
    const w = Math.round(e.contentRect.width);
    if (box._draw && w && w !== box._drawnWidth) box._draw();
  }
}) : null;

// releaseCharts stops watching the charts inside a box that is about to be
// replaced.
function releaseCharts(box) {
  if (chartObserver) box.querySelectorAll('.chart-holder').forEach((h) => chartObserver.unobserve(h));
}

// keepDrawn draws now and again whenever the box changes width.
function keepDrawn(box, draw) {
  box._draw = () => { box._drawnWidth = Math.round(box.clientWidth); draw(box._drawnWidth || 600); };
  box._draw();
  if (chartObserver) chartObserver.observe(box);
}

// drawTimeChart draws a timechart result as lines (or filled areas) in box.
// opts: area, height, colorFor(name, index), emptyText.
function drawTimeChart(box, res, opts = {}) {
  releaseCharts(box);
  const rows = res.rows || [];
  const series = (res.columns || []).filter((c) => c !== '_time').slice(0, SERIES);
  if (!rows.length || !series.length) {
    box.replaceChildren(el('div', { class: 'muted chart-empty' }, opts.emptyText || 'No data in this time range.'));
    return;
  }
  const colorFor = opts.colorFor || ((_, i) => seriesColor(i));
  const times = rows.map((r) => new Date(r._time));
  const spanMs = times.length > 1 ? times[times.length - 1] - times[0] : 0;
  const fmtX = (d) => (isNaN(d) ? '' : spanMs >= 2 * 86400e3
    ? d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
    : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }));
  const fmtTip = (d) => (isNaN(d) ? '' : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }));
  const values = rows.flatMap((r) => series.map((s) => Number(r[s]) || 0));
  // Whole-number data (counts) gets whole-number ticks.
  const whole = values.every(Number.isInteger);
  const max = whole ? Math.max(4, Math.ceil(niceMax(Math.max(0, ...values)) / 4) * 4) : niceMax(Math.max(0, ...values));
  const legend = el('div', { class: 'legend' }, ...series.map((s, si) => el('span', {},
    el('span', { class: 'swatch', style: `background:${colorFor(s, si)}` }), s)));
  const holder = el('div', { class: 'chart-holder' });
  box.replaceChildren(holder, series.length > 1 || opts.legend ? legend : '');
  keepDrawn(holder, (W) => {
    const H = opts.height || 220;
    const T = 10, B = 22, R = 10;
    const L = Math.max(28, fmtCompact(max).length * 7 + 10);
    const pw = Math.max(10, W - L - R), ph = H - T - B;
    const x = (i) => L + (rows.length === 1 ? pw / 2 : i * pw / (rows.length - 1));
    const y = (v) => T + ph * (1 - v / max);
    const svg = svgEl(null, 'svg', { class: 'chart-svg', width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': (opts.label || 'Chart') + ': ' + series.join(', ') });
    for (let i = 0; i <= 4; i++) {
      const v = max * i / 4;
      svgEl(svg, 'line', { x1: L, x2: W - R, y1: y(v), y2: y(v), class: 'grid-line' });
      svgEl(svg, 'text', { x: L - 6, y: y(v) + 4, 'text-anchor': 'end', class: 'axis' }, fmtCompact(v));
    }
    const labels = Math.max(2, Math.floor(pw / 80));
    const step = Math.max(1, Math.ceil(rows.length / labels));
    for (let i = 0; i < rows.length; i += step) {
      const anchor = i === 0 && rows.length > 1 ? 'start' : x(i) > W - R - 30 ? 'end' : 'middle';
      svgEl(svg, 'text', { x: x(i), y: H - 6, 'text-anchor': anchor, class: 'axis' }, fmtX(times[i]));
    }
    series.forEach((s, si) => {
      const pts = rows.map((r, i) => [x(i), y(Number(r[s]) || 0)]);
      const color = colorFor(s, si);
      if (opts.area) {
        const d = `M${pts[0][0]},${y(0)} ` + pts.map((p) => `L${p[0]},${p[1]}`).join(' ') + ` L${pts[pts.length - 1][0]},${y(0)} Z`;
        svgEl(svg, 'path', { d, style: `fill:${color}`, 'fill-opacity': series.length > 1 ? 0.12 : 0.2 });
      }
      svgEl(svg, 'polyline', { points: pts.map((p) => p.join(',')).join(' '), fill: 'none', style: `stroke:${color}`, 'stroke-width': 2, 'stroke-linejoin': 'round' });
      if (rows.length === 1) svgEl(svg, 'circle', { cx: pts[0][0], cy: pts[0][1], r: 3, style: `fill:${color}` });
    });
    // Hover a column to see every value at that time.
    const colW = rows.length > 1 ? pw / (rows.length - 1) : pw;
    rows.forEach((r, i) => {
      const hit = svgEl(svg, 'rect', { x: x(i) - colW / 2, y: T, width: colW, height: ph, class: 'hit' });
      svgEl(hit, 'title', {}, fmtTip(times[i]) + '\n' + series.map((s) => `${s}: ${fmtValue(r[s] ?? 0)}`).join('\n'));
    });
    holder.replaceChildren(svg);
  });
}

// drawBarChart draws labeled horizontal bars, largest first as given.
// items: [{label, value, note, color, onclick}].
function drawBarChart(box, items, opts = {}) {
  releaseCharts(box);
  if (!items.length) {
    box.replaceChildren(el('div', { class: 'muted chart-empty' }, opts.emptyText || 'Nothing in this time range.'));
    return;
  }
  const holder = el('div', { class: 'chart-holder' });
  box.replaceChildren(holder);
  const max = Math.max(...items.map((it) => Number(it.value) || 0), 0) || 1;
  keepDrawn(holder, (W) => {
    const rowH = 34, H = items.length * rowH;
    const svg = svgEl(null, 'svg', { class: 'chart-svg bars', width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': opts.label || 'Bar chart' });
    const fit = (t, px) => { const n = Math.max(4, Math.floor(px / 7)); return t.length > n ? t.slice(0, n - 1) + '…' : t; };
    items.forEach((it, i) => {
      const top = i * rowH;
      const g = svgEl(svg, 'g', { class: it.onclick ? 'bar-row clickable' : 'bar-row' });
      const valText = it.note || fmtCompact(it.value);
      const valW = valText.length * 7 + 6;
      svgEl(g, 'text', { x: 0, y: top + 13, class: 'bar-text' }, fit(String(it.label), W - valW - 8));
      svgEl(g, 'text', { x: W, y: top + 13, 'text-anchor': 'end', class: 'bar-value' }, valText);
      svgEl(g, 'rect', { x: 0, y: top + 18, width: W, height: 8, rx: 3, class: 'bar-track' });
      svgEl(g, 'rect', { x: 0, y: top + 18, width: Math.max(2, W * (Number(it.value) || 0) / max), height: 8, rx: 3, style: `fill:${it.color || opts.color || seriesColor(0)}` });
      svgEl(g, 'title', {}, `${it.label}: ${fmtValue(it.value)}${it.note ? ' (' + it.note + ')' : ''}`);
      if (it.onclick) g.addEventListener('click', it.onclick);
    });
    holder.replaceChildren(svg);
  });
}

// ---------- explain ----------
// Explain opens a plain-English reading of the query at the foot of the
// query card; pressing it again closes it.
function hideExplanation() {
  $('explanation').classList.add('hidden');
  $('explain').setAttribute('aria-pressed', 'false');
}
$('explain').addEventListener('click', async () => {
  const box = $('explanation');
  if (!box.classList.contains('hidden')) { hideExplanation(); return; }
  $('explain').disabled = true;
  try {
    const res = await api('api/explain', { query: queryBox.value || '*', earliest: timeEarliest(), time_zone: viewerZone() });
    box.replaceChildren(
      el('div', { class: 'explain__head' }, el('b', {}, 'What this query does'),
        el('button', { type: 'button', class: 'btn btn--ghost btn--icon btn--sm', title: 'Close', 'aria-label': 'Close the explanation', onclick: hideExplanation }, icon('x'))),
      el('ol', { class: 'explain__steps' }, ...res.steps.map((s) => el('li', {}, s))),
      el('details', { class: 'explain__req' }, el('summary', {}, icon('chevron-right', 'icon--sm chev'), 'OpenSearch request on ', el('code', {}, res.index)),
        el('pre', {}, JSON.stringify(res.body, null, 2))));
    box.classList.remove('hidden');
    $('explain').setAttribute('aria-pressed', 'true');
  } catch (e) {
    showQueryError(e);
  } finally {
    $('explain').disabled = false;
  }
});

// ---------- starter queries ----------
const starters = [
  ['Brute force: many failed logons from one source', 'datamodel=Authentication action=failure\n| stats count, dc(user) as users by src\n| where count > 10\n| sort -count'],
  ['Successful logon after failures (password spraying)', 'datamodel=Authentication\n| stats count by src, action\n| sort src'],
  ['New local accounts created', 'datamodel=Change object_category=user action=created\n| table _time, host, user, object'],
  ['Encoded PowerShell commands (T1059.001)', 'datamodel=Endpoint process_name=powershell.exe process="*-enc*"\n| table _time, host, user, process'],
  ['Latest logon for each user', 'datamodel=Authentication action=success\n| dedup user\n| table _time, user, src, dest'],
  ['Uploads much larger than downloads (exfiltration)', 'datamodel=Network_Traffic bytes_out>1000000\n| eval ratio=round(bytes_out / bytes_in, 1)\n| where ratio > 10\n| table _time, src, dest, dest_port, bytes_out, bytes_in, ratio'],
  ['Long command lines (T1027)', 'datamodel=Endpoint\n| where len(process) > 1000\n| table _time, host, user, process_name, process'],
  ['Rare processes across hosts', 'datamodel=Endpoint\n| stats dc(host) as hosts, count by process_name\n| where hosts < 2\n| sort count'],
  ['sudo to root by user', 'datamodel=Authentication app=sudo action=success\n| top limit=20 src_user'],
  ['Connections to uncommon ports', 'datamodel=Network_Traffic dest_port>1024\n| stats count by dest, dest_port, process_name\n| sort -count'],
  ['Hosts with malware not removed', 'datamodel=Malware type=threat action IN (allowed, failed, restored)\n| stats count by dest, signature'],
  ['Authentication activity over time', 'datamodel=Authentication\n| timechart count by action'],
  ['Events matching threat intel', '* | threatmatch\n| table _time, threat_match_field, threat_match_value, threat_source, threat_target, user, sourcetype'],
];
$('starter-list').replaceChildren(...starters.map(([title, q]) => {
  const code = el('code', { class: 'hunt__query' }, q.replace(/\s*\n\s*/g, ' '));
  return el('li', {}, el('button', { type: 'button', class: 'hunt', onclick: () => { setQuery(q); runSearch(); } },
    el('span', { class: 'hunt__title' }, title), code, icon('arrow-right', 'hunt__go')));
}));

// ---------- ask in plain English ----------
// The Ask row writes a query from a question. "Try" chips fill it with an
// example; after asking, the same row says how the question was read.
let askInfo = { ai_available: false, examples: [] };
// lastAsk lets "Add to dashboard" title a panel with the question asked.
let lastAsk = null;

function showAskResult(...kids) {
  const box = $('ask-result');
  box.replaceChildren(...kids.filter((k) => k != null));
  box.classList.remove('hidden');
  $('ask-try').classList.add('hidden');
}
function hideAskResult() {
  $('ask-result').classList.add('hidden');
  $('ask-try').classList.toggle('hidden', !askInfo.examples.length);
  fitTryChips();
}
const askClose = () => el('button', { type: 'button', class: 'btn btn--ghost btn--icon btn--sm ask-read__close', title: 'Hide', 'aria-label': 'Hide how the question was read', onclick: hideAskResult }, icon('x'));

async function ask(question, mode) {
  question = question.trim();
  if (!question) return;
  $('ask').value = question;
  const useAI = mode === 'ai' || (!mode && $('ask-ai').checked);
  showAskResult(el('span', { class: 'ask-read__label' }, useAI ? 'Asking the AI model…' : 'Writing the query…'));
  $('ask-go').disabled = true;
  let res;
  try {
    res = await api('api/ask', { question, mode: mode || (useAI ? 'ai' : 'auto') });
  } catch (e) {
    showAskResult(el('span', { class: 'ask-read__error' }, icon('circle-alert'), e.message), askClose());
    return;
  } finally {
    $('ask-go').disabled = false;
  }
  setQuery(res.query);
  lastAsk = { question, query: res.query };
  const kids = [];
  if (res.source === 'ai') {
    kids.push(el('span', { class: 'ask-read__label' }, 'Written by ', el('b', {}, res.ai_model || 'the AI model'), '. Check it before relying on the results.'));
  } else {
    const steps = (res.steps || []).filter((s) => s.meaning);
    if (steps.length) {
      kids.push(el('span', { class: 'ask-read__label' }, 'Read as'), ...steps.map((s) => el('span', { class: 'ask-step' },
        s.phrase ? el('b', {}, s.phrase) : null, s.phrase ? el('span', { class: 'ask-step__arrow', 'aria-hidden': 'true' }, '→') : null, s.phrase ? el('span', { class: 'sr-only' }, ' means ') : null, s.meaning)));
    }
    if ((res.unknown || []).length) {
      kids.push(el('span', { class: 'ask-read__label' }, 'Not understood:'), el('span', { class: 'ask-unknown' }, ...res.unknown.map((w) => el('code', {}, w))));
      if (!askInfo.ai_available) kids.push(el('span', { class: 'ask-read__label' }, 'Try field names from the Fields list, or edit the query.'));
    }
    // Without an AI model only the built-in translator answers, and the
    // Use AI switch stays hidden: say where to set one up.
    if (!askInfo.ai_available && ((res.unknown || []).length || !res.confidence)) {
      kids.push(pageAllowed('settings')
        ? el('button', { type: 'button', class: 'link-btn', onclick: () => window.openSetting && window.openSetting('assistant.provider') }, 'Set up an AI model to write queries from questions like this')
        : el('span', { class: 'ask-read__label' }, 'An admin can set up an AI model to write queries from questions like this.'));
    }
  }
  if (res.ai_error) kids.push(el('span', { class: 'ask-read__warn' }, icon('triangle-alert'), 'The AI model failed, so this is the built-in translation: ' + res.ai_error));
  const switchTo = res.source !== 'ai' && askInfo.ai_available ? ['Ask the AI model instead', 'ai'] : res.source === 'ai' ? ['Use the built-in translator instead', 'rules'] : null;
  kids.push(el('span', { class: 'ask-read__actions' },
    switchTo ? el('button', { type: 'button', class: 'link-btn', onclick: () => ask(question, switchTo[1]) }, switchTo[0]) : null, askClose()));
  // A query the translator was unsure of waits for the analyst, so a
  // half-understood question does not show results for another one.
  if (!res.run) {
    kids.splice(kids.length - 1, 0, el('span', { class: 'ask-read__warn' }, icon('triangle-alert'),
      res.run_note ? 'Not run: the AI model’s query runs more searches of its own (map, join or a subsearch). Check the query, then ' : 'Not run: part of the question was not understood. Check the query, then ',
      el('button', { type: 'button', class: 'link-btn', onclick: () => runSearch() }, 'run it'), '.'));
  }
  showAskResult(...kids);
  if (res.run) runSearch();
}
$('ask-form').addEventListener('submit', (ev) => { ev.preventDefault(); ask($('ask').value); });

// fitTryChips shows only the example chips that fit on the Try row (two
// rows on phones), so none is cut off or hidden from view but focusable.
function fitTryChips() {
  const chips = [...$('ask-examples').children];
  chips.forEach((c) => c.classList.remove('hidden'));
  if (!chips.length || !chips[0].offsetParent) return;
  const rows = matchMedia('(max-width: 720px)').matches ? 2 : 1;
  const tops = [...new Set(chips.map((c) => c.offsetTop))].sort((a, b) => a - b);
  const limit = tops[rows - 1] === undefined ? Infinity : tops[rows - 1];
  chips.forEach((c) => c.classList.toggle('hidden', c.offsetTop > limit));
}
let tryFrame = 0;
window.addEventListener('resize', () => { cancelAnimationFrame(tryFrame); tryFrame = requestAnimationFrame(fitTryChips); });

async function loadAskInfo() {
  try { askInfo = await api('api/ask'); } catch (_) { return; }
  $('ask-ai-wrap').classList.toggle('hidden', !askInfo.ai_available);
  if (askInfo.ai_model) $('ask-ai-wrap').title += ' (' + askInfo.ai_model + ')';
  $('ask-examples').replaceChildren(...(askInfo.examples || []).map((q) => el('button', { type: 'button', onclick: () => ask(q) }, q)));
  if ($('ask-result').classList.contains('hidden')) hideAskResult();
}

// ---------- query guide ----------
// Examples on the Query guide page use the same colouring as the editor;
// the worked example opens in Search.
function renderGuide() {
  document.querySelectorAll('#page-help [data-query]').forEach((n) => {
    if (n.classList.contains('editor')) {
      renderQuery(n, n.dataset.query, { lines: true });
    } else {
      const code = el('code', { class: 'qcode' });
      renderQuery(code, n.dataset.query);
      n.replaceChildren(code);
    }
  });
  $('guide-try').addEventListener('click', () => {
    setQuery(document.querySelector('#page-help .guide__example .editor').dataset.query);
    showPage('search');
    runSearch();
  });
}

// ---------- add data ----------
// The server writes the Fluent Bit (or OpenTelemetry Collector) setup for
// the chosen OS: plain-sentence steps and the config file. A step written
// as "Do this: command" shows the command in a copyable well, and the step
// that saves the config file carries the file itself.
//
// "Agents send to" is the address written into the config, on the agent
// port (the server puts an address of this server on it). It starts as
// the server's public_url; when that is localhost but this browser reached
// Signalith by another name, the browser's address is the better guess. An
// address typed here is remembered in this browser.
const agentFileEl = $('agent-file');
const agentServerEl = $('agent-server');
const agentServerKey = 'signalith.agentServer';
let agentSetupSeq = 0;
let agentSetupConfig = '';
let agentSetupErrEl = null;
let agentServerGuess = ''; // known once the server has answered without server=
let agentServerSent = null;
let agentServerTimer = 0;
let agentSetupPending = null; // the latest load, which Copy and Download may wait for
let agentNameAdd = ''; // the address Signalith's certificate doesn't cover yet (from the latest setup)
let agentSetupData = null; // the latest setup as the server sent it, token placeholder and all
try {
  // An address saved while this server spoke plain HTTP: agents now send
  // over HTTPS, on the same port.
  const saved = localStorage.getItem(agentServerKey) || '';
  agentServerEl.value = location.protocol === 'https:' && /^http:\/\//i.test(saved) ? 'https://' + saved.slice(7) : saved;
} catch (_) { /* storage may be blocked */ }
document.querySelectorAll('input[name=os]').forEach((r) => r.addEventListener('change', () => loadDataSource()));

// ---------- add data: choosing a source ----------
// Once a source is chosen only its card stays on screen, so its steps sit
// right below it; "Choose a different source" brings the whole list back.
// Arrow keys only move the choice: a click, Enter or Space settles it.
function setSourcePicking(on, focus) {
  const agentPickEl = $('agent-pick');
  const was = agentPickEl.dataset.state === 'choosing';
  agentPickEl.dataset.state = on ? 'choosing' : 'chosen';
  $('agent-pick-change').setAttribute('aria-expanded', String(on));
  if (was === on || !focus) return;
  const checked = document.querySelector('input[name=os]:checked');
  if (on && checked) checked.focus({ preventScroll: true });
  const top = agentPickEl.getBoundingClientRect().top;
  if (on || top < 0 || top > innerHeight * 0.4) {
    agentPickEl.scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  }
}
$('agent-pick-change').addEventListener('click', () => setSourcePicking(true, true));
$('agent-pick-list').addEventListener('click', (e) => {
  if ($('agent-pick').dataset.state !== 'choosing' || !e.target.closest('.agent-os__card')) return;
  // the click a label passes on to its radio, or one from the keyboard
  if (e.target.tagName === 'INPUT' && e.detail === 0) return;
  setTimeout(() => setSourcePicking(false, true));
});
$('agent-pick-list').addEventListener('keydown', (e) => {
  if ($('agent-pick').dataset.state !== 'choosing' || e.target.name !== 'os') return;
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    if (!e.target.checked) {
      e.target.checked = true;
      e.target.dispatchEvent(new Event('change', { bubbles: true }));
    }
    setSourcePicking(false, true);
  } else if (e.key === 'Escape') {
    e.preventDefault();
    setSourcePicking(false, true);
  }
});
$('linux-source').addEventListener('change', loadAgentConfig);
$('otel-host').addEventListener('change', loadAgentConfig);
$('osquery-platform').addEventListener('change', loadAgentConfig);
$('sysmon').addEventListener('change', loadAgentConfig);
$('sysmon-linux').addEventListener('change', loadAgentConfig);
$('powershell').addEventListener('change', loadAgentConfig);
['sensor-zeek', 'sensor-suricata', 'sensor-protocols'].forEach((id) => $(id).addEventListener('change', loadAgentConfig));
// The paths are asked for as they are typed, like the server address.
let sensorPathTimer = 0;
['sensor-zeek-dir', 'sensor-eve-path', 'aws-bucket', 'aws-queue', 'gcp-project', 'gcp-subscription'].forEach((id) => $(id).addEventListener('input', () => {
  clearTimeout(sensorPathTimer);
  sensorPathTimer = setTimeout(loadAgentConfig, 400);
}));
$('sensor-syslog').addEventListener('click', (e) => {
  e.preventDefault();
  const radio = document.querySelector('input[name=os][value=syslog]');
  radio.checked = true;
  radio.focus();
  loadDataSource();
});
$('wazuh-syslog').addEventListener('click', (e) => {
  e.preventDefault();
  const radio = document.querySelector('input[name=os][value=syslog]');
  radio.checked = true;
  radio.focus();
  loadDataSource();
});
agentServerEl.addEventListener('input', () => {
  clearTimeout(agentServerTimer);
  agentServerTimer = setTimeout(agentServerChanged, 400);
});
agentServerEl.addEventListener('change', async () => {
  if (!agentServerEl.value.trim()) agentServerEl.value = agentServerGuess; // cleared: back to the default
  if (await agentSetupFresh()) agentEnsureName();
});

// ---------- add data: the agent token ----------
// The server writes every config with a placeholder where the token goes
// (token_placeholder). The page fills it in only when the config leaves
// the page: the first Copy or Download creates a token named after the
// "Token for these agents" field (POST api/agent-tokens) and puts it in
// the config and the steps. The token lives only in this variable, never
// in storage; changing the name or the source drops it, so the next copy
// makes a new token. "Use a token I already have" takes a pasted token
// instead (checked here only).
const AGENT_TOKEN_DEFAULTS = { agent: 'Computers with the Signalith Agent', linux: 'Linux servers', windows: 'Windows servers', otel: 'OpenTelemetry Collector', osquery: 'osquery hosts', wazuh: 'Wazuh manager', sensor: 'Network sensor', aws: 'AWS CloudTrail', azure: 'Entra ID and Azure', gcp: 'Google Cloud' };
// AGENT_TOKEN_PURPOSES is the token purpose of a source whose agent is
// another's: Fluent Bit on the Wazuh manager is a Linux agent, and the
// Collectors that read AWS CloudTrail, Azure's event hub or Google Cloud's
// Pub/Sub subscription OpenTelemetry Collectors.
const AGENT_TOKEN_PURPOSES = { wazuh: 'linux', aws: 'otel', azure: 'otel', gcp: 'otel' };
const agentTokenNameKey = 'signalith.agentTokenName.';
const agentTok = {
  purpose: '', // linux, windows, otel, osquery, wazuh, sensor, aws, azure or gcp: what the setup on screen is for
  secret: '', // the token made on this page for name + purpose
  madeFor: '', // purpose + name the secret was made for
  made: null, // the token record of the secret, for the success line
  creating: null, // the create on its way, so two clicks make one token
  paste: false, // "Use a token I already have"
  touched: false, // the name was typed this visit: keep it as it is
  active: null, // lower-cased names of active tokens (from tokens.js), once known
};
const agentTokNameEl = $('agent-token-name');
const agentTokPasteEl = $('agent-token-paste');
const agentTokPlaceholder = () => (agentSetupData && agentSetupData.token_placeholder) || '@@AGENT_TOKEN@@';
// agentTokName is the name as the server will store it: trimmed, inner
// runs of spaces made one.
const agentTokName = () => agentTokNameEl.value.trim().replace(/\s+/g, ' ');
const agentTokKey = () => agentTok.purpose + '\n' + agentTokName().toLowerCase();
// A pasted token goes into shell, PowerShell and YAML as it is, so a shared
// token may hold only characters none of them treat specially.
const agentTokSecretOK = (v) => /^sgl_[a-z2-7]{52}$/.test(v) || (!/^sgl_/i.test(v) && /^[A-Za-z0-9._~+\/=-]{16,256}$/.test(v));

// agentTokenNames is called by tokens.js whenever the token list loads, so
// the default name can skip names already taken.
function agentTokenNames(names) {
  agentTok.active = new Set(names.map((n) => n.toLowerCase()));
  if (!agentTok.touched && !agentTok.secret) agentTokDefault();
}

// agentTokDefault fills the name field for the current source: the name
// last used for it in this browser, else the default, with " 2", " 3" and
// so on added when an active token already has it.
function agentTokDefault() {
  if (!agentTok.purpose) return;
  let base = AGENT_TOKEN_DEFAULTS[agentTok.purpose] || 'Agents';
  try { base = localStorage.getItem(agentTokenNameKey + agentTok.purpose) || base; } catch (_) { /* storage may be blocked */ }
  let name = base;
  if (agentTok.active) for (let n = 2; agentTok.active.has(name.toLowerCase()) && n < 1000; n++) name = base + ' ' + n;
  agentTokNameEl.value = name;
}

// agentTokPurpose follows the source on screen: a new source starts with
// its own name and no token.
function agentTokPurpose(purpose) {
  agentTokClusterCA();
  if (purpose === agentTok.purpose) return;
  agentTok.purpose = purpose;
  agentTok.touched = false;
  agentTokDrop();
  agentTokDefault();
}

// agentTokClusterCA adds, under the token, a line saying that agents
// trust the cluster's certificate authority when this server uses it
// (tls.cluster_ca in api/health), so one file works for every server.
let agentTokCA = null;
let agentTokCAAt = 0;
function agentTokClusterCA() {
  if (Date.now() - agentTokCAAt > 60000) agentTokCA = null;
  if (!agentTokCA) {
    agentTokCAAt = Date.now();
    agentTokCA = api('api/health').then((h) => h && h.tls).catch(() => { agentTokCA = null; return null; });
  }
  agentTokCA.then((t) => {
    let line = $('agent-cluster-ca');
    if (!t || !t.cluster_ca || !t.ca_sha256) { if (line) line.remove(); return; }
    if (!line) {
      line = el('p', { id: 'agent-cluster-ca', class: 'hint agent-token__help' });
      $('agent-token-help').after(line);
    }
    const fp = t.ca_sha256.split(':').slice(0, 8).join(':') + '…';
    // One span, so the hint's flex layout keeps it a single flowing line
    // on phones, not three columns (UI-ACC-11).
    fill(line, el('span', {}, 'Agents trust the cluster’s certificate authority (fingerprint ', el('span', { class: 'mono', title: t.ca_sha256 }, fp), '); one file works for every server.'));
  });
}

// agentTokDrop forgets the token made on this page; the config shows the
// placeholder again.
function agentTokDrop() {
  const had = !!agentTok.secret && !agentTok.paste;
  agentTok.secret = '';
  agentTok.madeFor = '';
  agentTok.made = null;
  $('agent-token-made').classList.add('hidden');
  $('agent-token-made').replaceChildren();
  if (had && agentSetupData) agentSetupRender(agentSetupData);
  if (had && typeof sensorSetupRender === 'function') sensorSetupRender();
  if (had && typeof agentInstallRender === 'function') agentInstallRender();
}

function agentTokError(msg) {
  const err = $('agent-token-error');
  const input = agentTok.paste ? agentTokPasteEl : agentTokNameEl;
  [agentTokNameEl, agentTokPasteEl].forEach((n) => n.removeAttribute('aria-invalid'));
  if (msg) {
    input.setAttribute('aria-invalid', 'true');
    err.replaceChildren(icon('circle-alert'), sentence(msg));
  } else {
    err.replaceChildren();
  }
  err.classList.toggle('hidden', !msg);
}

agentTokNameEl.addEventListener('input', () => {
  agentTok.touched = true;
  agentTokError('');
  if (agentTok.secret && agentTok.madeFor !== agentTokKey()) agentTokDrop();
});
agentTokNameEl.addEventListener('change', () => {
  if (!agentTokName()) { agentTok.touched = false; agentTokDefault(); }
});
agentTokPasteEl.addEventListener('input', () => {
  agentTokError('');
  agentTok.secret = '';
});
$('agent-token-swap').addEventListener('click', () => {
  agentTok.paste = !agentTok.paste;
  agentTokDrop();
  agentTokError('');
  agentTokPasteEl.value = '';
  agentTokNameEl.classList.toggle('hidden', agentTok.paste);
  agentTokPasteEl.classList.toggle('hidden', !agentTok.paste);
  $('agent-token-label').textContent = agentTok.paste ? 'Agent token' : 'Token for these agents';
  $('agent-token-label').htmlFor = agentTok.paste ? 'agent-token-paste' : 'agent-token-name';
  $('agent-token-swap').textContent = agentTok.paste ? 'Create a new token instead' : 'Use a token I already have';
  $('agent-token-help').textContent = agentTok.paste
    ? 'The token goes into the configuration when you copy or download it. It stays on this page.'
    : 'Each group of agents gets its own token, so you can revoke one group without touching the others.';
  (agentTok.paste ? agentTokPasteEl : agentTokNameEl).focus();
});

// agentTokEnsure makes sure there is a token to put in the config, creating
// one if needed. It is false when there is none; the field then says why.
async function agentTokEnsure() {
  if (agentTok.paste) {
    const v = agentTokPasteEl.value.trim();
    if (!agentTokSecretOK(v)) {
      agentTokError(!v ? 'Paste the token these agents should use.'
        : /^sgl_/i.test(v) ? 'That doesn’t look like a whole agent token: it is sgl_ and 52 more letters and digits.'
          : 'That doesn’t look like an agent token. Agent tokens start with sgl_; a shared token has 16 or more letters, digits or . _ ~ + / = -.');
      agentTokPasteEl.focus();
      return false;
    }
    agentTok.secret = v;
    return true;
  }
  if (agentTok.secret && agentTok.madeFor === agentTokKey()) return true;
  if (agentTok.creating) return agentTok.creating;
  const name = agentTokName();
  if (!name) {
    agentTokError('Enter a name for the token, such as Linux web servers.');
    agentTokNameEl.focus();
    return false;
  }
  const key = agentTokKey();
  agentTok.creating = (async () => {
    try {
      const r = await api('api/agent-tokens', { name, purpose: AGENT_TOKEN_PURPOSES[agentTok.purpose] || agentTok.purpose });
      if (key !== agentTokKey()) return false; // the name changed meanwhile: ask again
      agentTok.secret = r.secret;
      agentTok.made = r.token || { name };
      agentTokNameEl.value = agentTok.made.name || name;
      agentTok.madeFor = agentTokKey();
      try { localStorage.setItem(agentTokenNameKey + agentTok.purpose, name); } catch (_) { /* storage may be blocked */ }
      agentTokError('');
      agentTokMadeNote();
      if (agentSetupData) agentSetupRender(agentSetupData);
      if (typeof sensorSetupRender === 'function') sensorSetupRender();
      if (typeof agentInstallRender === 'function') agentInstallRender();
      if (typeof tokensReload === 'function') tokensReload();
      return true;
    } catch (e) {
      agentTokError(e.message || 'Couldn’t create the token.');
      agentTokNameEl.focus();
      return false;
    } finally {
      agentTok.creating = null;
    }
  })();
  return agentTok.creating;
}

function agentTokMadeNote() {
  const box = $('agent-token-made');
  box.replaceChildren(icon('circle-check'), el('div', {},
    el('b', {}, `Created token “${agentTok.made.name}”.`),
    el('p', {}, (typeof sensorSetupActive === 'function' && sensorSetupActive()) || (typeof agentInstallActive === 'function' && agentInstallActive())
      ? 'It’s in the line below. Signalith shows it only now, so copy the line before you leave this page.'
      : 'It’s in the configuration below. Signalith shows it only now, so copy or download the configuration before you leave this page.')));
  box.classList.remove('hidden');
}

// agentTokFill puts the token into text, when there is one to put in.
const agentTokFill = (text) => (agentTok.secret ? String(text).split(agentTokPlaceholder()).join(agentTok.secret) : String(text));
// agentTokShown is what the page shows for text: the token made here, or
// a chip where it will go (copyOnly: text that can only be copied).
function agentTokShown(text, copyOnly) {
  const ph = agentTokPlaceholder();
  if (agentTok.secret && !agentTok.paste) return [agentTokFill(text)];
  const parts = String(text).split(ph);
  const out = [parts[0]];
  for (let i = 1; i < parts.length; i++) {
    const when = copyOnly ? 'when you copy' : 'when you copy or download';
    out.push(el('span', { class: 'agent-token-chip', title: 'Signalith puts the agent token here ' + when },
      icon('key-round', 'icon--xs'), (agentTok.paste ? 'your token added ' : 'token added ') + when), parts[i]);
  }
  return out;
}
const agentTokNeeded = (text) => String(text).includes(agentTokPlaceholder());

// agentEnsureName adds the address agents send to to Signalith's HTTPS
// certificate, once it is entered (the field is left, or Copy or Download
// is used), never while it is being typed. It is false when the name
// can't be added; the field then says why.
async function agentEnsureName() {
  const name = agentNameAdd;
  if (!name) return true;
  try {
    await api('api/tls/names', { name });
    if (agentNameAdd === name) agentNameAdd = '';
    return true;
  } catch (e) {
    agentServerError(e.message);
    agentServerEl.focus();
    return false;
  }
}

function agentServerChanged() {
  clearTimeout(agentServerTimer);
  if (agentServerValue() !== agentServerSent) loadAgentConfig();
}

// agentServerValue is the address to ask for: what is typed, else the guess.
const agentServerValue = () => agentServerEl.value.trim() || agentServerGuess;
const agentLoopbackHost = (h) => /^(localhost|.+\.localhost|127(\.\d{1,3}){3}|0\.0\.0\.0|\[::1?\])$/i.test(h);

function loadAgentConfig() {
  agentSetupPending = agentSetupLoad();
  return agentSetupPending;
}

async function agentSetupLoad() {
  const os = document.querySelector('input[name=os]:checked').value;
  // An OpenTelemetry Collector on Linux or Windows reads the same sources
  // as Fluent Bit there, so it shares their options.
  const otel = os === 'otel';
  const osq = os === 'osquery';
  // Wazuh: Fluent Bit on the Linux machine that runs the Wazuh manager.
  const wazuh = os === 'wazuh';
  // Network sensor: Fluent Bit on the Linux machine that runs Zeek or
  // Suricata.
  const sensor = os === 'sensor';
  // AWS CloudTrail: an OpenTelemetry Collector, on Linux or Windows, that
  // reads CloudTrail's bucket.
  const aws = os === 'aws';
  // Entra ID and Azure: an OpenTelemetry Collector that reads the event
  // hub they send their logs to.
  const azure = os === 'azure';
  // Google Cloud: an OpenTelemetry Collector that reads the Pub/Sub
  // subscription a log sink feeds.
  const gcp = os === 'gcp';
  const cloud = aws || azure || gcp;
  const collector = otel || cloud;
  // Signalith Agent: one line, made by agent-setup.js.
  const managed = os === 'agent';
  const host = collector ? $('otel-host').value : osq || sensor || managed ? '' : os;
  agentTokPurpose(otel ? 'otel' : osq ? 'osquery' : sensor ? 'sensor' : os);
  $('aws-paths').classList.toggle('hidden', !aws);
  $('gcp-paths').classList.toggle('hidden', !gcp);
  $('sensor-opts').classList.toggle('hidden', !sensor);
  $('sensor-paths').classList.toggle('hidden', !sensor);
  $('sensor-note').classList.toggle('hidden', !sensor);
  const zeek = $('sensor-zeek').checked;
  const suricata = $('sensor-suricata').checked;
  $('sensor-protocols-opt').classList.toggle('hidden', !(zeek && suricata));
  $('sensor-zeek-row').classList.toggle('hidden', !zeek);
  $('sensor-eve-row').classList.toggle('hidden', !suricata);
  $('otel-opts').classList.toggle('hidden', !collector);
  $('osquery-opts').classList.toggle('hidden', !osq);
  $('linux-opts').classList.toggle('hidden', host !== 'linux' || cloud);
  // The Collector reads Sysmon for Linux's events with Fluent Bit only.
  $('sysmon-linux').closest('label').classList.toggle('hidden', otel);
  $('windows-opts').classList.toggle('hidden', host !== 'windows' || cloud);
  $('wazuh-note').classList.toggle('hidden', !wazuh);
  const osqName = { linux: 'Linux', windows: 'Windows', darwin: 'macOS' }[$('osquery-platform').value];
  $('agent-title').textContent = osq ? 'Manage ' + osqName + ' hosts with osquery' : otel ? 'Set up the OpenTelemetry Collector on ' + (host === 'windows' ? 'Windows' : 'Linux')
    : aws ? 'Read AWS CloudTrail with the OpenTelemetry Collector on ' + (host === 'windows' ? 'Windows' : 'Linux')
    : azure ? 'Read Entra ID and Azure logs with the OpenTelemetry Collector on ' + (host === 'windows' ? 'Windows' : 'Linux')
    : gcp ? 'Read Google Cloud audit logs with the OpenTelemetry Collector on ' + (host === 'windows' ? 'Windows' : 'Linux')
    : wazuh ? 'Set up Fluent Bit on the Wazuh manager'
    : sensor ? 'Send network sensor logs with Fluent Bit'
    : 'Set up Fluent Bit on ' + (os === 'windows' ? 'Windows' : 'Linux');
  $('agent-sub').textContent = wazuh ? 'Do this once, on the Wazuh manager. Your Wazuh agents keep reporting to it as before.'
    : aws ? 'Do this once, on a machine that can reach AWS and this server, such as a small EC2 instance.'
    : azure ? 'Do this once, on a machine that can reach Azure and this server, such as a small Azure VM.'
    : gcp ? 'Do this once, on a machine that can reach Google Cloud and this server, such as a small Compute Engine VM.'
    : sensor ? 'Do this on the machine that runs Zeek or Suricata.'
    : 'Do this on each host you want to collect from.';
  // Network sensor > Set up a new sensor: one line instead of a
  // configuration (sensor-setup.js).
  if (typeof sensorSetupSync === 'function' && sensorSetupSync(sensor)) return;
  if (typeof agentInstallSync === 'function' && agentInstallSync(managed)) return;
  const steps = $('agent-steps');
  const seq = ++agentSetupSeq;
  steps.setAttribute('aria-busy', 'true');
  if (!agentSetupConfig) agentSetupSkeleton();
  const q = wazuh ? new URLSearchParams({ os: 'linux', source: 'wazuh' })
    : sensor ? new URLSearchParams({ os: 'linux', source: 'sensor', zeek, suricata, suricata_protocols: $('sensor-protocols').checked,
      zeek_dir: $('sensor-zeek-dir').value.trim(), eve_path: $('sensor-eve-path').value.trim() })
    : aws ? new URLSearchParams({ os, aws_bucket: $('aws-bucket').value.trim(), aws_queue: $('aws-queue').value.trim() })
    : azure ? new URLSearchParams({ os })
    : gcp ? new URLSearchParams({ os, gcp_project: $('gcp-project').value.trim(), gcp_subscription: $('gcp-subscription').value.trim() })
    : new URLSearchParams({ os, source: $('linux-source').value, sysmon: (host === 'linux' ? !otel && $('sysmon-linux').checked : $('sysmon').checked), powershell: $('powershell').checked });
  if (collector) q.set('collector', host);
  if (osq) q.set('platform', $('osquery-platform').value);
  const server = agentServerValue();
  agentServerSent = server;
  agentDestLoad();
  if (agentDest.to) q.set('to', agentDest.to);
  else if (server) q.set('server', server);
  try {
    const a = await api('api/agents/config?' + q);
    if (seq !== agentSetupSeq) return;
    if (!server && agentServerFirst(a)) return loadAgentConfig();
    agentServerError('');
    sensorFieldError('');
    awsFieldError('');
    gcpFieldError('');
    let shown = server;
    if (!agentDest.to && server && a.server_url && a.server_url !== server && agentSameHost(server, a.server_url)) {
      // An address of this server, such as the web page's: agents send to
      // it on the agent port, which the field shows.
      shown = agentServerEl.value = agentServerSent = a.server_url;
    }
    try {
      if (agentDest.to) { /* one server's own address: not remembered */ }
      else if (shown && shown !== agentServerGuess) localStorage.setItem(agentServerKey, shown);
      else localStorage.removeItem(agentServerKey);
    } catch (_) { /* storage may be blocked */ }
    agentSetupRender(a);
  } catch (e) {
    if (seq !== agentSetupSeq) return;
    if (e.field === 'server' || e.field === 'to') agentServerError(e.message);
    else if (sensor && ['tools', 'zeek_dir', 'eve_path'].includes(e.field)) sensorFieldError(e.field, e.message);
    else if (aws && ['aws_bucket', 'aws_queue'].includes(e.field)) awsFieldError(e.field, e.message);
    else if (gcp && ['gcp_project', 'gcp_subscription'].includes(e.field)) gcpFieldError(e.field, e.message);
    else agentSetupError(e);
  } finally {
    if (seq === agentSetupSeq) steps.removeAttribute('aria-busy');
  }
}

// sensorFieldError shows a network sensor option's error under it (field
// tools, zeek_dir or eve_path), or clears them all when field is empty.
function sensorFieldError(field, msg) {
  const slots = { tools: ['sensor-tools-error', null], zeek_dir: ['sensor-zeek-dir-error', 'sensor-zeek-dir'], eve_path: ['sensor-eve-path-error', 'sensor-eve-path'] };
  for (const [f, [errId, inputId]] of Object.entries(slots)) {
    const on = f === field && msg;
    const err = $(errId);
    err.replaceChildren(...(on ? [icon('circle-alert'), msg.charAt(0).toUpperCase() + msg.slice(1) + (/[.?!]$/.test(msg) ? '' : '.')] : []));
    err.classList.toggle('hidden', !on);
    if (inputId) {
      if (on) $(inputId).setAttribute('aria-invalid', 'true');
      else $(inputId).removeAttribute('aria-invalid');
    }
  }
  // nothing to show for a config that can't be made
  if (field) {
    agentSetupConfig = '';
    $('agent-steps').replaceChildren();
    agentFileEl.classList.add('hidden');
  }
}

// awsFieldError shows a CloudTrail option's error under it (field
// aws_bucket or aws_queue), or clears both when field is empty.
function awsFieldError(field, msg) {
  for (const f of ['aws_bucket', 'aws_queue']) {
    const id = f === 'aws_bucket' ? 'aws-bucket' : 'aws-queue';
    const on = f === field && msg;
    const err = $(id + '-error');
    err.replaceChildren(...(on ? [icon('circle-alert'), msg.charAt(0).toUpperCase() + msg.slice(1) + (/[.?!]$/.test(msg) ? '' : '.')] : []));
    err.classList.toggle('hidden', !on);
    if (on) $(id).setAttribute('aria-invalid', 'true');
    else $(id).removeAttribute('aria-invalid');
  }
  // nothing to show for a config that can't be made
  if (field) {
    agentSetupConfig = '';
    $('agent-steps').replaceChildren();
    agentFileEl.classList.add('hidden');
  }
}

// agentSameHost reports whether two addresses differ in their port alone.
function agentSameHost(a, b) {
  try {
    const x = new URL(a);
    const y = new URL(b);
    return x.protocol === y.protocol && x.hostname === y.hostname;
  } catch (_) {
    return false;
  }
}

// gcpFieldError shows a Google Cloud option's error under it (field
// gcp_project or gcp_subscription), or clears both when field is empty.
function gcpFieldError(field, msg) {
  for (const f of ['gcp_project', 'gcp_subscription']) {
    const id = f === 'gcp_project' ? 'gcp-project' : 'gcp-subscription';
    const on = f === field && msg;
    const err = $(id + '-error');
    err.replaceChildren(...(on ? [icon('circle-alert'), msg.charAt(0).toUpperCase() + msg.slice(1) + (/[.?!]$/.test(msg) ? '' : '.')] : []));
    err.classList.toggle('hidden', !on);
    if (on) $(id).setAttribute('aria-invalid', 'true');
    else $(id).removeAttribute('aria-invalid');
  }
  // nothing to show for a config that can't be made
  if (field) {
    agentSetupConfig = '';
    $('agent-steps').replaceChildren();
    agentFileEl.classList.add('hidden');
  }
}

// agentServerFirst takes the server's own address as the guess and fills
// the empty field with it. It returns true when the browser's address is
// the better guess, so the config must be built again.
function agentServerFirst(a) {
  const own = a.server_url || '';
  agentServerGuess = own;
  if (a.server_loopback && !agentLoopbackHost(location.hostname)) {
    // This browser's address, on the port agents send to (server_url's).
    try {
      const u = new URL(own);
      u.hostname = location.hostname;
      agentServerGuess = u.origin;
    } catch (_) {
      agentServerGuess = location.origin;
    }
  }
  agentServerEl.placeholder = agentServerGuess;
  if (!agentServerEl.value.trim()) agentServerEl.value = agentServerGuess;
  return agentServerGuess !== own;
}

function agentServerError(msg) {
  const err = $('agent-server-error');
  if (msg) {
    agentServerEl.setAttribute('aria-invalid', 'true');
    err.replaceChildren(icon('circle-alert'), msg.charAt(0).toUpperCase() + msg.slice(1) + (/[.?!]$/.test(msg) ? '' : '.'));
    // nothing built yet: drop the loading rows rather than leave them spinning
    if (!agentSetupConfig) $('agent-steps').replaceChildren();
  } else {
    agentServerEl.removeAttribute('aria-invalid');
    err.replaceChildren();
  }
  err.classList.toggle('hidden', !msg);
}

// agentServerWarn says when the config sends to localhost, which only
// works on this computer, and how to find the address to use instead.
function agentServerWarn(a) {
  const w = $('agent-server-warn');
  w.classList.toggle('hidden', !a.server_loopback);
  if (!a.server_loopback) {
    delete w.dataset.url;
    return w.replaceChildren();
  }
  if (w.dataset.url === a.server_url) return; // unchanged: don't announce it again
  w.dataset.url = a.server_url;
  let host = 'localhost';
  let example = 'https://192.168.1.20:7779';
  let port = '7779';
  try {
    const u = new URL(a.server_url);
    host = u.hostname;
    port = u.port || (u.protocol === 'https:' ? '443' : '80');
    example = u.protocol + '//192.168.1.20' + (u.port ? ':' + u.port : '');
  } catch (_) { /* keep the defaults */ }
  w.replaceChildren(icon('triangle-alert'), el('div', {},
    el('b', {}, 'Other machines can’t reach ' + host + '.'),
    el('p', {}, 'Enter this computer’s network address, such as ', el('code', {}, example),
      ' (find it with ', el('code', {}, 'ipconfig'), ' on Windows or ', el('code', {}, 'ip addr'),
      ' on Linux), and allow port ' + port + ' through the firewall.')));
}

// ---------- add data: where agents send ----------
// With several servers, Add data asks where agents send: the shared
// address (a load balancer or DNS name in front of every server, the
// public address) or one server's own, and says which servers the shared
// address reaches (api/agents/destinations). With one server nothing shows.
const agentDest = { loaded: false, to: '', typed: '', choices: [], warning: '' };

async function agentDestLoad() {
  if (agentDest.loaded) return;
  agentDest.loaded = true;
  try {
    const d = await api('api/agents/destinations');
    agentDest.choices = d.choices || [];
    agentDest.warning = d.warning || '';
  } catch (_) {
    agentDest.choices = [];
  }
  agentDestRender();
}

function agentDestPick(to) {
  if (to === agentDest.to) return;
  const c = agentDest.choices.find((x) => x.id === to && x.kind !== 'shared');
  if (to && !c) return;
  if (!agentDest.to) agentDest.typed = agentServerEl.value;
  agentDest.to = to;
  agentServerEl.readOnly = !!to;
  agentServerEl.value = to ? c.url : agentDest.typed || agentServerGuess;
  agentServerError('');
  agentDestRender();
  const b = document.querySelector(`#agent-dest [data-to="${CSS.escape(to)}"]`);
  if (b) b.focus();
  loadAgentConfig();
}

function agentDestRender() {
  let box = $('agent-dest');
  const servers = agentDest.choices.filter((c) => c.kind !== 'shared');
  if (servers.length < 2) {
    if (box) box.remove();
    return;
  }
  if (!box) {
    box = el('div', { id: 'agent-dest', class: 'agent-dest' });
    $('agent-server-warn').after(box);
  }
  const shared = agentDest.choices.find((c) => c.kind === 'shared') || {};
  const choice = (to, label, title) => el('button', { type: 'button', role: 'radio', 'data-to': to, title,
    'aria-checked': String(agentDest.to === to), tabindex: agentDest.to === to ? '0' : '-1' }, label);
  const seg = el('div', { class: 'seg agent-dest__seg', role: 'radiogroup', 'aria-labelledby': 'agent-dest-label' },
    choice('', 'Shared address', shared.url || ''),
    ...servers.map((s) => choice(s.id, s.name + (s.kind === 'self' ? ' (this server)' : '') + ' only', s.url)));
  seg.addEventListener('click', (e) => {
    const b = e.target.closest('[data-to]');
    if (b) agentDestPick(b.dataset.to);
  });
  seg.addEventListener('keydown', (e) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const all = [...seg.querySelectorAll('[data-to]')];
    const i = all.findIndex((b) => b.dataset.to === agentDest.to);
    agentDestPick(all[(i + step + all.length) % all.length].dataset.to);
  });
  box.replaceChildren(
    el('div', { class: 'agent-addr__row' }, el('span', { class: 'label', id: 'agent-dest-label' }, 'Where do agents send?'), seg),
    agentDestNote(shared, servers));
}

// agentDestNote says what the choice means: for the shared address, which
// servers its name reaches; for one server, that its agents wait while
// it is down.
function agentDestNote(shared, servers) {
  if (agentDest.to) {
    const s = servers.find((x) => x.id === agentDest.to) || {};
    return el('p', { class: 'hint' }, icon('info'), el('span', {},
      `These agents send only to ${s.name}. While it is down they keep their events and wait; the shared address lets them carry on with another server.`));
  }
  let host = shared.url || '';
  try { host = new URL(shared.url).hostname; } catch (_) { /* keep the address */ }
  if (shared.problem || agentDest.warning) {
    const text = shared.problem || agentDest.warning;
    const cut = text.indexOf('. ');
    return el('div', { class: 'alert', 'data-tone': 'warning', role: 'status' }, icon('triangle-alert'),
      el('div', {}, el('b', {}, cut > 0 ? text.slice(0, cut + 1) : text), cut > 0 ? el('p', {}, text.slice(cut + 2)) : null));
  }
  if ((shared.reaches || []).length) {
    return el('p', { class: 'hint' }, icon('circle-check'), el('span', {}, `${host} reaches ${agentDestList(shared.reaches)}.`));
  }
  if ((shared.resolves || []).length) {
    const addrs = shared.resolves.map((r) => r.addr).join(', ');
    return el('p', { class: 'hint' }, icon('circle-check'), el('span', {},
      `${host} points at ${addrs}, none of the servers’ own addresses: a load balancer that passes agents on to them.`));
  }
  return el('p', { class: 'hint' }, icon('info'), el('span', {}, 'Agents send to the public address, which should reach every server.'));
}

const agentDestList = (list) => list.length < 2 ? list.join('') : list.slice(0, -1).join(', ') + ' and ' + list[list.length - 1];

function agentSetupRender(a) {
  agentSetupData = a;
  if (agentSetupErrEl) agentSetupErrEl.remove();
  agentNameAdd = a.add_name || '';
  agentServerWarn(a);
  agentSetupConfig = a.config || '';
  $('agent-steps').classList.remove('hidden');
  const path = a.config_path || '';
  // The step names the full path; the file bar shows the file name.
  const pathEl = agentFileEl.querySelector('#agent-path');
  pathEl.textContent = path.split(/[\\/]/).pop();
  pathEl.title = path;
  agentSetupEditor(agentSetupConfig);
  const names = [path, a.ca_path, 'signalith-ca.pem', 'fluent-bit.conf', 'signalith-osquery-setup.sh', 'signalith-osquery-setup.ps1', 'config.yaml', 'server.tls_cert'];
  const items = (a.steps || []).map((s, i) => agentSetupStep(s, i + 1, names));
  $('agent-steps').replaceChildren(...items);
  const stepBody = (n) => (n > 0 && items[n - 1] ? items[n - 1].querySelector('.agent-step__body') : null);
  // The config file sits under the step that saves it, else after the
  // list, and the CA certificate under its own step.
  (stepBody(a.config_step) || $('agent-body')).append(agentFileEl);
  agentFileEl.classList.toggle('hidden', !agentSetupConfig);
  if (a.ca && stepBody(a.ca_step)) stepBody(a.ca_step).append(caFile(a.ca, a.ca_fingerprint, a.next_ca_fingerprint));
}

// agentSetupStep renders one numbered step. "Label: command" becomes the
// label plus a command well.
function agentSetupStep(text, n, names) {
  const body = el('div', { class: 'agent-step__body' });
  const cut = text.indexOf(': ');
  if (cut > 0 && cut < text.length - 2) {
    body.append(el('p', { class: 'agent-step__text' }, ...agentSetupInline(text.slice(0, cut), names)),
      agentSetupCommand(text.slice(cut + 2)));
  } else {
    body.append(el('p', { class: 'agent-step__text' }, ...agentSetupInline(text, names)));
  }
  return el('li', { class: 'agent-step' }, el('span', { class: 'agent-step__num' }, n), body);
}

// agentSetupInline turns URLs into links, file names and paths into code
// and "Health page" into a link to that page.
function agentSetupInline(text, names = []) {
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // longest first, so a full path wins over the file name inside it
  const lits = [...new Set(names.filter(Boolean))].sort((x, y) => y.length - x.length).map(esc);
  const re = new RegExp('(https?://[^\\s,;]*[^\\s,;.)])|(Health page)' + (lits.length ? '|(' + lits.join('|') + ')' : ''), 'g');
  const parts = [];
  let last = 0;
  let m;
  while ((m = re.exec(text))) {
    if (m.index > last) parts.push(text.slice(last, m.index));
    if (m[1]) parts.push(el('a', { href: m[1], target: '_blank', rel: 'noopener noreferrer' }, m[1], icon('external-link', 'icon--xs')));
    else if (m[2]) parts.push(el('a', { href: '#health', 'data-page': 'health' }, m[2]));
    else parts.push(el('code', {}, m[3]));
    last = re.lastIndex;
  }
  if (last < text.length) parts.push(text.slice(last));
  return parts;
}

// caFile shows the CA certificate agents and devices check this server
// with: its file name, Download and Copy, its SHA-256 fingerprint (the one
// Signalith logs when it starts) and, folded away, the certificate.
// While Signalith is switching certificate authority, the file holds both
// the current one and the new one (nextFingerprint), so agents and devices
// set up now keep working after the switch.
function caFile(pem, fingerprint, nextFingerprint) {
  const name = 'signalith-ca.pem';
  const btn = (ic, label) => el('button', { class: 'btn btn--ghost btn--sm', type: 'button' }, icon(ic), el('span', {}, label));
  const dl = btn('download', 'Download');
  const copy = btn('copy', 'Copy');
  dl.addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([pem], { type: 'application/x-pem-file' }));
    const a = el('a', { href: url, download: name, class: 'hidden' });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  copy.addEventListener('click', () => agentSetupCopy(pem, copy));
  return el('div', { class: 'agent-file agent-ca' },
    el('div', { class: 'agent-file__bar' }, icon('shield-check'), el('span', { class: 'agent-file__name mono' }, name), el('span', { class: 'spacer' }), dl, copy),
    fingerprint && nextFingerprint
      ? el('p', { class: 'agent-ca__fp agent-ca__both' }, 'Signalith is switching certificate authority, so this file holds both: the current one (',
        el('code', {}, fingerprint), ') and the new one (', el('code', {}, nextFingerprint), ').')
      : fingerprint ? el('p', { class: 'agent-ca__fp' }, el('span', {}, 'SHA-256 fingerprint'), el('code', {}, fingerprint)) : null,
    el('details', { class: 'agent-ca__more' }, el('summary', {}, icon('chevron-right', 'icon--sm chev'), 'Show certificate'),
      el('pre', { class: 'agent-ca__pem', tabindex: '0', 'aria-label': 'CA certificate' }, pem.trim())));
}

function agentSetupCommand(cmd, label = 'Copy command') {
  const btn = el('button', { class: 'btn btn--ghost btn--icon btn--sm', type: 'button', 'aria-label': label, title: label }, icon('copy'));
  if (!agentTokNeeded(cmd)) {
    btn.addEventListener('click', () => agentSetupCopy(cmd, btn));
    return el('div', { class: 'agent-cmd' }, el('code', {}, cmd), btn);
  }
  // A command holding the token: make the token first, then copy the
  // command again from the page redrawn with it (same place in the list).
  btn.addEventListener('click', async () => {
    if (agentSetupStale() && !(await agentSetupFresh())) return;
    if (!(await agentEnsureName())) return;
    const all = [...document.querySelectorAll('#agent-steps .agent-cmd button')];
    const at = all.indexOf(btn);
    if (!(await agentTokEnsure())) return;
    const now = document.querySelectorAll('#agent-steps .agent-cmd button')[at];
    agentSetupCopy(agentTokFill(cmd), now && now.isConnected ? now : btn);
  });
  return el('div', { class: 'agent-cmd' }, el('code', {}, ...agentTokShown(cmd)), btn);
}

// agentSetupEditor shows the config with line numbers and quiet colours:
// section headers in the accent, keys secondary, comments muted.
function agentSetupEditor(config) {
  const lines = config.replace(/\n$/, '').split('\n');
  const out = [];
  lines.forEach((line, i) => {
    let src;
    if (agentTokNeeded(line)) {
      // the line that carries the token: key, then the token or its chip
      const m = line.match(/^(\s*)(\S+)(\s+)(.*)$/);
      src = m && !agentTokNeeded(m[2]) ? [m[1], el('span', { class: 'agent-k' }, m[2]), m[3], ...agentTokShown(m[4])] : agentTokShown(line);
    } else if (/^\s*#/.test(line)) src = [el('span', { class: 'agent-c' }, line)];
    // a Fluent Bit [SECTION], or a top-level key of the Collector's YAML
    else if (/^\s*\[[^\]]+\]\s*$/.test(line) || /^[a-z_]+:\s*$/.test(line)) src = [el('span', { class: 'agent-s' }, line)];
    else {
      const m = line.match(/^(\s*)(\S+)(\s+)(.*)$/);
      src = m ? [m[1], el('span', { class: 'agent-k' }, m[2]), m[3], m[4]] : [line];
    }
    out.push(el('span', { class: 'ln', 'aria-hidden': 'true' }, i + 1), el('span', { class: 'src' }, ...src));
  });
  agentFileEl.querySelector('#agent-config').replaceChildren(...out);
}

function agentSetupSkeleton() {
  const bar = (w, cls) => el('span', { class: 'skeleton' + (cls ? ' ' + cls : ''), style: 'width:' + w });
  $('agent-steps').replaceChildren(...['52%', '64%', '44%'].map((w) => el('li', { class: 'agent-step' },
    el('span', { class: 'agent-step__num' }), el('div', { class: 'agent-step__body' }, bar(w), bar('100%', 'agent-skel-well')))));
  agentFileEl.classList.add('hidden');
}

function agentSetupError(e) {
  agentSetupConfig = '';
  agentFileEl.classList.add('hidden');
  $('agent-steps').replaceChildren();
  $('agent-steps').classList.add('hidden');
  if (agentSetupErrEl) agentSetupErrEl.remove();
  agentSetupErrEl = el('div', { class: 'empty empty--compact', 'data-tone': 'danger', role: 'alert' },
    el('span', { class: 'empty__icon' }, icon('circle-alert')),
    el('div', { class: 'empty__title' }, 'Couldn’t build the agent setup'),
    el('p', { class: 'empty__text' }, e.message || 'The Signalith server did not respond.'),
    el('div', { class: 'empty__actions' }, el('button', { class: 'btn btn--secondary btn--sm', type: 'button', onclick: loadAgentConfig }, icon('refresh-cw'), 'Try again')));
  $('agent-steps').before(agentSetupErrEl);
}

// agentSetupCopy copies text. navigator.clipboard needs HTTPS or localhost,
// so plain-HTTP servers fall back to a hidden textarea.
async function agentSetupCopy(text, btn) {
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch (_) {
    const ta = el('textarea', { class: 'sr-only', readonly: '', 'aria-hidden': 'true' });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
    ta.remove();
    btn.focus();
  }
  const use = btn.querySelector('use');
  const label = btn.querySelector('span');
  use.setAttribute('href', ok ? '#i-check' : '#i-circle-alert');
  if (label) label.textContent = ok ? 'Copied' : 'Copy failed';
  btn.classList.toggle('is-copied', ok);
  $('agent-status').textContent = ok ? 'Copied.' : 'Couldn’t copy. Select the text and press Ctrl+C.';
  clearTimeout(btn.copyTimer);
  btn.copyTimer = setTimeout(() => {
    use.setAttribute('href', '#i-copy');
    if (label) label.textContent = 'Copy';
    btn.classList.remove('is-copied');
  }, 1800);
}

// agentSetupFresh waits for a config still on its way (the address was
// just typed, or the OS changed), so Copy and Download never hand out one
// for an older address. It is false when the address in the field is
// wrong; the field then takes focus so its error is read out.
async function agentSetupFresh() {
  clearTimeout(agentServerTimer);
  if (agentServerValue() !== agentServerSent) loadAgentConfig();
  for (let p; p !== agentSetupPending;) {
    p = agentSetupPending;
    await p;
  }
  if (agentServerEl.getAttribute('aria-invalid') === 'true') {
    agentServerEl.focus();
    return false;
  }
  return !!agentSetupConfig;
}
const agentSetupStale = () => agentServerValue() !== agentServerSent || $('agent-steps').hasAttribute('aria-busy') ||
  agentServerEl.getAttribute('aria-invalid') === 'true';

$('copy-config').addEventListener('click', async () => {
  if (agentSetupStale() && !(await agentSetupFresh())) return;
  if (!(await agentEnsureName())) return;
  if (agentTokNeeded(agentSetupConfig) && !(await agentTokEnsure())) return;
  agentSetupCopy(agentTokFill(agentSetupConfig), $('copy-config'));
});
$('agent-download').addEventListener('click', async () => {
  if (agentSetupStale() && !(await agentSetupFresh())) return;
  if (!agentSetupConfig || !(await agentEnsureName())) return;
  if (agentTokNeeded(agentSetupConfig) && !(await agentTokEnsure())) return;
  const file = $('agent-path').textContent || 'fluent-bit.conf';
  const url = URL.createObjectURL(new Blob([agentTokFill(agentSetupConfig)], { type: 'text/plain' }));
  const a = el('a', { href: url, download: file, class: 'hidden' });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

// ---------- add data: syslog ----------
// Devices without an agent send syslog straight to Signalith. The panel
// builds each vendor's setup from "Devices send to" and the ports
// api/health reports: the receiver gives the port devices use, which is
// syslog.public_port when Docker or a firewall forwards 514 to 5514. The
// host starts as the one in "Agents send to" and is remembered on its own,
// so changing it never changes where agents send. While the panel is open
// it re-reads api/health every 3 seconds, so a test message shows up.
const syslogHostEl = $('syslog-host');
const syslogVendorKey = 'signalith.syslogVendor';
const syslogHostKey = 'signalith.syslogHost';
const syslogState = {
  h: null, tried: 0, busy: false, ticker: null, shape: '', host: '', vendor: 'rsyslog', hostTimer: 0, tabsObserver: null, ca: null,
  // why the certificate can't include a host devices send to: { host, msg }
  nameError: null,
  // since the panel opened: when, the counts then, new senders announced, and what the live box says
  opened: 0, base: null, announced: new Set(), liveKey: '',
  // the syslog settings behind "Turn on plain syslog" (admins): { view } or { err }, read when needed
  plain: null,
};
try { syslogState.vendor = localStorage.getItem(syslogVendorKey) || 'rsyslog'; } catch (_) { /* storage may be blocked */ }

// loadDataSource shows the setup for the chosen source. The Antivirus
// setup lives in antivirus.js.
function loadDataSource() {
  const src = document.querySelector('input[name=os]:checked').value;
  $('agent-setup').classList.toggle('hidden', src === 'syslog' || src === 'antivirus' || src === 'm365' || src === 'okta' || src === 'kubernetes' || src === 'github' || src === 'custom');
  $('syslog-setup').classList.toggle('hidden', src !== 'syslog');
  $('antivirus-setup').classList.toggle('hidden', src !== 'antivirus');
  $('m365-setup').classList.toggle('hidden', src !== 'm365');
  $('okta-setup').classList.toggle('hidden', src !== 'okta');
  $('kubernetes-setup').classList.toggle('hidden', src !== 'kubernetes');
  $('github-setup').classList.toggle('hidden', src !== 'github');
  $('custom-setup').classList.toggle('hidden', src !== 'custom');
  if (src === 'custom') return typeof customLogsOpen === 'function' ? customLogsOpen() : null;
  if (src === 'm365') return typeof m365Open === 'function' ? m365Open() : null;
  if (src === 'okta') return typeof oktaOpen === 'function' ? oktaOpen() : null;
  // Kubernetes: the steps are on the page.
  if (src === 'kubernetes') return null;
  // GitHub: the steps are the card's own; nothing to load.
  if (src === 'github') return null;
  if (src === 'antivirus') return typeof antivirusOpen === 'function' ? antivirusOpen() : null;
  return src === 'syslog' ? syslogOpen() : loadAgentConfig();
}

// pickDataSource selects a source card on the Add data page: agent, linux,
// windows, syslog, antivirus, otel, osquery, wazuh, sensor, aws, azure, m365, okta, github, gcp, kubernetes or custom. It is false
// for anything else.
function pickDataSource(src) {
  const r = document.querySelector(`input[name=os][value="${CSS.escape(String(src))}"]`);
  if (r) r.checked = true;
  return !!r;
}

// openAntivirusSetup is the way to the Antivirus option from other pages,
// such as the Malware dashboard when it has no events yet.
function openAntivirusSetup() {
  pickDataSource('antivirus');
  showPage('data');
}

// openSensorSetup is the way to the Network sensor option from other
// pages, such as the Network dashboard when it has no events yet.
function openSensorSetup() {
  pickDataSource('sensor');
  showPage('data');
}

// openSyslogSetup is the way to the Syslog option from other pages.
function openSyslogSetup() {
  document.querySelector('input[name=os][value=syslog]').checked = true;
  showPage('data');
}

async function syslogOpen() {
  const st = syslogState;
  st.base = null;
  st.opened = Date.now();
  st.announced.clear();
  st.liveKey = '';
  st.plain = null;
  if (!st.ticker) st.ticker = setInterval(syslogTick, 1000);
  if (!st.h) syslogSkeleton();
  await syslogGuessHost();
  if (document.activeElement !== syslogHostEl) {
    syslogHostEl.value = syslogSavedHost() || syslogDefaultHost();
    syslogHostError('');
  }
  const h = syslogHostEl.value.trim();
  st.host = syslogHostProblem(h) ? st.host || syslogDefaultHost() : h.replace(/^\[|\]$/g, '');
  await syslogPoll();
  // The address shown was entered before, or is the one agents use.
  syslogEnsureName();
}

// syslogGuessHost asks for the agent setup once when no address is known
// yet, to learn the server's own idea of it. Without an ingest token that
// fails, and the browser's address is the guess.
async function syslogGuessHost() {
  if (agentServerValue()) return;
  try { agentServerFirst(await api('api/agents/config?os=linux')); } catch (_) { /* keep location.hostname */ }
}

const syslogAgentHost = () => {
  try { return new URL(agentServerValue()).hostname.replace(/^\[|\]$/g, ''); } catch (_) { return ''; }
};
const syslogDefaultHost = () => syslogAgentHost() || location.hostname;
function syslogSavedHost() {
  try { return localStorage.getItem(syslogHostKey) || ''; } catch (_) { return ''; }
}
const syslogIsIPv4 = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) && h.split('.').every((o) => +o <= 255);
const syslogIsIP = (h) => syslogIsIPv4(h) || (h.includes(':') && (() => { try { new URL('http://[' + h + ']/'); return true; } catch (_) { return false; } })());

// syslogHostProblem checks a host as typed the way the server checks agent
// addresses: an IP address or a DNS name, nothing else. A port is left
// out, since each setup carries the port for its protocol.
function syslogHostProblem(raw) {
  if (!raw) return 'Enter this computer’s address, such as 192.168.1.20';
  if (/^\[[^\]]*\]:\d*$/.test(raw) || /^[^:[\]\s]+:\d*$/.test(raw)) return 'Enter the address without a port; the steps below add the right one';
  if (/[\s/@?#]/.test(raw)) return 'Enter just the host name or IP address, such as 192.168.1.20';
  const h = raw.replace(/^\[|\]$/g, '');
  if (h.includes(':')) return syslogIsIP(h) ? '' : `“${h}” is not an IP address`;
  const labels = h.split('.');
  if (h.length > 253 || !labels.every((l) => /^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/.test(l)) ||
    (/^\d+$/.test(labels[labels.length - 1]) && !syslogIsIPv4(h))) return `“${h}” is not a host name or IP address`;
  return '';
}

// syslogHostError shows what is wrong with the address and, meanwhile,
// dims the setup below, which still has the last good address in it.
function syslogHostError(msg) {
  const err = $('syslog-host-error');
  const main = $('syslog-main');
  if (msg) {
    syslogHostEl.setAttribute('aria-invalid', 'true');
    err.replaceChildren(icon('circle-alert'), msg + '.');
  } else {
    syslogHostEl.removeAttribute('aria-invalid');
    err.replaceChildren();
  }
  err.classList.toggle('hidden', !msg);
  main.classList.toggle('is-stale', !!msg);
  main.inert = !!msg;
}

function syslogHostChanged() {
  clearTimeout(syslogState.hostTimer);
  const raw = syslogHostEl.value.trim();
  const problem = syslogHostProblem(raw);
  syslogHostError(problem);
  const h = raw.replace(/^\[|\]$/g, '');
  if (problem || h === syslogState.host) return;
  syslogState.host = h;
  try {
    if (h !== syslogDefaultHost()) localStorage.setItem(syslogHostKey, h);
    else localStorage.removeItem(syslogHostKey);
  } catch (_) { /* storage may be blocked */ }
  syslogRender();
}
syslogHostEl.addEventListener('input', () => {
  clearTimeout(syslogState.hostTimer);
  syslogState.hostTimer = setTimeout(syslogHostChanged, 400);
});
syslogHostEl.addEventListener('change', () => {
  if (!syslogHostEl.value.trim()) syslogHostEl.value = syslogDefaultHost();
  syslogHostChanged();
  syslogEnsureName();
});

// syslogCovers says whether Signalith's certificate names host.
function syslogCovers(host) {
  const names = ((syslogState.h && syslogState.h.tls && syslogState.h.tls.names) || []).map((n) => n.toLowerCase());
  const h = host.toLowerCase();
  return names.some((n) => n === h || (n.startsWith('*.') && h.endsWith(n.slice(1)) && !h.slice(0, h.length - n.length + 1).includes('.')));
}

// syslogEnsureName adds the host devices send to to Signalith's own
// certificate once it is entered, so devices sending over TLS can check
// it. When it can't be, the setups say why.
async function syslogEnsureName() {
  const st = syslogState;
  const host = st.host;
  const tls = st.h && ((st.h.syslog && st.h.syslog.listeners) || []).some((l) => l.protocol === 'tls');
  if (!tls || !st.ca || !st.ca.own || !host || syslogHostProblem(host) || syslogCovers(host)) return;
  try {
    const r = await api('api/tls/names', { name: host });
    if (st.h.tls) st.h.tls.names = r.names || [];
    if (st.nameError && st.nameError.host === host) st.nameError = null;
  } catch (e) {
    st.nameError = { host, msg: e.message };
  }
  syslogRender();
}

// syslogUseAddress is a button that puts one of this computer's addresses
// in "Devices send to". Used from the keyboard, focus returns to the field,
// since the panel is rebuilt around the new address.
function syslogUseAddress(ip) {
  return el('button', { class: 'link-btn mono sl-ip', type: 'button', title: 'Use ' + ip, onclick: (e) => {
    syslogHostEl.value = ip;
    syslogHostChanged();
    syslogEnsureName();
    if (e.detail === 0) syslogHostEl.focus();
  } }, ip);
}
// syslogAddresses lists this computer's addresses as buttons, "a or b".
function syslogAddresses(list) {
  const out = [];
  list.forEach((ip, i) => out.push(i ? (i === list.length - 1 ? ' or ' : ', ') : '', syslogUseAddress(ip)));
  return out;
}

async function syslogPoll() {
  const st = syslogState;
  if (st.busy) return;
  st.busy = true;
  st.tried = Date.now();
  try {
    st.h = await api('api/health');
    renderHealthCard(st.h);
    await syslogLoadCA(st.h);
    syslogRender();
  } catch (e) {
    if (!st.h) syslogFailed(e);
  } finally {
    st.busy = false;
  }
}

// syslogLoadCA fetches, once per certificate, the CA certificate devices
// check Signalith with over TLS. Without it, servers send over TCP or UDP.
async function syslogLoadCA(h) {
  const st = syslogState;
  const fp = h.tls && h.tls.ca_sha256;
  const tls = ((h.syslog && h.syslog.listeners) || []).some((l) => l.protocol === 'tls');
  if (!fp || !tls) {
    st.ca = null;
    return;
  }
  // While Signalith is switching certificate authority, devices get both.
  const next = h.tls.next_ca_sha256 || '';
  if (st.ca && st.ca.fp === fp && st.ca.next === next) return;
  try {
    const resp = await apiRaw(next ? 'api/tls/ca.pem?which=both' : 'api/tls/ca.pem');
    if (!resp.ok) throw new Error(plainStatus(resp.status));
    st.ca = { fp, next, own: !!h.tls.own_ca, pem: await resp.text() };
  } catch (_) {
    st.ca = null; // the setups fall back to TCP or UDP
  }
}

// syslogTick keeps "12s ago" current and polls; it stops when the Syslog
// option or the page is left.
function syslogTick() {
  const st = syslogState;
  if (currentPage !== 'data' || $('syslog-setup').classList.contains('hidden')) {
    clearInterval(st.ticker);
    st.ticker = null;
    return;
  }
  if (document.hidden) return;
  syslogLive();
  if (Date.now() - st.tried >= 3000) syslogPoll();
}

// syslogDest is where devices send: the host and, per protocol, the port
// they use (0 when that listener is off) and the address listened on.
function syslogDest(sl) {
  const d = { host: syslogState.host, udp: 0, tcp: 0, tls: 0, listen: {}, ca: syslogState.ca };
  for (const l of sl.listeners || []) {
    d[l.protocol] = l.port || +String(l.address).split(':').pop() || 0;
    d.listen[l.protocol] = l.address;
  }
  return d;
}
const syslogHostPort = (h, p) => (h.includes(':') ? '[' + h + ']' : h) + ':' + p;
const syslogProto = { udp: 'UDP', tcp: 'TCP', tls: 'TLS' };
// syslogNew lists the senders heard from since the panel opened that had
// not sent before: the device being set up, not the ones already sending.
const syslogNew = (sl) => (syslogState.base ? (sl.senders || []).filter((s) => !syslogState.base.senders.has(s.address)) : []);
const syslogWho = (s) => [el('span', { class: 'mono' }, s.address), s.host && s.host !== s.address ? ' · ' + s.host : ''];

// syslogRender rebuilds the panel when what it shows changed (syslog
// turned on, other ports, another host), so the open tab, focus and copy
// buttons survive the polling; the live box keeps itself current.
function syslogRender() {
  const st = syslogState;
  if (!st.h) return;
  const sl = st.h.syslog || {};
  $('syslog-body').removeAttribute('aria-busy');
  const shape = JSON.stringify([sl.enabled, sl.listeners, sl.allow, st.host, st.h.runtime, st.ca && st.ca.fp, st.h.tls && st.h.tls.names, st.nameError]);
  if (shape !== st.shape) {
    st.shape = shape;
    st.liveKey = '';
    syslogBuild(sl);
  }
  // What had been sent when the panel opened; a restart sets the counts back to zero.
  if (sl.enabled && (!st.base || (sl.received || 0) < st.base.received)) {
    st.base = { received: sl.received || 0, rejected: { ...(sl.rejected_by || {}) }, senders: new Map((sl.senders || []).map((s) => [s.address, s.messages])) };
  }
  // Screen readers hear about each new sender once, not every poll.
  for (const s of syslogNew(sl)) {
    if (st.announced.has(s.address)) continue;
    st.announced.add(s.address);
    $('agent-status').textContent = 'Syslog arrived from a new sender, ' + s.address + (s.host && s.host !== s.address ? ' (' + s.host + ')' : '') + '.';
  }
  syslogLive();
}

function syslogBuild(sl) {
  const h = syslogState.h;
  const addr = $('syslog-addr');
  const main = $('syslog-main');
  $('syslog-sub').textContent = sl.enabled ? 'Set up each device to send to this address. No agent needed.' : 'Receive logs from devices that can’t run an agent.';
  addr.classList.toggle('hidden', !sl.enabled);
  if (!sl.enabled) {
    syslogHostError('');
    main.replaceChildren(...syslogOff());
    syslogPlainRender();
    syslogPlainLoad();
    return;
  }
  const d = syslogDest(sl);
  const ips = (h.runtime && h.runtime.addresses) || [];
  $('syslog-ports').replaceChildren(...['udp', 'tcp', 'tls'].map((p) => {
    const on = !!d[p];
    const b = el('span', { class: 'badge badge--mono' + (on ? '' : ' badge--outline sl-off') }, syslogProto[p] + ' ' + (on ? d[p] : 'off'));
    b.title = on ? `${syslogProto[p]} on port ${d[p]}` + (d.listen[p] && !d.listen[p].endsWith(':' + d[p]) ? ` (Signalith listens on ${d.listen[p]})` : '') : `${syslogProto[p]} is off`;
    return b;
  }));
  const notes = [];
  if (agentLoopbackHost(d.host.includes(':') ? '[' + d.host + ']' : d.host)) {
    notes.push(el('div', { class: 'alert', 'data-tone': 'warning', role: 'status' }, icon('triangle-alert'), el('div', {},
      el('b', {}, 'Devices can’t reach ' + d.host + '.'),
      el('p', {}, ...(ips.length ? ['Use this computer’s network address: ', ...syslogAddresses(ips), '.']
        : ['Enter this computer’s network address, such as ', el('code', {}, '192.168.1.20'), ' (find it with ', el('code', {}, 'ipconfig'),
          ' on Windows or ', el('code', {}, 'ip addr'), ' on Linux).'])))));
  } else if (!syslogIsIP(d.host)) {
    notes.push(el('p', { class: 'hint' }, icon('info'), el('span', {}, 'Network devices often can’t look up names. If one can’t, use this computer’s IP address',
      ...(ips.length ? [': ', ...syslogAddresses(ips)] : []), '.')));
  }
  if ((sl.allow || []).length) {
    notes.push(el('p', { class: 'hint' }, icon('shield'), 'Only these senders are accepted (syslog.allow): ' + sl.allow.join(', ') + '.'));
  }
  $('syslog-host-note').replaceChildren(...notes);
  const step = (n, title, ...body) => el('li', { class: 'agent-step' }, el('span', { class: 'agent-step__num' }, n),
    el('div', { class: 'agent-step__body' }, el('p', { class: 'agent-step__text' }, title), ...body));
  const tabs = el('div', { class: 'tabs sl-tabs', role: 'tablist', 'aria-label': 'Device type' });
  const panel = el('div', { class: 'sl-panel', role: 'tabpanel', id: 'syslog-panel', tabindex: '0' });
  const vendors = syslogVendors(d, ips);
  if (!vendors.some((v) => v.id === syslogState.vendor)) syslogState.vendor = vendors[0].id;
  const pickTab = (id, focus) => {
    syslogState.vendor = id;
    try { localStorage.setItem(syslogVendorKey, id); } catch (_) { /* storage may be blocked */ }
    tabs.querySelectorAll('[role=tab]').forEach((t) => {
      const on = t.dataset.vendor === id;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
      if (on && focus) t.focus({ preventScroll: true });
      if (on) {
        panel.setAttribute('aria-labelledby', t.id);
        syslogRevealTab(tabs, t);
      }
    });
    const v = vendors.find((x) => x.id === id);
    panel.replaceChildren(...v.render().filter(Boolean), ...(v.cefNote ? [el('p', { class: 'hint' }, icon('braces'), el('span', {}, ...[].concat(v.cefNote)))] : []));
  };
  for (const v of vendors) {
    const t = el('button', { class: 'tab', type: 'button', role: 'tab', id: 'syslog-tab-' + v.id, 'data-vendor': v.id, 'aria-controls': 'syslog-panel', title: v.title || v.label },
      v.label, v.cef ? el('span', { class: 'sl-cef', title: 'Sends CEF' }, 'CEF') : null);
    t.addEventListener('click', () => pickTab(v.id));
    tabs.append(t);
  }
  tabs.addEventListener('keydown', (e) => {
    const list = [...tabs.querySelectorAll('[role=tab]')];
    const i = list.indexOf(document.activeElement);
    const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: list.length - 1 }[e.key];
    if (i < 0 || to === undefined) return;
    e.preventDefault();
    pickTab(list[(to + list.length) % list.length].dataset.vendor, true);
  });
  // Only syslog over TLS is on: devices that can't use it need plain syslog.
  const plain = !d.udp && !d.tcp ? el('div', { class: 'sl-plain', id: 'syslog-plain', tabindex: '-1' }) : null;
  main.replaceChildren(...(plain ? [plain] : []), el('ol', { class: 'agent-steps', role: 'list' },
    step(1, 'Set up the device', syslogTabBar(tabs), panel),
    step(2, 'Send a test message', ...syslogTest(d)),
    step(3, 'See it arrive', el('div', { class: 'sl-live', id: 'syslog-live', 'aria-live': 'off' }))));
  pickTab(syslogState.vendor);
  if (plain) {
    syslogPlainRender();
    syslogPlainLoad();
  }
}

// syslogRevealTab scrolls the tab strip, never the page, so a tab is clear
// of the faded ends.
function syslogRevealTab(tabs, t) {
  const pad = 36;
  if (t.offsetLeft - pad < tabs.scrollLeft) tabs.scrollLeft = t.offsetLeft - pad;
  else if (t.offsetLeft + t.offsetWidth + pad > tabs.scrollLeft + tabs.clientWidth) tabs.scrollLeft = t.offsetLeft + t.offsetWidth + pad - tabs.clientWidth;
}

// syslogTabBar holds the device tabs. When they don't fit, the strip
// scrolls sideways and a faded arrow at each end with more tabs past it
// scrolls there, so no device is hidden without a cue.
function syslogTabBar(tabs) {
  const more = (dir) => {
    const b = el('button', { class: 'btn btn--ghost btn--icon btn--sm', type: 'button', tabindex: '-1', 'aria-hidden': 'true' }, icon('chevron-' + dir));
    b.addEventListener('click', () => tabs.scrollBy({ left: (dir === 'left' ? -1 : 1) * tabs.clientWidth * 0.7, behavior: 'smooth' }));
    return el('span', { class: 'sl-more', 'data-dir': dir }, b);
  };
  const bar = el('div', { class: 'sl-tabbar' }, more('left'), tabs, more('right'));
  const update = () => {
    bar.toggleAttribute('data-left', tabs.scrollLeft > 2);
    bar.toggleAttribute('data-right', tabs.scrollLeft + tabs.clientWidth < tabs.scrollWidth - 2);
  };
  tabs.addEventListener('scroll', update, { passive: true });
  if (syslogState.tabsObserver) syslogState.tabsObserver.disconnect();
  syslogState.tabsObserver = new ResizeObserver(update);
  syslogState.tabsObserver.observe(tabs);
  return bar;
}

// Quoting for paths in commands: POSIX shell and PowerShell.
const syslogSh = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`);
const syslogPs = (s) => `'${s.replace(/'/g, '\'\'')}'`;

// syslogPlainPlan is how plain syslog (UDP and TCP) is turned on where the
// server runs (api/health "runtime"): the port Signalith listens on, the
// one devices send to, the settings to save, and whether a Linux service
// must first be let open port 514. Ports below 1024 need root or the
// systemd unit's capability; a service can be given it, anything else
// gets a high port. In a container the port is 5514, which the Docker
// quick start publishes as 514.
function syslogPlainPlan(rt) {
  rt = rt || {};
  const docker = !!rt.container;
  const win = rt.os === 'windows';
  const linux = !docker && !win;
  const port = docker ? 5514 : linux && rt.low_ports === false && !rt.systemd ? 1514 : 514;
  const addr = `0.0.0.0:${port}`;
  return {
    docker, win, linux, port, sendTo: docker ? 514 : port,
    capability: linux && rt.low_ports === false && !!rt.systemd,
    values: { 'syslog.udp': addr, 'syslog.tcp': addr },
  };
}

// syslogSettingField finds one setting in an api/settings view.
function syslogSettingField(v, key) {
  for (const s of (v && v.sections) || []) for (const f of s.fields || []) if (f.key === key) return f;
  return null;
}

// syslogPlainWarning says what plain syslog risks, next to the button
// that turns it on.
function syslogPlainWarning(title) {
  return el('div', { class: 'alert', 'data-tone': 'warning', role: 'status' }, icon('triangle-alert'), el('div', {},
    el('b', {}, title),
    el('p', {}, 'Plain syslog is unencrypted, and anyone who can reach the port can send fake events. Use syslog over TLS where the device supports it, ' +
      'as rsyslog and syslog-ng do. Turn plain syslog on only for devices that can’t, and limit who may send with ', el('b', {}, 'Allowed senders'), ' (syslog.allow).')));
}

// syslogPlainSteps are what is left to do once plain syslog is saved: let
// a Linux service open port 514 (that restarts Signalith too) or restart
// it, then let syslog through the Windows firewall.
function syslogPlainSteps(plan, view) {
  const code = (t) => el('code', {}, t);
  const out = [];
  if (plan.capability) {
    out.push(el('p', {}, 'Let the service open port 514. This also restarts Signalith, which then starts plain syslog:'),
      agentSetupCommand('sudo mkdir -p /etc/systemd/system/signalith.service.d\n' +
        'printf \'[Service]\\nAmbientCapabilities=CAP_NET_BIND_SERVICE\\n\' | sudo tee /etc/systemd/system/signalith.service.d/syslog.conf\n' +
        'sudo systemctl daemon-reload && sudo systemctl restart signalith', 'Copy commands'));
  } else {
    const r = (view && view.restart) || {};
    out.push(el('p', {}, 'It starts when Signalith restarts.'));
    if (r.available) {
      out.push(el('div', { class: 'btn-row' }, el('button', { type: 'button', class: 'btn btn--primary btn--sm', onclick: () => window.openRestart && window.openRestart() },
        icon('rotate-ccw'), 'Restart now…')),
      el('p', { class: 'hint' }, icon('info'), el('span', {}, 'Opens the Settings page, which lists every change waiting for the restart. Choose ', el('b', {}, 'Restart now'), ' there.')));
    } else {
      out.push(el('p', { class: 'hint' }, icon('info'), el('span', {}, r.unavailable || 'Restart Signalith on the server to apply it.')));
    }
  }
  if (plan.win) {
    const fw = (p) => `New-NetFirewallRule -DisplayName 'Signalith syslog ${p} ${plan.port}' -Direction Inbound -Protocol ${p} -LocalPort ${plan.port} -Action Allow`;
    out.push(el('p', {}, 'In PowerShell as administrator, let syslog through Windows Firewall:'), agentSetupCommand(`${fw('UDP')}\n${fw('TCP')}`, 'Copy commands'));
  }
  if (plan.port === 1514) out.push(el('p', { class: 'hint' }, icon('info'), el('span', {}, 'Ports below 1024 need root on Linux, so this uses 1514. Devices then send to port 1514.')));
  if (plan.docker) out.push(el('p', { class: 'hint' }, icon('info'), el('span', {}, 'In the Docker quick start, port ', code('514'), ' on this machine reaches ', code('5514'), ' inside the container.')));
  return out;
}

// syslogPlainLoad reads the syslog settings for the admin's "Turn on
// plain syslog" button: whether they can be changed here and whether a
// change waits for a restart. It reads them again when the panel opens.
async function syslogPlainLoad() {
  const st = syslogState;
  if (!can('admin') || st.plain) return;
  st.plain = { loading: true };
  try {
    st.plain = { view: await api('api/settings') };
  } catch (e) {
    st.plain = { err: e };
  }
  syslogPlainRender();
}

// syslogPlainOn saves syslog.udp and syslog.tcp the way the Settings page
// does (PUT api/settings, which asks for the password again when a save
// needs it), then shows what is left: the restart, and the port and
// firewall steps the system needs.
async function syslogPlainOn(btn) {
  const st = syslogState;
  const plan = syslogPlainPlan(st.h && st.h.runtime);
  const values = { ...plan.values };
  // The Docker quick start's devices send to 514 on the host.
  const pub = syslogSettingField(st.plain && st.plain.view, 'syslog.public_port');
  if (plan.docker && pub && !pub.locked && !pub.value) values['syslog.public_port'] = 514;
  const restore = busy(btn, 'Turning on…');
  try {
    const v = await api('api/settings', { values }, 'PUT');
    st.plain = { view: v, saved: true };
    toast('Plain syslog is saved. It starts when Signalith restarts.', null, { title: 'Saved' });
  } catch (e) {
    restore();
    if (e.code === 'forbidden') return;
    const why = e.fields ? Object.values(e.fields).join(' ') : '';
    st.plain = { ...(st.plain || {}), saveErr: why || e.message };
  }
  syslogPlainRender();
  const box = $('syslog-plain');
  if (box) box.focus({ preventScroll: true });
}

// syslogPlainRender fills the box that turns on plain syslog, in place,
// so the device setups around it keep their state.
function syslogPlainRender() {
  const box = $('syslog-plain');
  if (!box) return;
  const st = syslogState;
  const h = st.h || {};
  const plan = syslogPlainPlan(h.runtime);
  const code = (t) => el('code', {}, t);
  const openSettings = el('button', { type: 'button', class: 'btn btn--secondary btn--sm', onclick: () => openSetting('syslog.udp') }, icon('settings'), 'Open syslog settings');
  if (!can('admin')) {
    return box.replaceChildren(el('p', { class: 'hint' }, icon('info'), el('span', {},
      'Plain syslog over UDP and TCP is off. An admin can turn it on here for devices that can’t send over TLS.')));
  }
  const p = st.plain;
  if (!p || p.loading) return box.replaceChildren(el('p', { class: 'hint' }, icon('info'), el('span', {}, 'Checking the syslog settings…')));
  // Without the settings, the steps to make the change by hand.
  if (p.err) {
    return box.replaceChildren(syslogPlainWarning('Plain syslog (UDP and TCP) is off.'),
      el('p', {}, 'On the Settings page, under Syslog, set ', el('b', {}, 'UDP address'), ' and ', el('b', {}, 'TCP address'), ' to ', code(plan.values['syslog.udp']),
        ', save, then choose ', el('b', {}, 'Restart now'), ' at the top of that page.'),
      el('div', { class: 'btn-row' }, openSettings));
  }
  const v = p.view;
  const udp = syslogSettingField(v, 'syslog.udp');
  const tcp = syslogSettingField(v, 'syslog.tcp');
  const locked = [udp, tcp].find((f) => f && f.locked);
  if (locked) {
    return box.replaceChildren(el('div', { class: 'alert', 'data-tone': 'info', role: 'status' }, icon('lock'), el('div', {},
      el('b', {}, 'Plain syslog (UDP and TCP) is set outside Signalith.'),
      el('p', {}, sentence(locked.locked_reason || `It is set by ${locked.env} in this server’s environment`) + ' ',
        'In Kubernetes, set ', code('server.syslog.plain: true'), ' and run ', code('helm upgrade'), '; elsewhere, change ', code(locked.env || 'SIGNALITH_SYSLOG_UDP'),
        ' and ', code('SIGNALITH_SYSLOG_TCP'), ' where the service is started.'))));
  }
  if (v && v.editable === false) {
    return box.replaceChildren(el('p', { class: 'hint' }, icon('info'), el('span', {},
      'Plain syslog is off, and this server was started without a configuration file, so it can’t be turned on here. Set syslog.udp and syslog.tcp where it is started.')));
  }
  const saved = [udp, tcp].filter((f) => f && f.pending && f.value);
  if (saved.length) {
    const addr = saved.map((f) => f.value).filter((a, i, all) => all.indexOf(a) === i).join(' and ');
    return box.replaceChildren(el('div', { class: 'alert', 'data-tone': 'success', role: 'status' }, icon('circle-check'), el('div', {},
      el('b', {}, `Plain syslog is saved: ${saved.map((f) => (f.key === 'syslog.udp' ? 'UDP' : 'TCP')).join(' and ')} on ${addr}.`),
      ...syslogPlainSteps(plan, v))));
  }
  const btn = el('button', { type: 'button', class: 'btn btn--primary btn--sm', id: 'syslog-plain-on' }, icon('power'), 'Turn on plain syslog (UDP and TCP)');
  btn.addEventListener('click', () => syslogPlainOn(btn));
  return box.replaceChildren(syslogPlainWarning('Plain syslog (UDP and TCP) is off.'),
    el('p', {}, 'For devices that can only send plain syslog, such as many firewalls, switches and routers: Signalith then listens on UDP and TCP ',
      code(plan.values['syslog.udp']), ...(plan.sendTo !== plan.port ? ['; devices send to port ', code(String(plan.sendTo))] : []), '.'),
    ...(p.saveErr ? [el('p', { class: 'hint', 'data-tone': 'warning' }, icon('circle-alert'), el('span', {}, 'Nothing was saved. ' + sentence(p.saveErr)))] : []),
    el('div', { class: 'btn-row' }, btn, openSettings));
}

// syslogOff says syslog is off and how to turn it on. Admins turn plain
// syslog on with one click (syslogPlainRender); syslog over TLS is the
// safer choice, set on the Settings page. The page keeps polling and
// shows the setup once syslog is on.
function syslogOff() {
  return [
    el('div', { class: 'alert', 'data-tone': 'warning', role: 'status' }, icon('triangle-alert'), el('div', {},
      el('b', {}, 'Syslog is off.'), el('p', {}, 'Syslog over TLS keeps logs private and can’t be forged on the way: set ', el('b', {}, 'TLS address'),
        ' to ', el('code', {}, '0.0.0.0:6514'), ' on the Settings page, under Syslog. This page shows the device setup once syslog is on.'))),
    el('div', { class: 'sl-plain', id: 'syslog-plain', tabindex: '-1' }),
  ];
}

// syslogTest is a test message from Linux (logger) and from Windows
// (PowerShell has no syslog command, so it sends one RFC 5424 line). With
// only syslog over TLS on, the message goes over TLS: openssl on Linux, an
// SslStream in PowerShell.
function syslogTest(d) {
  const p = d.udp ? 'udp' : d.tcp ? 'tcp' : '';
  if (!p && d.tls) return syslogTestTLS(d);
  if (!p) return [el('p', { class: 'hint' }, icon('info'), 'Turn on syslog to send a test from here.')];
  const host = d.host;
  const port = d[p];
  const msg = '"<14>1 - $env:COMPUTERNAME signalith-test - - - Test message from $env:COMPUTERNAME' + (p === 'tcp' ? '`n' : '') + '"';
  const ps = p === 'udp'
    ? `$u = New-Object Net.Sockets.UdpClient; $b = [Text.Encoding]::UTF8.GetBytes(${msg}); [void]$u.Send($b, $b.Length, '${host}', ${port}); $u.Close()`
    : `$t = New-Object Net.Sockets.TcpClient('${host}', ${port}); $b = [Text.Encoding]::UTF8.GetBytes(${msg}); $t.GetStream().Write($b, 0, $b.Length); $t.Close()`;
  return [
    el('p', { class: 'sl-label' }, 'From Linux'),
    agentSetupCommand(`logger -n ${host} -P ${port} ${p === 'udp' ? '-d' : '-T'} -t signalith-test "Test message from $(hostname)"`),
    el('p', { class: 'sl-label' }, 'From Windows PowerShell'),
    agentSetupCommand(ps),
  ];
}

// syslogTestTLS is the test message over TLS. It only tests the way to
// Signalith, so it does not check the certificate; the device setups do.
function syslogTestTLS(d) {
  const host = d.host;
  const port = d.tls;
  const msg = '"<14>1 - $env:COMPUTERNAME signalith-test - - - Test message from $env:COMPUTERNAME`n"';
  const ps = `$t = New-Object Net.Sockets.TcpClient('${host}', ${port}); $s = New-Object Net.Security.SslStream($t.GetStream(), $false, { $true }); ` +
    `$s.AuthenticateAsClient('${host}', $null, [Security.Authentication.SslProtocols]::Tls12, $false); ` +
    `$b = [Text.Encoding]::UTF8.GetBytes(${msg}); $s.Write($b, 0, $b.Length); $s.Close(); $t.Close()`;
  return [
    el('p', { class: 'sl-label' }, 'From Linux'),
    agentSetupCommand(`printf '<14>1 - %s signalith-test - - - Test message from %s\\n' "$(hostname)" "$(hostname)" | ` +
      `openssl s_client -connect ${syslogHostPort(host, port)} -servername ${host} -quiet -no_ign_eof >/dev/null`),
    el('p', { class: 'sl-label' }, 'From Windows PowerShell'),
    agentSetupCommand(ps),
    slNote('This sends over TLS without checking Signalith’s certificate, to test the way here only. The device setups above check it.'),
  ];
}

// syslogSince says how long ago a time was, to the second under a minute.
function syslogSince(t) {
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  return s < 5 ? 'just now' : s < 60 ? s + 's ago' : ago(t);
}

// syslogLive is the "did it arrive?" box under step 3. A sender that had
// not sent before the panel opened is the device being set up: that is
// the success. Senders already sending only show that syslog works. The
// box is rebuilt only when what it says changes, so its link keeps focus;
// times and counts in it update in place every second.
function syslogLive() {
  const box = $('syslog-live');
  const st = syslogState;
  const sl = st.h && st.h.syslog;
  if (!box || !sl || !sl.enabled || !st.base) return;
  const d = syslogDest(sl);
  const news = syslogNew(sl);
  const first = news[0];
  const latest = (sl.senders || [])[0];
  const last = sl.last_message ? new Date(sl.last_message).getTime() : 0;
  const recent = last && Date.now() - last < 15 * 60 * 1000;
  const rej = syslogRejectedSince(sl);
  // Nothing new for half a minute: say what to check.
  const stuck = !first && Date.now() - st.opened > 30000;
  const dyn = {
    when: syslogSince(first ? new Date(first.last_seen).getTime() : last),
    count: first ? (first.messages === 1 ? '1 message' : `${healthPageNum(first.messages)} messages, the last`) : '',
  };
  const who = first || latest;
  const key = JSON.stringify([first ? 'new' : last ? 'known' : 'none', who && who.address, who && who.host, news.length, rej, stuck, recent, d.host]);
  if (key === st.liveKey) {
    box.querySelectorAll('[data-live]').forEach((n) => { n.textContent = dyn[n.dataset.live]; });
    return;
  }
  st.liveKey = key;
  const live = (k) => el('span', { 'data-live': k }, dyn[k]);
  const pulse = el('span', { class: 'pulse', 'aria-hidden': 'true' });
  let head;
  let sub;
  if (first) {
    const more = news.length - 1;
    head = [el('b', {}, 'Receiving from '), ...syslogWho(first), more ? ` and ${more} more new ${more === 1 ? 'sender' : 'senders'}` : ''];
    sub = [live('count'), ' ', live('when'), '. ',
      el('button', { class: 'link-btn', type: 'button', onclick: () => openSearch('dvc=' + quoteValue(first.address), '-1h') }, 'Find them in Search')];
  } else if (last) {
    if (!recent) pulse.dataset.state = 'idle';
    head = [recent ? el('b', {}, 'Syslog is working. ') : '', 'Last message ', live('when'), ...(latest ? [' from ', ...syslogWho(latest)] : [])];
    sub = ['Send the test above to check this device. A device that hasn’t sent before shows here within seconds.'];
  } else {
    pulse.dataset.state = 'idle';
    head = [el('b', {}, 'Waiting for the first message…')];
    sub = ['Send the test above; it shows here within seconds.'];
  }
  if (rej && !first) {
    pulse.dataset.state = 'warn';
    head = [el('b', {}, 'Messages are reaching Signalith, but it turned them away.')];
    sub = null;
  }
  const extra = [];
  if (rej) extra.push(el('p', { class: 'sl-live__warn' }, icon('triangle-alert', 'icon--sm'), el('span', {}, rej)));
  if (stuck && !rej) extra.push(...syslogTrouble(d));
  box.dataset.tone = first ? 'success' : '';
  box.replaceChildren(el('div', { class: 'sl-live__head' }, pulse, el('span', {}, ...head)), ...(sub ? [el('p', { class: 'sl-live__sub' }, ...sub)] : []), ...extra);
}

// syslogTrouble is what to check when nothing new arrives: the device
// reaches this computer and the firewall lets syslog in. On Windows it
// gives the rules install.ps1 would add.
function syslogTrouble(d) {
  const h = syslogState.h || {};
  const rt = h.runtime || {};
  const what = h.syslog && h.syslog.last_message ? 'Nothing new' : 'Nothing';
  const on = ['udp', 'tcp'].filter((p) => d[p]);
  const ports = on.map((p) => syslogProto[p] + ' ' + d[p]).join(' and ');
  const out = [el('p', { class: 'sl-live__sub' }, `${what} after 30 seconds? Check the device can reach ${d.host}` +
    (ports ? ` and that ${ports} ${on.length > 1 ? 'are' : 'is'} open in this computer’s firewall` : '') + (rt.os === 'windows' && on.length ? '. In PowerShell as administrator:' : '.'))];
  if (rt.os === 'windows' && on.length) {
    const listen = (p) => +String(d.listen[p] || '').split(':').pop() || d[p];
    out.push(agentSetupCommand(on.map((p) => `New-NetFirewallRule -DisplayName 'Signalith syslog ${syslogProto[p]} ${listen(p)}' -Direction Inbound -Protocol ${syslogProto[p]} -LocalPort ${listen(p)} -Action Allow`).join('\n'), 'Copy commands'));
  }
  return out;
}

// syslogRejectedSince says why messages were turned away since the panel
// opened, or '' when none were.
function syslogRejectedSince(sl) {
  const base = (syslogState.base && syslogState.base.rejected) || {};
  const now = sl.rejected_by || {};
  const why = [
    ['not_allowed', ((sl.allow || []).length ? 'the sender isn’t in syslog.allow' : 'the sender is on a public address, and syslog.allow is empty') + (sl.last_not_allowed ? ` (latest ${sl.last_not_allowed})` : '')], ['too_large', 'the message was over 64 KB'],
    ['bad_framing', 'the TCP stream was not syslog'], ['too_many_connections', 'too many connections were open'],
    ['too_many_from_sender', 'that sender had too many connections open'],
  ].map(([k, text]) => [(now[k] || 0) - (base[k] || 0), text]).filter(([n]) => n > 0);
  if (!why.length) return '';
  const n = why.reduce((a, [c]) => a + c, 0);
  return `${healthPageNum(n)} ${n === 1 ? 'message' : 'messages'} turned away since you opened this page: ${why.map(([, t]) => t).join('; ')}.`;
}

function syslogSkeleton() {
  const bar = (w, cls) => el('span', { class: 'skeleton' + (cls ? ' ' + cls : ''), style: 'width:' + w });
  $('syslog-body').setAttribute('aria-busy', 'true');
  $('syslog-main').replaceChildren(el('ol', { class: 'agent-steps', role: 'list' }, ...['36%', '44%', '30%'].map((w) => el('li', { class: 'agent-step' },
    el('span', { class: 'agent-step__num' }), el('div', { class: 'agent-step__body' }, bar(w), bar('100%', 'agent-skel-well'))))));
}

function syslogFailed(e) {
  syslogState.shape = '';
  $('syslog-body').removeAttribute('aria-busy');
  $('syslog-addr').classList.add('hidden');
  $('syslog-main').replaceChildren(el('div', { class: 'empty empty--compact', 'data-tone': 'danger', role: 'alert' },
    el('span', { class: 'empty__icon' }, icon('circle-alert')),
    el('div', { class: 'empty__title' }, 'Couldn’t load the syslog setup'),
    el('p', { class: 'empty__text' }, e.message || 'The Signalith server did not respond.'),
    el('div', { class: 'empty__actions' }, el('button', { class: 'btn btn--secondary btn--sm', type: 'button', onclick: () => { syslogSkeleton(); syslogPoll(); } }, icon('refresh-cw'), 'Try again'))));
}

// ---- vendor setups ----
// Each is the shortest setup that works, with this server's host and port
// filled in. Servers send over TCP when it is on (no lost lines); network
// devices use UDP, which every one of them supports. cef marks a setup
// that sends CEF; cefNote says what CEF gives, or how to get it.
const slText = (...parts) => el('p', { class: 'sl-text' }, ...parts);
const slNote = (...parts) => el('p', { class: 'hint' }, icon('info'), el('span', {}, ...parts));
const slSteps = (...items) => el('ol', { class: 'sl-ui-steps' }, ...items.map((i) => el('li', {}, ...[].concat(i))));
const slMenu = (...segs) => el('b', {}, segs.join(' › '));
const slCode = (t) => el('code', {}, String(t));

function syslogVendors(d, ips) {
  const pick = (...order) => order.find((p) => d[p]) || '';
  const hp = (p) => syslogHostPort(d.host, d[p]);
  const v6 = d.host.includes(':');
  const none = () => [slNote('This device can’t send over TLS, and plain syslog (UDP and TCP) is off here. ' +
    (can('admin') ? 'Turn it on above to set it up.' : 'An admin can turn it on above.'))];
  const udpOnly = (name) => [slNote(name + ' sends over UDP only, and UDP is off here. ' +
    (can('admin') ? 'Turn on plain syslog above to set it up.' : 'An admin can turn on plain syslog above.'))];
  // Servers send over TLS when it is on and Signalith has a CA to give
  // them: they check the server with it, and nobody on the network can
  // read the logs.
  const tls = d.tls && d.ca;
  // A note when Signalith's certificate does not name the host devices
  // send to, so the device would refuse to connect. Its own certificate
  // takes the name when it is entered (syslogEnsureName); one from
  // server.tls_cert has to be sent to by a name it covers. Names only
  // this computer can use are left out, and addresses come first.
  const nameError = syslogState.nameError && syslogState.nameError.host === d.host ? syslogState.nameError.msg : '';
  const usable = ((syslogState.h && syslogState.h.tls && syslogState.h.tls.names) || [])
    .filter((n) => !agentLoopbackHost(n.includes(':') ? '[' + n + ']' : n))
    .sort((a, b) => syslogIsIP(b) - syslogIsIP(a)).slice(0, 4);
  const notCovered = (who) => {
    if (syslogCovers(d.host)) return null;
    if (d.ca.own && !nameError) return null; // being added
    const text = nameError ? [nameError.charAt(0).toUpperCase() + nameError.slice(1) + (/[.?!]$/.test(nameError) ? '' : '.')]
      : [`Signalith’s certificate doesn’t cover ${d.host}, so ${who} won’t connect. `,
        ...(usable.length ? ['Send to a name it covers, such as ', usable.join(', '), ', or get a certificate that includes it.'] : ['Get a certificate that includes it.'])];
    return el('p', { class: 'hint', 'data-tone': 'warning' }, icon('triangle-alert'), el('span', {}, ...text));
  };
  const saveCA = (dir) => [
    slText('Save Signalith’s CA certificate as ', slCode('signalith-ca.pem'), ' on each server. The server uses it to check it’s talking to Signalith.'),
    caFile(d.ca.pem, d.ca.fp, d.ca.next),
    slText('From the folder you saved it in, run:'),
    `sudo install -m 644 signalith-ca.pem ${dir}/signalith-ca.pem\n`,
  ];
  return [
    { id: 'rsyslog', label: 'rsyslog', title: 'rsyslog: most Linux servers', render() {
      if (tls) {
        // Signalith's own CA issues certificates for this server only, so
        // checking the CA is enough. Another CA's certificate must also
        // name the host; rsyslog can only match host names, not IPs.
        const ip = syslogIsIP(d.host);
        const byName = !d.ca.own && !ip;
        const auth = byName ? `StreamDriverAuthMode="x509/name" StreamDriverPermittedPeers="${d.host}"` : 'StreamDriverAuthMode="x509/certvalid"';
        const [t1, ca, t2, install] = saveCA('/etc/rsyslog.d');
        return [t1, ca, t2,
          agentSetupCommand('sudo apt-get install -y rsyslog-gnutls || sudo dnf install -y rsyslog-gnutls\n' + install +
            `sudo tee /etc/rsyslog.d/90-signalith.conf <<'EOF'\nglobal(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/signalith-ca.pem")\n` +
            `*.* action(type="omfwd" target="${d.host}" port="${d.tls}" protocol="tcp" StreamDriver="gtls" StreamDriverMode="1" ${auth})\nEOF\nsudo systemctl restart rsyslog`),
          ip && !d.ca.own ? slNote('rsyslog can’t check an IP address against the certificate, only that the CA issued it. Use this computer’s host name for a full check.') : null,
          byName ? notCovered('rsyslog') : null];
      }
      const p = pick('tcp', 'udp');
      if (!p) return none();
      return [slText('On each Linux server, run:'),
        agentSetupCommand(`echo '*.* ${p === 'tcp' ? '@@' : '@'}${hp(p)}' | sudo tee /etc/rsyslog.d/90-signalith.conf\nsudo systemctl restart rsyslog`)];
    } },
    { id: 'syslog-ng', label: 'syslog-ng', render() {
      if (tls) {
        const [t1, ca, t2, install] = saveCA('/etc/syslog-ng');
        return [t1, ca, t2,
          agentSetupCommand(install + `sudo tee /etc/syslog-ng/conf.d/signalith.conf <<'EOF'\ndestination d_signalith { network("${d.host}" transport("tls") port(${d.tls})${v6 ? ' ip-protocol(6)' : ''} ` +
            'tls(ca-file("/etc/syslog-ng/signalith-ca.pem") peer-verify(required-trusted))); };\nlog { source(s_src); destination(d_signalith); };\nEOF\nsudo systemctl restart syslog-ng'),
          slNote('On RHEL and Fedora the source is ', slCode('s_sys'), ', not ', slCode('s_src'), '.'), notCovered('syslog-ng')];
      }
      const p = pick('tcp', 'udp');
      if (!p) return none();
      return [slText('On each Linux server, run:'),
        agentSetupCommand(`sudo tee /etc/syslog-ng/conf.d/signalith.conf <<'EOF'\ndestination d_signalith { network("${d.host}" transport("${p}") port(${d[p]})${v6 ? ' ip-protocol(6)' : ''}); };\nlog { source(s_src); destination(d_signalith); };\nEOF\nsudo systemctl restart syslog-ng`),
        slNote('On RHEL and Fedora the source is ', slCode('s_sys'), ', not ', slCode('s_src'), '.')];
    } },
    { id: 'ios', label: 'Cisco IOS', title: 'Cisco IOS and IOS XE', render() {
      const p = pick('udp', 'tcp');
      if (!p) return none();
      const host = (v6 ? 'ipv6 ' : '') + d.host + (p === 'udp' && d.udp === 514 ? '' : ` transport ${p} port ${d[p]}`);
      return [slText('On IOS and IOS XE, from privileged EXEC mode, paste:'),
        agentSetupCommand(`configure terminal\nlogging host ${host}\nlogging trap informational\nlogging origin-id hostname\nend\nwrite memory`)];
    } },
    { id: 'asa', label: 'Cisco ASA', render() {
      const p = pick('udp', 'tcp');
      if (!p) return none();
      const host = `logging host inside ${d.host}` + (p === 'udp' && d.udp === 514 ? '' : ` ${p}/${d[p]}`);
      // The ASA takes an address here, not a name.
      const name = !syslogIsIP(d.host) && slNote('The ASA needs an IP address, not a name. ',
        ...(ips.length ? ['Use ', ...syslogAddresses(ips), '.'] : ['Enter this computer’s IP address in Devices send to.']));
      return [name, slText('From privileged EXEC mode, paste:'),
        agentSetupCommand(`configure terminal\nlogging enable\nlogging timestamp\nlogging device-id hostname\nlogging trap informational\n${p === 'tcp' ? 'logging permit-hostdown\n' : ''}${host}\nend\nwrite memory`),
        slNote('Replace ', slCode('inside'), ' with the name of the interface that reaches Signalith.' +
          (p === 'tcp' ? ' permit-hostdown keeps traffic flowing when Signalith can’t be reached.' : ''))];
    } },
    { id: 'panos', label: 'Palo Alto', title: 'Palo Alto Networks PAN-OS',
      cefNote: ['For CEF, which Signalith maps to fields such as src, dest and user, paste the formats from Palo Alto’s ', el('i', {}, 'CEF Configuration Guide'),
        ' for your PAN-OS version into the profile’s Custom Log Format tab.'], render() {
        const p = pick('udp', 'tcp');
        if (!p) return none();
        return [slText('In the PAN-OS web interface:'), slSteps(
          [slMenu('Device', 'Server Profiles', 'Syslog'), ': Add a profile named Signalith with one server: Syslog Server ', slCode(d.host), ', Transport ', slCode(p.toUpperCase()), ', Port ', slCode(d[p]), ', Format ', slCode('BSD'), '.'],
          [slMenu('Objects', 'Log Forwarding'), ': Add a profile with Traffic and Threat match lists that send to Signalith.'],
          [slMenu('Policies', 'Security'), ': in each rule, set Actions › Log Forwarding to that profile.'],
          [slMenu('Device', 'Log Settings'), ': add System and Configuration match lists that send to Signalith.'],
          'Commit.')];
      } },
    { id: 'fortigate', label: 'FortiGate', title: 'Fortinet FortiGate', cef: true, cefNote: [slCode('set format cef'), ' sends CEF, which Signalith maps to fields such as src, dest and action.'], render() {
      const p = pick('udp', 'tcp');
      if (!p) return none();
      // Reliable (TCP) mode first: turning it on resets the port to 601.
      return [slText('In the FortiGate CLI, paste:'),
        agentSetupCommand(`config log syslogd setting\n    set status enable\n    set server "${d.host}"\n${p === 'tcp' ? '    set mode reliable\n' : ''}    set port ${d[p]}\n    set format cef\nend`)];
    } },
    { id: 'pfsense', label: 'pfSense / OPNsense', render() {
      const p = pick('udp', 'tcp');
      if (!p) return none();
      const pf = d.udp ? [el('p', { class: 'sl-label' }, 'pfSense'), slSteps(
        [slMenu('Status', 'System Logs', 'Settings'), '.'],
        ['Under Remote Logging Options, tick Enable Remote Logging, set Remote log servers to ', slCode(hp('udp')), ' and tick Everything.'],
        'Save.')] : [el('p', { class: 'sl-label' }, 'pfSense'), ...udpOnly('pfSense')];
      return [...pf, el('p', { class: 'sl-label' }, 'OPNsense'), slSteps(
        [slMenu('System', 'Settings', 'Logging'), ', Remote tab (Logging / targets in older versions), then +.'],
        ['Transport ', slCode(p.toUpperCase() + (v6 ? '(6)' : '(4)')), ', Hostname ', slCode(d.host), ', Port ', slCode(d[p]), '. Leave Applications empty to send everything.'],
        'Save, then Apply.')];
    } },
    { id: 'unifi', label: 'UniFi', title: 'Ubiquiti UniFi Network', cef: true, cefNote: 'SIEM Server sends CEF, which Signalith maps to fields such as src, dest and user.', render() {
      if (!d.udp) return udpOnly('UniFi');
      return [slText('In UniFi Network:'), slSteps(
        ['Open Settings and find Activity Logging (Syslog): under ', slMenu('CyberSecure', 'Traffic Logging'), ', or ', slMenu('Control Plane', 'Integrations'), ' in older versions.'],
        ['Choose SIEM Server, enter Server Address ', slCode(d.host), ' and Port ', slCode(d.udp), ', and pick the categories to send.'],
        'Apply Changes.')];
    } },
    { id: 'windows', label: 'Windows', render() {
      const p = pick('tcp', 'udp');
      const agent = el('button', { class: 'link-btn', type: 'button', onclick: () => {
        document.querySelector('input[name=os][value=windows]').checked = true;
        loadDataSource();
      } }, 'Set up the Windows agent');
      const out = [slText('Windows has no built-in syslog sender. For Windows event logs the Fluent Bit agent is the better choice: it maps them to data models. ', agent)];
      if (!p) return out.concat(none());
      // Over TCP, NXLog ends each event with a newline by default, and
      // event fields hold line breaks; Syslog_TLS framing prefixes each
      // event with its length instead, so events arrive whole.
      return out.concat([
        slText('To send syslog instead, install NXLog Community Edition and add this to the end of ', slCode('C:\\Program Files\\nxlog\\conf\\nxlog.conf'), ':'),
        agentSetupCommand(`<Input eventlog>\n    Module  im_msvistalog\n</Input>\n<Output signalith>\n    Module  om_${p}\n    Host    ${d.host}\n    Port    ${d[p]}\n    Exec    to_syslog_ietf();\n${p === 'tcp' ? '    OutputType Syslog_TLS\n' : ''}</Output>\n<Route signalith>\n    Path    eventlog => signalith\n</Route>`, 'Copy settings'),
        p === 'tcp' ? slNote(slCode('Syslog_TLS'), ' only frames each event with its length, so events with line breaks arrive whole. Nothing is encrypted.') : null,
        slText('Then, in PowerShell as administrator:'),
        agentSetupCommand('Restart-Service nxlog'),
      ]);
    } },
  ];
}

// ---------- health ----------
// Live while the page is open: it re-reads api/health every 10 seconds and
// the components card says when it last updated.
const healthPageState = { data: null, key: '', at: 0, tried: 0, busy: false, failed: false, ticker: null, syslogAll: false };

async function loadHealth(quiet) {
  const st = healthPageState;
  if (!st.ticker) st.ticker = setInterval(healthPageTick, 1000);
  if (st.busy) return;
  if (!st.data && quiet !== true) healthPageSkeleton();
  st.busy = true;
  st.tried = Date.now();
  try {
    const h = await api('api/health?scope=cluster');
    st.data = h;
    st.at = Date.now();
    st.failed = false;
    healthPageRender(h);
    renderHealthCard(h);
  } catch (e) {
    st.failed = true;
    if (st.data) healthPageFoot();
    else healthPageError(e);
  } finally {
    st.busy = false;
  }
}

// healthPageTick updates the "updated Ns ago" line and refreshes every 10
// seconds; it stops when another page is open.
function healthPageTick() {
  const st = healthPageState;
  if (currentPage !== 'health') {
    clearInterval(st.ticker);
    st.ticker = null;
    return;
  }
  if (document.hidden) return;
  healthPageFoot();
  if (st.data && Date.now() - st.tried >= 10000) loadHealth(true);
}

const healthPageNum = (n) => (n || 0).toLocaleString();

function healthPageAlert(tone, name, title, text) {
  const attrs = { class: 'alert', 'data-tone': tone };
  if (tone === 'danger') attrs.role = 'alert';
  return el('div', attrs, icon(name), el('div', {}, el('b', {}, title), text ? el('p', {}, text) : null));
}

function healthPageKpi(name, label, value, foot, tone) {
  const attrs = { class: 'card kpi' };
  if (tone) attrs['data-tone'] = tone;
  return el('div', attrs, el('div', { class: 'kpi__label' }, icon(name), label),
    el('div', { class: 'kpi__value num' }, value), el('div', { class: 'kpi__foot' }, foot));
}

// healthPageRow is one component: name and a mono meta line (URL, path,
// version), a pulse and state, and details.
function healthPageRow(name, title, meta, state, label, details) {
  const pulse = el('span', { class: 'pulse', 'aria-hidden': 'true' });
  if (state) pulse.dataset.state = state;
  return el('tr', {},
    el('td', { 'data-col': 'name' }, el('div', { class: 'hp-comp' }, el('span', { class: 'hp-comp__icon' }, icon(name)),
      el('div', { class: 'hp-comp__text' }, el('div', { class: 'cell-title' }, title), meta ? el('div', { class: 'hp-comp__meta mono', title: meta }, meta) : null))),
    el('td', { 'data-col': 'state' }, el('span', { class: 'hp-state' }, pulse, label)),
    el('td', { 'data-col': 'details', class: 'muted' }, ...[].concat(details)));
}

function healthPageRender(h) {
  const os = h.opensearch || {};
  const ing = h.ingest || {};
  const received = ing.received || 0;
  const indexed = ing.indexed || 0;
  const failed = ing.failed || 0;
  // Refused for now (OpenSearch full, busy or not answering): the senders
  // send them again, so most are stored later. Not counted as failed.
  const refused = ing.refused_for_now || 0;
  const lastAgo = ing.last_seen ? ago(ing.last_seen) : '';
  const sl = h.syslog || {};
  // Re-render only when something visible changed, so focus and hover survive the refresh.
  const key = JSON.stringify(h) + lastAgo + (sl.last_message ? ago(sl.last_message) : '') + (sl.senders || []).map((x) => ago(x.last_seen)).join();
  if (key === healthPageState.key) { healthPageFoot(); return; }
  healthPageState.key = key;

  const status = os.status || 'unknown';
  const alerts = [];
  // The alert says what it means for you; the OpenSearch row gives the cause.
  const noAnswer = status === 'unreachable' && os.problem === 'timeout';
  if (noAnswer) alerts.push(healthPageAlert('danger', 'circle-alert', osProblem(os.problem)[2], 'Searches and new events may fail until it answers again.'));
  else if (status === 'unreachable') alerts.push(healthPageAlert('danger', 'circle-alert', 'Signalith can’t reach OpenSearch.', 'Searches and new events fail until it is back.'));
  else if (status === 'refused' && os.problem === 'busy') alerts.push(healthPageAlert('warning', 'triangle-alert', osProblem(os.problem)[2], 'Searches and new events may fail until it catches up.'));
  else if (status === 'refused' && os.problem === 'blocked') alerts.push(healthPageAlert('danger', 'circle-alert', osProblem(os.problem)[2], 'New events, findings and detection runs fail until this is fixed; searches still work.'));
  else if (status === 'refused') alerts.push(healthPageAlert('danger', 'circle-alert', osProblem(os.problem)[2], 'Searches and new events fail until this is fixed.'));
  else if (status === 'red') alerts.push(healthPageAlert('danger', 'circle-alert', 'OpenSearch is red.', 'Some data cannot be searched or stored until it recovers.'));
  if (failed) alerts.push(healthPageAlert('warning', 'triangle-alert', `${healthPageNum(failed)} ${failed === 1 ? 'event' : 'events'} could not be stored.`, 'Counted since the server started. OpenSearch refused them for a reason that does not pass, such as a value the index cannot take, so sending them again does not help.'));
  if (sl.dropped) alerts.push(healthPageAlert('warning', 'triangle-alert', `${healthPageNum(sl.dropped)} syslog ${sl.dropped === 1 ? 'message was' : 'messages were'} dropped.`, 'Counted since the server started. They arrived faster than OpenSearch could store them.'));
  if (sl.udp_kernel_dropped) alerts.push(healthPageAlert('warning', 'triangle-alert', `${healthPageNum(sl.udp_kernel_dropped)} syslog UDP ${sl.udp_kernel_dropped === 1 ? 'message was' : 'messages were'} lost before Signalith could read ${sl.udp_kernel_dropped === 1 ? 'it' : 'them'}.`, 'The operating system dropped them because they came faster than the server reads UDP. Send at high rates over TCP or TLS, which slow the sender down instead of losing messages.'));
  // The servers' red problems, as on every page.
  for (const b of h.cluster_banners || []) {
    alerts.push(healthPageAlert('danger', 'circle-alert', b, can('admin')
      ? el('span', {}, 'The ', el('a', { href: '#servers', 'data-page': 'servers' }, 'Servers page'), ' says why and what to do.') : 'An admin needs to look.'));
  }
  // Scheduled snapshots late or failing (admins only get h.backup).
  if (h.backup && h.backup.alert) {
    alerts.push(healthPageAlert('danger', 'circle-alert', 'Backups need attention.', el('span', {}, ...withCode(h.backup.alert))));
  } else if (h.backup && h.backup.warning) {
    alerts.push(healthPageAlert('warning', 'triangle-alert', 'The scheduled snapshot is overdue.', el('span', {}, ...withCode(h.backup.warning))));
  } else if (healthNoBackups(h.backup)) {
    alerts.push(healthPageAlert('warning', 'triangle-alert', 'Nothing is being backed up.', el('span', {},
      'A lost disk would lose every event, finding and setting. Turn on scheduled snapshots in ',
      el('a', { href: '#settings', 'data-page': 'settings' }, 'Settings > Server > Backups'),
      ', and back up each server’s files with ', el('code', {}, 'signalith backup'), '.')));
  }
  for (const w of h.warnings || []) {
    const cut = w.indexOf('. ');
    alerts.push(cut > 0 ? healthPageAlert('warning', 'triangle-alert', w.slice(0, cut + 1), w.slice(cut + 2)) : healthPageAlert('warning', 'triangle-alert', w));
  }
  // Admins can see every security check, good and bad, on the Security page.
  if ((h.warnings || []).length && can('admin')) {
    alerts.push(el('p', { class: 'hp-more' }, el('a', { href: '#security', 'data-page': 'security' }, 'See all security checks', icon('arrow-right', 'icon--xs'))));
  }

  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
  const kpis = el('div', { class: 'kpis hp-kpis' },
    healthPageKpi('inbox', 'Events received', healthPageNum(received), 'By this server since it started'),
    healthPageKpi('database', 'Indexed', healthPageNum(indexed), received ? Math.floor((indexed / received) * 1000) / 10 + '% of received' : 'Stored in OpenSearch'),
    healthPageKpi('circle-x', 'Failed', healthPageNum(failed), failed ? 'Not stored' : refused ? `None lost; ${healthPageNum(refused)} refused for now` : 'None since start', failed ? 'warning' : ''),
    healthPageKpi('clock', 'Last event', lastAgo ? cap(lastAgo) : el('span', { class: 'kpi__none' }, el('span', { 'aria-hidden': 'true' }, '–'), el('span', { class: 'sr-only' }, 'None')), ing.last_seen ? fmtTime(ing.last_seen) : 'No events since start'));

  const osRow = {
    green: ['', 'Healthy', 'Cluster status green.'],
    yellow: ['', 'Healthy', 'Cluster status yellow, which is normal on a single node: replicas have nowhere to go.'],
    red: ['down', 'Red', 'Some primary shards are not assigned.'],
    unreachable: noAnswer ? ['down', osProblem(os.problem)[1], osDetail(os)] : ['down', 'Unreachable', os.error || 'No answer.'],
    // What it means, and for admins what to do, or the error.
    refused: [os.problem === 'busy' ? 'warn' : 'down', osProblem(os.problem)[1], osDetail(os)],
  }[status] || ['down', cap(status), os.error || 'Unexpected cluster status.'];
  // "Receiving" while an event arrived in the last 15 minutes; older is
  // shown as quiet (grey), not as a fault, since some sites are quiet.
  let ingRow;
  const recent = ing.last_seen && Date.now() - new Date(ing.last_seen).getTime() < 15 * 60 * 1000;
  if (failed) ingRow = ['warn', 'Some events failed', `${healthPageNum(failed)} of ${healthPageNum(received)} events since start could not be stored.`];
  else if (recent) ingRow = ['', 'Receiving', `Last event ${lastAgo}.`];
  else if (ing.last_seen) ingRow = ['idle', 'Quiet', `Last event ${lastAgo}.`];
  else ingRow = ['idle', 'Waiting', ['This server has received no events since it started (stored and sample events don’t count here). ', el('a', { href: '#data', 'data-page': 'data', 'data-min-role': 'admin' }, 'Add data')]];
  // Events kept, but adjusted: say so, so it is never silent.
  const adjusted = [];
  if (ing.retimed) adjusted.push(`${healthPageNum(ing.retimed)} ${ing.retimed === 1 ? 'event was' : 'events were'} dated too far back or ahead and filed under the time ${ing.retimed === 1 ? 'it' : 'they'} arrived (search device_time=* to find them).`);
  if (refused) adjusted.push(`OpenSearch refused ${healthPageNum(refused)} ${refused === 1 ? 'event' : 'events'} for now (its disk was full, it was too busy or it did not answer); their senders were told to send them again, and those stored since count as indexed.`);
  if (ing.fields_dropped) adjusted.push(`${healthPageNum(ing.fields_dropped)} ${ing.fields_dropped === 1 ? 'field was' : 'fields were'} not indexed: invalid names, too many fields, or too many new field names in a day (search dropped_fields>0; the values stay in _raw).`);
  if (adjusted.length) ingRow[2] = [].concat(ingRow[2], ' ', adjusted.join(' '));
  // Which hosts and log types send, and which stopped: the Data sources page.
  if (ing.last_seen) ingRow[2] = [].concat(ingRow[2], ' ', el('a', { href: '#sources', 'data-page': 'sources' }, 'See every data source'));

  const table = el('table', { class: 'table hp-table' },
    el('thead', {}, el('tr', {}, el('th', { scope: 'col', 'data-col': 'name' }, 'Component'), el('th', { scope: 'col', 'data-col': 'state' }, 'Status'), el('th', { scope: 'col' }, 'Details'))),
    el('tbody', {},
      healthPageRow('database', 'OpenSearch', os.url || '', osRow[0], osRow[1], osRow[2]),
      healthPageRow('inbox', 'Ingest', 'api/ingest', ingRow[0], ingRow[1], ingRow[2]),
      healthPageRow('server', 'Signalith server', h.version ? 'Version ' + h.version : '', '', 'Running',
        h.config_file ? ['Config file ', el('code', {}, h.config_file)] : can('admin') ? 'No config file.' : ''),
      h.sensors ? healthSensorRow(h.sensors) : null));
  const card = el('div', { class: 'card' },
    el('div', { class: 'card__head' }, el('div', {}, el('h2', { class: 'card__title' }, 'Components'))),
    el('div', { class: 'table-wrap' }, table),
    el('div', { class: 'table-foot' }, el('span', { class: 'live', id: 'health-live' })));
  const box = $('health');
  box.removeAttribute('aria-busy');
  box.replaceChildren(...(alerts.length ? [el('div', { class: 'hp-alerts' }, ...alerts)] : []), kpis, card, ...healthClusterCard(h.cluster), ...healthBackupCard(h.backup), healthSyslogCard(sl));
  healthPageFoot();
}

// healthClusterCard totals what every running server received, with a
// row per server for admins, when two or more share this OpenSearch (a
// load balancer spreads agents and devices over them). A server whose
// version does not report figures says so instead of showing zero.
function healthClusterCard(c) {
  if (!c || !c.totals) return [];
  const t = c.totals;
  if ((t.servers || 0) + (t.no_figures || 0) < 2) return [];
  const last = (x) => x && x.last_at ? ago(x.last_at) : 'none yet';
  const head = el('thead', {}, el('tr', {},
    el('th', { scope: 'col', 'data-col': 'name' }, 'Server'), el('th', { scope: 'col', class: 'num' }, 'Agent batches'),
    el('th', { scope: 'col', class: 'num' }, 'Agent events'), el('th', { scope: 'col', class: 'num' }, 'Syslog messages'),
    el('th', { scope: 'col' }, 'Last agent batch')));
  const rows = (c.servers || []).map((s) => {
    const name = el('td', { 'data-col': 'name' }, el('div', { class: 'cell-title' }, s.name + (s.self ? ' (this server)' : '')),
      el('div', { class: 'muted' }, s.state));
    if (!s.figures) return el('tr', {}, name, el('td', { colspan: '4', class: 'muted' }, 'No figures: this server runs an older version.'));
    return el('tr', {}, name, el('td', { class: 'num' }, healthPageNum(s.ingest.batches)), el('td', { class: 'num' }, healthPageNum(s.ingest.events)),
      el('td', { class: 'num' }, healthPageNum(s.syslog.messages)), el('td', { class: 'muted' }, last(s.ingest)));
  });
  const total = el('tr', { class: 'hp-total' }, el('th', { scope: 'row', 'data-col': 'name' }, 'All servers'),
    el('td', { class: 'num' }, healthPageNum(t.ingest.batches)), el('td', { class: 'num' }, healthPageNum(t.ingest.events)),
    el('td', { class: 'num' }, healthPageNum(t.syslog.messages)), el('td', { class: 'muted' }, last(t.ingest)));
  const n = t.servers || 0;
  const sub = `${n} running ${n === 1 ? 'server' : 'servers'}, each since it last started` +
    (t.no_figures ? `; ${t.no_figures} more on an older version ${t.no_figures === 1 ? 'is' : 'are'} not counted.` : '.');
  return [el('div', { class: 'card hp-cluster' },
    el('div', { class: 'card__head' }, el('div', {}, el('h2', { class: 'card__title' }, 'All servers'), el('p', { class: 'card__sub' }, sub))),
    el('div', { class: 'table-wrap' }, el('table', { class: 'table hp-cluster__table' }, head, el('tbody', {}, ...rows, total))))];
}

// healthNoBackups reports whether nothing is backed up: scheduled
// snapshots are off and this server's files had no signalith backup in
// the last 30 days.
function healthNoBackups(b) {
  if (!b) return false;
  const sn = b.snapshots || { state: 'off' };
  const recent = b.files && b.files.at && Date.now() - Date.parse(b.files.at) < 30 * 864e5;
  return sn.state === 'off' && !recent;
}

// healthBackupCard shows the backups, for admins: OpenSearch's scheduled
// snapshots (last one, next one, how many are kept) and the last
// signalith backup of this server's own files. See docs/backup.md.
function healthBackupCard(b) {
  if (!b) return [];
  const sn = b.snapshots || { state: 'off' };
  const when = (t) => (t ? `${fmtTime(t)} (${ago(t)})` : '');
  const settingsLink = el('a', { href: '#settings', 'data-page': 'settings' }, 'Settings > Server > Backups');
  const STATES = {
    off: ['idle', 'Off', ['OpenSearch takes no snapshots on a schedule. Turn them on in ', settingsLink, '.']],
    ok: ['', 'Healthy', null],
    waiting: ['idle', 'Waiting', null],
    overdue: ['warn', 'Overdue', null],
    late: ['down', 'Late', null],
    problem: ['down', 'Not working', null],
  };
  let [tone, label, offText] = STATES[sn.state] || ['warn', sn.state || 'Unknown', null];
  if (healthNoBackups(b)) tone = 'warn';
  let details;
  if (offText) {
    details = offText;
  } else {
    const parts = [];
    if (sn.problem) parts.push(el('p', {}, ...withCode(sn.problem)));
    const facts = [
      ['Schedule', sn.schedule ? `${sn.schedule}, into the repository ${sn.repository}` : ''],
      ['Last successful', sn.last_success ? when(sn.last_success) : 'None yet'],
      ['Last snapshot', sn.last ? `${when(sn.last.end || sn.last.start)}, ${String(sn.last.state || '').toLowerCase()}` : ''],
      ['Next', sn.next ? when(sn.next).replace(/ \(.*\)$/, '') : (sn.pending ? 'Once the server that runs the background jobs writes the policy, within a minute' : '')],
      ['Kept', `${healthPageNum(sn.kept)} of at most ${healthPageNum(sn.keep)}`],
    ].filter(([, v]) => v);
    parts.push(el('dl', { class: 'hp-backup' }, ...facts.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])));
    details = parts;
  }
  const f = b.files;
  const filesRow = healthPageRow('folder', 'This server’s files', 'signalith backup', f ? '' : 'idle', f ? 'Backed up' : 'Not recorded',
    f ? [`Last backup ${when(f.at)}: `, el('code', {}, f.file), `, ${healthPageNum(f.files)} files.`]
      : ['No backup made with ', el('code', {}, 'signalith backup'), ' on this server since it was recorded. Back up each server’s files too.']);
  const table = el('table', { class: 'table hp-table' },
    el('thead', {}, el('tr', {}, el('th', { scope: 'col', 'data-col': 'name' }, 'Backup'), el('th', { scope: 'col', 'data-col': 'state' }, 'Status'), el('th', { scope: 'col' }, 'Details'))),
    el('tbody', {}, healthPageRow('archive', 'OpenSearch snapshots', sn.policy || '', tone, label, details), filesRow));
  const docs = el('a', { href: 'https://github.com/jrsamsanchez/signalith/blob/' + docsRef + '/docs/backup.md', target: '_blank', rel: 'noopener noreferrer' }, 'How to restore');
  return [el('div', { class: 'card hp-backups' },
    el('div', { class: 'card__head' }, el('div', {}, el('h2', { class: 'card__title' }, 'Backups'),
      el('p', { class: 'card__sub' }, 'Events, findings, cases and shared settings are in OpenSearch’s snapshots; each server’s keys and files in its signalith backup. ', docs, '.'))),
    el('div', { class: 'table-wrap' }, table))];
}

// healthSensorRow is the network sensors' row: how many send, went
// silent or drop packets, and whether any runs on old rules.
function healthSensorRow(c) {
  const bad = c.silent || c.dropping || c.rules_old;
  const text = `${healthPageNum(c.sending)} sending, ${healthPageNum(c.silent)} silent, ${healthPageNum(c.dropping)} dropping packets` +
    (c.rules_old ? `, ${healthPageNum(c.rules_old)} with old rules` : '') + '. ';
  return healthPageRow('activity', 'Network sensors', c.total === 1 ? '1 sensor' : healthPageNum(c.total) + ' sensors', bad ? 'warn' : '',
    bad ? 'Needs a look' : 'Healthy', [text, can('admin') ? el('a', { href: '#sensors', 'data-page': 'sensors' }, 'Settings > Network sensors')
      : el('a', { href: '#endpoints', 'data-page': 'endpoints', 'data-min-role': 'analyst' }, 'Endpoints')]);
}

// healthSyslogCard shows the syslog receiver: its listeners, what it did
// with the messages, and the senders it heard from lately. Host names
// come from the network, so everything is set as text.
function healthSyslogCard(sl) {
  const title = el('h2', { class: 'card__title' }, 'Syslog');
  if (!sl.enabled) {
    return el('div', { class: 'card hp-syslog' },
      el('div', { class: 'card__head' }, el('div', {}, title)),
      el('div', { class: 'empty empty--compact' },
        el('span', { class: 'empty__icon' }, icon('router')),
        el('div', { class: 'empty__title' }, 'Syslog is off'),
        el('p', { class: 'empty__text' }, 'Turn it on to receive logs from firewalls, switches and other devices that can’t run an agent.'),
        el('div', { class: 'empty__actions' }, el('button', { class: 'btn btn--secondary btn--sm', type: 'button', onclick: openSyslogSetup }, 'Set up syslog'))));
  }
  const senders = sl.senders || [];
  const last = sl.last_message ? new Date(sl.last_message) : null;
  const recent = last && Date.now() - last.getTime() < 15 * 60 * 1000;
  // Messages arriving and all turned away is a problem, not a wait.
  const state = recent ? ['', 'Receiving'] : last ? ['idle', 'Quiet'] : sl.rejected ? ['warn', 'Turning away'] : ['idle', 'Waiting'];
  const pulse = el('span', { class: 'pulse', 'aria-hidden': 'true' });
  if (state[0]) pulse.dataset.state = state[0];

  const on = {};
  for (const l of sl.listeners || []) on[l.protocol] = l;
  const listeners = el('ul', { class: 'hp-sl-listeners', role: 'list', 'aria-label': 'Listeners' }, ...['udp', 'tcp', 'tls'].map((p) => {
    const l = on[p];
    const dot = el('span', { class: 'pulse', 'aria-hidden': 'true' });
    if (!l) {
      dot.dataset.state = 'idle';
      return el('li', { class: 'hp-sl-l is-off' }, dot, el('b', {}, syslogProto[p]), el('span', {}, 'Off'));
    }
    const port = String(l.address).split(':').pop();
    return el('li', { class: 'hp-sl-l' }, dot, el('b', {}, syslogProto[p]), el('span', { class: 'mono' }, l.address),
      l.port && String(l.port) !== port ? el('span', { class: 'hp-sl-l__pub' }, 'devices send to ' + l.port) : null);
  }), el('li', { class: 'hp-sl-l hp-sl-allow' }, icon('shield', 'icon--sm'),
    el('span', {}, (sl.allow || []).length ? 'Accepts only ' + sl.allow.join(', ') : 'Accepts private, loopback and link-local addresses only')));

  const stat = (label, n, tone, tip) => {
    const attrs = { class: 'hp-sl-stat' };
    if (tone && n) attrs['data-tone'] = tone;
    if (tip) attrs.title = tip;
    return el('div', attrs, el('dt', {}, label), el('dd', { class: 'num' }, healthPageNum(n)));
  };
  const stats = el('dl', { class: 'hp-sl-stats' },
    stat('Received', sl.received),
    stat('Dropped', sl.dropped, 'warning', 'Lost because OpenSearch could not keep up, or while stopping'),
    stat('Rejected', sl.rejected, 'warning', 'Turned away: senders outside syslog.allow, messages too large, or too many connections'),
    stat('Write failed', sl.write_failed, 'warning', 'OpenSearch refused them for good, or it was down and they could not be spooled'));

  let body;
  const rejected = healthSyslogRejected(sl);
  if (!senders.length && rejected) {
    body = null; // the rejection note says what is wrong
  } else if (!senders.length) {
    body = el('div', { class: 'empty empty--compact hp-sl-empty' },
      el('div', { class: 'empty__title' }, 'No messages yet'),
      el('p', { class: 'empty__text' }, can('admin') ? 'Point a device at this server. Add data shows how, with a test message to try.' : 'An admin can point a device at this server from Add data.'),
      can('admin') ? el('div', { class: 'empty__actions' }, el('button', { class: 'btn btn--secondary btn--sm', type: 'button', onclick: openSyslogSetup }, 'Set up a device')) : null);
  } else {
    const all = healthPageState.syslogAll;
    const shown = all ? senders : senders.slice(0, 10);
    const row = (s) => {
      const seen = new Date(s.last_seen);
      const ip = el('button', { class: 'hp-sl-ip mono', type: 'button', title: 'Search the last hour from ' + s.address, onclick: () => openSearch('dvc=' + quoteValue(s.address), '-1h') }, s.address);
      return el('tr', {},
        el('td', { 'data-col': 'sender' }, el('span', { class: 'hp-sl-sender' }, ip, el('span', { class: 'badge badge--mono' }, syslogProto[s.protocol] || s.protocol))),
        el('td', { 'data-col': 'host' }, s.host ? el('span', { class: 'hp-sl-host', title: s.host }, s.host)
          : el('span', { class: 'subtle' }, el('span', { 'aria-hidden': 'true' }, '–'), el('span', { class: 'sr-only' }, 'None'))),
        el('td', { 'data-col': 'seen', class: 'age', title: timeTitle(seen) }, ago(seen)),
        el('td', { 'data-col': 'count', class: 'num' }, healthPageNum(s.messages), el('span', { class: 'hp-sl-unit' }, s.messages === 1 ? ' message' : ' messages')));
    };
    const table = el('table', { class: 'table hp-sl-table' },
      el('thead', {}, el('tr', {}, el('th', { scope: 'col', 'data-col': 'sender' }, 'Sender'), el('th', { scope: 'col', 'data-col': 'host' }, 'Host name'),
        el('th', { scope: 'col', 'data-col': 'seen' }, 'Last seen'), el('th', { scope: 'col', 'data-col': 'count', class: 'num' }, 'Messages'))),
      el('tbody', {}, ...shown.map(row)));
    const foot = senders.length > 10 ? el('div', { class: 'table-foot' }, el('button', { class: 'link-btn', type: 'button', onclick: () => {
      healthPageState.syslogAll = !all;
      healthPageState.key = '';
      healthPageRender(healthPageState.data);
    } }, all ? 'Show fewer' : `Show all ${senders.length} senders`)) : null;
    body = el('div', {}, el('div', { class: 'table-wrap' }, table), foot);
  }
  return el('div', { class: 'card hp-syslog' },
    el('div', { class: 'card__head' }, el('div', {}, title, el('p', { class: 'card__sub' }, last ? 'Last message ' + ago(last) : `Nothing ${sl.rejected ? 'accepted' : 'received'} since the server started`)),
      el('span', { class: 'hp-state' }, pulse, state[1])),
    el('div', { class: 'hp-sl-top' }, listeners, stats, rejected, healthSyslogSpool(sl)),
    body);
}

// healthSyslogRejected says, in words, why messages were turned away since
// the server started and what to change, or is null when none were.
function healthSyslogRejected(sl) {
  const rb = sl.rejected_by || {};
  if (!sl.rejected) return null;
  const conns = (rb.too_many_connections || 0) + (rb.too_many_from_sender || 0);
  const tcp = (n) => `TCP ${n === 1 ? 'connection' : 'connections'}`;
  // [count, what, more]: one reason reads as a sentence, several as a list with counts.
  const why = [
    rb.not_allowed && [rb.not_allowed, (sl.allow || []).length ? 'from senders that are not allowed' : 'from senders on public addresses (with no Allowed senders listed, only private, loopback and link-local addresses are accepted)', [...(sl.last_not_allowed ? [' (latest ', el('span', { class: 'mono' }, sl.last_not_allowed), ')'] : []),
      '. To accept one, ', ...syslogAllowWhere()]],
    rb.too_large && [rb.too_large, 'over 64 KB, the most a message may be', ['.']],
    rb.bad_framing && [rb.bad_framing, `from ${tcp(rb.bad_framing)} that did not send syslog`, ['.']],
    conns && [conns, `${tcp(conns)} over the connection limit`, ['.']],
    rb.proxy_untrusted && [rb.proxy_untrusted, `${tcp(rb.proxy_untrusted)} with a PROXY header from an untrusted peer`,
      ['. If it is your load balancer, add its address to Trusted reverse proxies on the Settings page, under HTTPS.']],
  ].filter(Boolean);
  const one = why.length === 1;
  const line = ([n, what, more]) => [one ? what.charAt(0).toUpperCase() + what.slice(1) : `${healthPageNum(n)} ${what}`, ...more];
  return el('div', { class: 'alert hp-sl-rejected', 'data-tone': 'warning' }, icon('triangle-alert'), el('div', {},
    el('b', {}, `${healthPageNum(sl.rejected)} ${sl.rejected === 1 ? 'message was' : 'messages were'} turned away since the server started.`),
    one ? el('p', {}, ...line(why[0])) : el('ul', { role: 'list' }, ...why.map((w) => el('li', {}, ...line(w))))));
}
// healthSyslogSpool says what the spool on disk did while OpenSearch
// refused syslog events for now: a warning when it dropped events because
// it was full, or is more than half full, a note while it holds events, and
// null otherwise.
function healthSyslogSpool(sl) {
  const max = sl.spool_max_bytes || 0;
  if (!max || !(sl.spooled || sl.spool_events || sl.spool_dropped)) return null;
  const size = (b) => (b >= 1073741824 ? (b / 1073741824).toFixed(1) + ' GB' : Math.max(b ? 1 : 0, Math.round(b / 1048576)).toLocaleString() + ' MB');
  const events = (n) => `${healthPageNum(n)} ${n === 1 ? 'event' : 'events'}`;
  const pct = Math.round((100 * (sl.spool_bytes || 0)) / max);
  const holds = `The spool holds ${events(sl.spool_events || 0)} (${size(sl.spool_bytes || 0)} of ${size(max)}, ${pct}%).`;
  const counts = `Since the server started, ${events(sl.spooled || 0)} went to the spool and ${events(sl.replayed || 0)} were written from it.`;
  const where = can('admin') ? ['Its size is ', el('button', { type: 'button', class: 'link-btn', onclick: () => openSetting('syslog.spool_mb') }, 'Spool size (MB)'), ' on the Settings page, under Syslog.']
    : ['Its size is Spool size (MB) on the Settings page, under Syslog.'];
  if (sl.spool_dropped || pct > 50) {
    let head = `The syslog spool is ${pct}% full.`;
    if (sl.spool_dropped) head = `${events(sl.spool_dropped)} ${sl.spool_dropped === 1 ? 'was' : 'were'} dropped because the syslog spool was full.`;
    return el('div', { class: 'alert hp-sl-rejected', 'data-tone': 'warning' }, icon('triangle-alert'), el('div', {},
      el('b', {}, head),
      el('p', {}, 'OpenSearch refused syslog events for now, so they wait on this server’s disk until it takes them again; when the spool is full, the oldest are dropped.', ' ', holds, ' ', counts, ' ', ...where)));
  }
  if (!sl.spool_events) return null;
  return el('div', { class: 'alert hp-sl-rejected', 'data-tone': 'info' }, icon('info'), el('div', {},
    el('b', {}, `${events(sl.spool_events)} ${sl.spool_events === 1 ? 'waits' : 'wait'} in the syslog spool.`),
    el('p', {}, 'OpenSearch refused them for now; they are written once it takes them again. ', holds, ' ', counts)));
}

// syslogAllowWhere says where a sender is added to the allowed ones: a
// link to the Settings page for admins, who can open it.
function syslogAllowWhere() {
  const where = ' on the Settings page, under Syslog.';
  if (!can('admin')) return ['ask an admin to add it to ', el('b', {}, 'Allowed senders'), where];
  return ['add it to ', el('button', { type: 'button', class: 'link-btn', onclick: () => openSetting('syslog.allow') }, 'Allowed senders'), where];
}

// healthPageFoot says when the numbers were last read.
function healthPageFoot() {
  const live = $('health-live');
  const st = healthPageState;
  if (!live || !st.at) return;
  const s = Math.max(0, Math.round((Date.now() - st.at) / 1000));
  const when = s < 5 ? 'just now' : s < 60 ? s + 's ago' : ago(st.at);
  const pulse = el('span', { class: 'pulse', 'aria-hidden': 'true' });
  if (st.failed) pulse.dataset.state = 'warn';
  live.replaceChildren(pulse, st.failed ? `Couldn’t refresh, retrying · updated ${when}` : `Live · updated ${when}`);
}

function healthPageSkeleton() {
  const bar = (w) => el('span', { class: 'skeleton', style: 'width:' + w });
  const kpi = () => el('div', { class: 'card kpi' }, bar('56%'), el('span', { class: 'skeleton hp-skel-value' }), bar('70%'));
  const row = () => el('tr', {}, el('td', {}, bar('60%')), el('td', {}, bar('50%')), el('td', {}, bar('80%')));
  const box = $('health');
  healthPageState.key = '';
  box.setAttribute('aria-busy', 'true');
  box.replaceChildren(el('div', { class: 'kpis hp-kpis' }, kpi(), kpi(), kpi(), kpi()),
    el('div', { class: 'card' }, el('div', { class: 'card__head' }, el('div', {}, el('h2', { class: 'card__title' }, 'Components'))),
      el('div', { class: 'table-wrap' }, el('table', { class: 'table hp-table', 'aria-busy': 'true' }, el('tbody', {}, row(), row(), row())))));
}

function healthPageError(e) {
  const box = $('health');
  healthPageState.key = '';
  box.removeAttribute('aria-busy');
  box.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'empty', 'data-tone': 'danger', role: 'alert' },
    el('span', { class: 'empty__icon' }, icon('circle-alert')),
    el('div', { class: 'empty__title' }, 'Couldn’t load health'),
    el('p', { class: 'empty__text' }, e.message || 'The Signalith server did not respond.'),
    el('div', { class: 'empty__actions' }, el('button', { class: 'btn btn--secondary btn--sm', type: 'button', onclick: () => loadHealth() }, icon('refresh-cw'), 'Try again')))));
}

// ---------- startup ----------
(async function init() {
  document.querySelectorAll('.mod-key').forEach((k) => { k.textContent = isMac ? '⌘' : 'Ctrl'; });
  $('run').title = 'Search (Enter; Shift+Enter starts a new line)';
  renderGuide();
  renderEditor();
  try { if (localStorage.getItem('signalith.builder') === 'open') $('builder').open = true; } catch (_) { /* ignore */ }
  // The Try row measures itself, so it refits when Search is shown.
  document.addEventListener('DOMContentLoaded', () => {
    if (typeof pageHooks !== 'undefined') pageHooks.push((name) => { if (name === 'search') fitTryChips(); });
  });
  try {
    const models = await api('api/datamodels');
    $('b-datamodel').append(...models.map((m) => el('option', { value: m.name, title: m.description }, m.name.replace('_', ' '))));
  } catch (_) { /* shown on search */ }
  // The last query is read once api/me has said who is signed in, so a
  // query stored for someone else is gone by then (claimUserStorage).
  const m = await meReady;
  let saved = null, savedTime = null;
  try {
    saved = localStorage.getItem('signalith.query');
    savedTime = localStorage.getItem('signalith.time');
  } catch (_) { /* ignore */ }
  if (savedTime) {
    $('time').value = savedTime;
  } else {
    // Until someone picks a range, the Search page starts with the
    // default time range set on the Settings page.
    const d = m && m.search_default_earliest != null ? (m.search_default_earliest || '0') : '';
    if (d && [...$('time').options].some((o) => o.value === d)) $('time').value = d;
  }
  if ($('time').value !== QUERY_TIME) pickedTime = $('time').value;
  if (saved) setQuery(saved);
  syncTimePicker();
  updateBuilderVisibility();
  loadFields();
  loadAskInfo();
})();

// ---------- app shell: the search line in the top bar ----------
// Enter runs the query on the Search page, as typed there. An empty line
// just opens Search with its query box focused.
$('cmdline').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const box = $('cmdline-q');
  const q = box.value.trim();
  showPage('search');
  if (!q) { queryBox.focus(); return; }
  setQuery(q);
  runSearch();
  box.value = '';
  box.blur();
});
