// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// The learn service's pages: start, verify, leave, setup and the owner
// page. No token is ever written to storage; one-time tokens arrive in the
// URL fragment, which is cleared as soon as it is read.
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const page = document.body.dataset.page;
  const say = (text, kind) => {
    const m = $('msg');
    if (!m) return;
    m.textContent = text;
    m.className = 'msg' + (kind ? ' is-' + kind : '');
  };

  // The fragment holds a one-time token; read it once and clear it.
  const frag = new URLSearchParams(location.hash.slice(1));
  if (location.hash) history.replaceState(null, '', location.pathname);

  let setupSession = '';
  async function call(path, body, extra) {
    const headers = { 'Content-Type': 'application/json' };
    if (setupSession) headers['X-Setup-Session'] = setupSession;
    let r;
    try {
      r = await fetch(path, {
        method: body === undefined ? 'GET' : 'POST',
        headers: Object.assign(headers, extra || {}),
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'same-origin',
        cache: 'no-store',
      });
    } catch (_) {
      throw new Error('The server did not answer. Check your connection and try again in a minute.');
    }
    let j = {};
    try { j = await r.json(); } catch (_) { j = {}; }
    if (!r.ok) throw new Error(j.error || 'The server did not answer. Try again in a minute.');
    return j;
  }

  const busy = async (btn, fn) => {
    if (btn) btn.disabled = true;
    try { await fn(); } catch (e) { say(e.message || String(e), 'bad'); } finally { if (btn) btn.disabled = false; }
  };

  // Proof of work: a second or so of hashing, so a script cannot send
  // floods of sign-ups for free.
  async function solve(challenge, bits) {
    const enc = new TextEncoder();
    for (let i = 0; i < 1 << 26; i += 1) {
      const d = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(challenge + ':' + i)));
      let z = 0;
      for (const b of d) { if (b === 0) { z += 8; continue; } z += Math.clz32(b) - 24; break; }
      if (z >= bits) return String(i);
    }
    throw new Error('Could not finish the check. Reload the page.');
  }

  async function addressForm(path, extra) {
    const f = $('f');
    f.hidden = false;
    f.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const btn = f.querySelector('button');
      busy(btn, async () => {
        const email = $('email').value.trim();
        if (!email || !email.includes('@')) { say('Type your email address.', 'bad'); return; }
        say('Sending…');
        const ch = await call('/v1/challenge');
        const solution = await solve(ch.challenge, ch.bits);
        await call(path, Object.assign({ email, challenge: ch.challenge, solution }, extra ? extra() : {}));
        say('Check your inbox for a link from learn@signalith.io. It works for 30 minutes. If nothing arrives in a few minutes, look in spam. Still nothing after an hour? Try again tomorrow: on a very busy day the server holds some mail back.', 'ok');
      });
    });
  }

  // ---- WebAuthn: JSON options from the server to the browser and back ----
  const b64u = {
    dec: (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)),
    enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  };
  function creationOptions(o) {
    const pk = Object.assign({}, o.publicKey || o);
    pk.challenge = b64u.dec(pk.challenge);
    pk.user = Object.assign({}, pk.user, { id: b64u.dec(pk.user.id) });
    pk.excludeCredentials = (pk.excludeCredentials || []).map((c) => Object.assign({}, c, { id: b64u.dec(c.id) }));
    return { publicKey: pk };
  }
  function requestOptions(o) {
    const pk = Object.assign({}, o.publicKey || o);
    pk.challenge = b64u.dec(pk.challenge);
    pk.allowCredentials = (pk.allowCredentials || []).map((c) => Object.assign({}, c, { id: b64u.dec(c.id) }));
    return { publicKey: pk };
  }
  function credJSON(c) {
    const r = c.response;
    const out = { id: c.id, rawId: b64u.enc(c.rawId), type: c.type, response: { clientDataJSON: b64u.enc(r.clientDataJSON) } };
    if (r.attestationObject) {
      out.response.attestationObject = b64u.enc(r.attestationObject);
      if (r.getTransports) out.response.transports = r.getTransports();
    } else {
      out.response.authenticatorData = b64u.enc(r.authenticatorData);
      out.response.signature = b64u.enc(r.signature);
      if (r.userHandle) out.response.userHandle = b64u.enc(r.userHandle);
    }
    out.clientExtensionResults = c.getClientExtensionResults ? c.getClientExtensionResults() : {};
    return out;
  }
  async function register(beginPath, finishPath, name, beginBody) {
    const b = await call(beginPath, beginBody || {});
    const c = await navigator.credentials.create(creationOptions(b.publicKey));
    await call(finishPath, { token: b.token, name, credential: credJSON(c) });
  }
  async function assertion(purpose) {
    const b = await call('/v1/owner/assert', { purpose });
    const c = await navigator.credentials.get(requestOptions(b.publicKey));
    return { token: b.token, credential: credJSON(c) };
  }

  // ---- age X25519 keys, made in the browser (the server never sees the
  // private half) ----
  const B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  function polymod(v) {
    const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let chk = 1;
    for (const x of v) {
      const top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ x;
      for (let i = 0; i < 5; i += 1) if ((top >>> i) & 1) chk ^= G[i];
    }
    return chk >>> 0;
  }
  const hrpExpand = (h) => [...h].map((c) => c.charCodeAt(0) >> 5).concat([0], [...h].map((c) => c.charCodeAt(0) & 31));
  function toWords(bytes) {
    const out = [];
    let acc = 0; let n = 0;
    for (const b of bytes) { acc = (acc << 8) | b; n += 8; while (n >= 5) { n -= 5; out.push((acc >> n) & 31); } }
    if (n > 0) out.push((acc << (5 - n)) & 31);
    return out;
  }
  function fromWords(words) {
    const out = [];
    let acc = 0; let n = 0;
    for (const w of words) { acc = (acc << 5) | w; n += 5; if (n >= 8) { n -= 8; out.push((acc >> n) & 255); } }
    return new Uint8Array(out);
  }
  function bech32(hrp, bytes) {
    const data = toWords(bytes);
    const mod = polymod(hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0])) ^ 1;
    const chk = []; for (let i = 0; i < 6; i += 1) chk.push((mod >> (5 * (5 - i))) & 31);
    return hrp + '1' + data.concat(chk).map((d) => B32[d]).join('');
  }
  function unbech32(s, hrp) {
    s = s.trim().toLowerCase();
    const at = s.lastIndexOf('1');
    if (s.slice(0, at) !== hrp) throw new Error('That is not a recovery code.');
    const data = [...s.slice(at + 1)].map((c) => B32.indexOf(c));
    if (data.some((d) => d < 0) || polymod(hrpExpand(hrp).concat(data)) !== 1) throw new Error('That recovery code has a typo.');
    return fromWords(data.slice(0, -6));
  }
  const PKCS8 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
  async function newBackupKey() {
    const kp = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const priv = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey)).slice(-32);
    const pub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    return { code: bech32('age-secret-key-', priv).toUpperCase(), recipient: bech32('age', pub) };
  }
  async function recipientOf(code) {
    const priv = unbech32(code, 'age-secret-key-');
    const k = new Uint8Array(PKCS8.length + 32); k.set(PKCS8); k.set(priv, PKCS8.length);
    const key = await crypto.subtle.importKey('pkcs8', k, { name: 'X25519' }, true, ['deriveBits']);
    const jwk = await crypto.subtle.exportKey('jwk', key);
    return bech32('age', b64u.dec(jwk.x));
  }

  // ---- pages ----
  const pages = {
    start() {
      addressForm('/v1/enrol', () => ({ updates: $('updates').checked }));
    },
    async verify() {
      const t = frag.get('t');
      if (!t) { $('who').textContent = 'This link is incomplete. Open the link from the mail again.'; return; }
      try {
        const p = await call('/v1/verify/peek', { t });
        $('who').textContent = 'Confirm ' + p.email + ' to start the course.';
        $('go').hidden = false;
      } catch (e) { $('who').textContent = e.message; return; }
      $('go').addEventListener('click', () => busy($('go'), async () => {
        const v = await call('/v1/verify', { t });
        say('Confirmed. Taking you to the course…', 'ok');
        location.assign(v.next);
      }));
    },
    leave() {
      for (const kind of ['delete', 'never']) {
        const t = frag.get(kind);
        if (!t) continue;
        $('confirm').hidden = false;
        $('what').textContent = kind === 'delete'
          ? 'Delete everything Signalith Fundamentals keeps about your address?'
          : 'Delete your address and never mail it again?';
        $('go').addEventListener('click', () => busy($('go'), async () => {
          await call('/v1/leave', { kind, t });
          $('confirm').hidden = true;
          say(kind === 'delete' ? 'Done: your address is deleted.' : 'Done: your address is deleted and will not be mailed again.', 'ok');
        }));
        return;
      }
      addressForm('/v1/leave/request');
    },
    async setup() {
      try { const i = await call('/v1/setup/info'); $('ci').textContent = i.cloud_init_sha256 || 'unknown'; } catch (_) { /* shown below */ }
      const refresh = async () => {
        const st = await call('/v1/setup/status', {});
        $('st-owner').classList.toggle('is-done', st.owner_address);
        $('st-keys').classList.toggle('is-done', st.passkeys >= 2 && st.hardware_keys >= 1);
        $('keys-n').textContent = `(${st.passkeys} registered, ${st.hardware_keys} of them hardware keys)`;
        $('st-mail').classList.toggle('is-done', st.mail_password);
        $('st-backup').classList.toggle('is-done', st.backup_key);
      };
      $('code-go').addEventListener('click', () => busy($('code-go'), async () => {
        const s = await call('/v1/setup/begin', { code: $('code').value });
        setupSession = s.session;
        $('s-code').hidden = true; $('s-steps').hidden = false;
        say('');
        await refresh();
      }));
      $('restore-go').addEventListener('click', () => busy($('restore-go'), async () => {
        const s = await call('/v1/setup/begin', { code: $('code').value });
        setupSession = s.session;
        const f = $('bk').files[0];
        if (!f) throw new Error('Choose the backup file.');
        const fd = new FormData();
        fd.append('backup', f); fd.append('code', $('rc').value); fd.append('allow_older', $('older').checked ? 'yes' : 'no');
        const r = await fetch('/v1/setup/restore', { method: 'POST', body: fd, headers: { 'X-Setup-Session': setupSession } });
        const j = await r.json().catch(() => ({}));
        $('rc').value = '';
        if (!r.ok) throw new Error(j.error || 'The restore failed.');
        say(j.next, 'ok');
      }));
      $('owner-go').addEventListener('click', () => busy($('owner-go'), async () => { await call('/v1/setup/owner', { email: $('owner').value }); await refresh(); }));
      $('pk-go').addEventListener('click', () => busy($('pk-go'), async () => {
        const name = $('pk-name').value.trim() || 'Passkey';
        await register('/v1/setup/passkey/begin', '/v1/setup/passkey/finish', name);
        $('pk-name').value = '';
        say('Passkey added.', 'ok');
        await refresh();
      }));
      $('mail-go').addEventListener('click', () => busy($('mail-go'), async () => {
        await call('/v1/setup/mail', { password: $('mailpw').value });
        $('mailpw').value = '';
        say('Saved. A test mail is on its way to your address.', 'ok');
        await refresh();
      }));
      let pending = null;
      $('bkey-go').addEventListener('click', () => busy($('bkey-go'), async () => {
        pending = await newBackupKey();
        $('bkey-code').textContent = pending.code;
        $('bkey').hidden = false;
      }));
      $('bkey-save').addEventListener('click', () => busy($('bkey-save'), async () => {
        if (!pending || $('bkey-last').value.trim().toUpperCase() !== pending.code.slice(-6)) throw new Error('Those are not its last 6 characters.');
        await call('/v1/setup/backup-key', { recipient: pending.recipient });
        pending = null; $('bkey-code').textContent = ''; $('bkey').hidden = true;
        await refresh();
      }));
      $('finish').addEventListener('click', () => busy($('finish'), async () => {
        const k = await call('/v1/setup/finish', {});
        $('s-steps').hidden = true; $('s-done').hidden = false;
        $('pk-kid').textContent = k.kid; $('pk-sum').textContent = k.sha256;
        say('');
      }));
    },
    async owner() {
      const act = async (action, extra) => {
        const a = await assertion('action:' + action);
        return call('/v1/owner/action', Object.assign({ action }, a, extra || {}));
      };
      let status = null;
      const show = async () => {
        status = await call('/v1/owner/status', {});
        $('o-in').hidden = true; $('o-main').hidden = false;
        const c = status.counts;
        const rows = [['Verified addresses', c.Verified], ['Want course updates', c.Updates], ['Waiting for confirmation', c.Unverified], ['Mails queued', c.Queued], ['Deleted on request', c.Deleted], ['Never-mail list', c.Suppressed]];
        $('o-counts').replaceChildren(...rows.flatMap(([k, v]) => { const dt = document.createElement('dt'); dt.textContent = k; const dd = document.createElement('dd'); dd.textContent = String(v); return [dt, dd]; }));
        $('o-paused').hidden = !status.paused;
        $('o-paused').textContent = 'New sign-ups are paused: ' + status.paused;
        $('o-install').hidden = !status.offered || status.offered === status.version;
        $('o-install').textContent = 'Install ' + status.offered + ' *';
        $('o-notes').hidden = $('o-install').hidden;
        if (/^v\d+\.\d+\.\d+$/.test(status.offered || '')) $('o-notes').href = 'https://github.com/jrsamsanchez/Signalith/releases/tag/' + status.offered;
        $('o-awaiting').hidden = !status.awaiting;
        $('o-awaiting').textContent = status.awaiting ? `Release ${status.awaiting} is published and waits for your approval on GitHub (the learn-approval job of its "Learn server release" run). Approve it only if you made that release.` : '';
        $('o-keys').replaceChildren(...(status.passkeys || []).map((k) => {
          const li = document.createElement('li');
          li.textContent = k.name + (k.hardware ? ' (hardware key)' : ' (synced passkey)') + ' ';
          const b = document.createElement('button'); b.className = 'btn btn--small btn--ghost'; b.type = 'button'; b.textContent = 'Remove *';
          b.addEventListener('click', () => busy(b, async () => { await act('remove-passkey', { id: k.id }); await show(); say('Removed.', 'ok'); }));
          li.append(b);
          return li;
        }));
        $('o-meta').textContent = `Version ${status.version}. Event log: ${status.events} entries, head ${status.event_head.slice(0, 16)}…` +
          (status.owner_mail_waiting > 0 ? ` ${status.owner_mail_waiting} mail(s) to you could not be sent yet and are retried daily.` : '');
      };
      $('signin').addEventListener('click', () => busy($('signin'), async () => {
        const a = await assertion('signin');
        await call('/v1/owner/signin', a);
        await show();
      }));
      document.querySelectorAll('[data-act]').forEach((b) => b.addEventListener('click', () => busy(b, async () => {
        await act(b.dataset.act);
        say('Done.', 'ok');
        await show();
      })));
      $('o-check').addEventListener('click', () => busy($('o-check'), async () => {
        const r = await recipientOf($('o-code').value);
        $('o-code').value = '';
        if (r !== status.backup_recipient) throw new Error('This recovery code does NOT match the backup key. Make a new backup key now.');
        await act('code-checked');
        say('The recovery code matches the backup key.', 'ok');
      }));
      let pending = null;
      $('o-bkey').addEventListener('click', () => busy($('o-bkey'), async () => {
        pending = await newBackupKey();
        $('o-bkey-code').textContent = pending.code; $('o-bkey-new').hidden = false;
      }));
      $('o-bkey-save').addEventListener('click', () => busy($('o-bkey-save'), async () => {
        if (!pending || $('o-bkey-last').value.trim().toUpperCase() !== pending.code.slice(-6)) throw new Error('Those are not its last 6 characters.');
        await act('backup-key', { recipient: pending.recipient });
        pending = null; $('o-bkey-code').textContent = ''; $('o-bkey-new').hidden = true;
        say('New backup key set, and a backup under it is on its way by mail. Check the new code above, then destroy the old one in both places.', 'ok');
        await show();
      }));
      $('o-pk-add').addEventListener('click', () => busy($('o-pk-add'), async () => {
        const b = await act('add-passkey');
        const c = await navigator.credentials.create(creationOptions(b.publicKey));
        await call('/v1/owner/passkey/finish', { token: b.token, name: $('o-pk-name').value.trim() || 'Passkey', credential: credJSON(c) });
        say('Passkey added.', 'ok');
        await show();
      }));
      $('o-mail').addEventListener('click', () => busy($('o-mail'), async () => {
        await act('mail-password', { password: $('o-mailpw').value });
        $('o-mailpw').value = '';
        say('Replaced. A test mail is on its way.', 'ok');
      }));
      $('signout').addEventListener('click', () => busy($('signout'), async () => { await call('/v1/owner/signout', {}); location.reload(); }));
      try { await show(); } catch (_) { /* not signed in */ }
    },
    'owner-pause'() {
      const t = frag.get('t');
      $('go').addEventListener('click', () => busy($('go'), async () => { await call('/v1/owner/pause-link', { t }); say('Paused. Resume on the owner page with a passkey.', 'ok'); }));
    },
    'owner-here'() {
      const t = frag.get('t');
      $('go').addEventListener('click', () => busy($('go'), async () => { await call('/v1/owner/here', { t }); say('Thanks. Sign-ups stay open.', 'ok'); }));
    },
  };
  if (pages[page]) pages[page]();
})();
