// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// The learn service's pages: start, verify, leave, the final exam, setup
// and the owner page. No token is ever written to storage; one-time tokens arrive in the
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

  async function addressForm(path, extra, field) {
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
        await call(path, Object.assign({ [field || 'email']: email, challenge: ch.challenge, solution }, extra ? extra() : {}));
        say('Check your inbox for a link from learn@signalith.io. It works for 30 minutes. If nothing arrives in a few minutes, look in spam. Asking again within the hour sends nothing: an address gets one such mail an hour and three mails a day. Still nothing after an hour? Try again tomorrow: on a very busy day the server holds some mail back.', 'ok');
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

  // ---- the final exam (design section 5). The session and the attempt
  // are held only in this page's memory. ----
  const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; };
  const hint = { account: 'An account name', host: 'A host name', ip: 'An IP address', domain: 'A domain name', time: 'A UTC time to the minute, YYYY-MM-DD HH:MM', technique: 'An ATT&CK technique id, such as T1110', count: 'A whole number', choice: 'One of the choices' };
  function commands(file) {
    const jsonl = file.replace(/\.gz$/, '');
    const sh = 'gunzip -k ' + file + '\n(\numask 077\ntrap \'rm -f auth.txt\' EXIT\n' +
      'printf \'Authorization: Bearer %s\\n\' "$(head -n1)" > auth.txt\n' +
      'curl -fsS --cacert ~/Downloads/signalith-ca.crt -H @auth.txt \\\n' +
      '  -H "X-Signalith-Tag: custom.final-exam" \\\n' +
      '  --data-binary @' + jsonl + ' https://localhost:7779/api/ingest\n)';
    const ps = '& {\n$i = [IO.File]::OpenRead("$PWD\\' + file + '")\n$o = [IO.File]::Create("$PWD\\' + jsonl + '")\n' +
      'try { (New-Object IO.Compression.GZipStream($i, [IO.Compression.CompressionMode]::Decompress)).CopyTo($o) }\n' +
      'finally { $o.Close(); $i.Close() }\n' +
      '$t = Read-Host -AsSecureString "Token"\n' +
      '$b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($t)\n' +
      'try {\n[IO.File]::WriteAllText("$PWD\\auth.txt", "Authorization: Bearer " +\n' +
      '  [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) + "`n")\n' +
      '[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b)\n' +
      'curl.exe -fsS --ssl-no-revoke --cacert "$env:USERPROFILE\\Downloads\\signalith-ca.crt" -H "@auth.txt" `\n' +
      '  -H "X-Signalith-Tag: custom.final-exam" `\n' +
      '  --data-binary "@' + jsonl + '" https://localhost:7779/api/ingest\n' +
      '} finally { Remove-Item auth.txt -ErrorAction SilentlyContinue }\n}';
    return { sh, ps };
  }
  const fmtLeft = (s) => { s = Math.max(0, s); const h = Math.floor(s / 3600); const m = Math.floor((s % 3600) / 60); const x = s % 60; return h + ':' + String(m).padStart(2, '0') + ':' + String(x).padStart(2, '0'); };
  const utc = (t) => new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';

  async function finalPage() {
    let session = '';
    let att = null;
    let skew = 0;
    let timer = 0;
    let dirty = false;
    window.addEventListener('beforeunload', (ev) => { if (dirty) { ev.preventDefault(); ev.returnValue = ''; } });
    const show = (id, on) => { $(id).hidden = !on; };
    const result = (text, kind) => { show('f-result', true); $('f-result-text').textContent = text; $('f-result-text').className = 'result' + (kind ? ' is-' + kind : ''); };
    const badgeView = () => {
      show('f-attempt', false); show('f-ready', false);
      if (att.badge_issued) {
        if (att.reissue && att.badge_open) { show('f-again', true); return; }
        result(att.reissue
          ? 'You passed, and your badge was mailed. Badges are not being sent right now; to have it mailed again, come back later with a new link from this page.'
          : 'You passed, and your badge was mailed to your address.', 'ok');
        return;
      }
      if (att.badge_open) { show('f-badge', true); return; }
      result('You passed. Badges are not being issued right now; your pass is kept. Come back later with a new link from this page to get your badge.', 'ok');
    };
    const tick = () => {
      if (!att) return;
      const now = Math.floor(Date.now() / 1000) + skew;
      const left = att.deadline - now;
      $('f-clock').textContent = att.status === 'loaded'
        ? 'Time left: ' + fmtLeft(left) + ' (until ' + utc(att.deadline) + ')'
        : 'Clock not started. Load the file and press "I’ve loaded it" by ' + utc(att.deadline) + '.';
      $('f-clock').classList.toggle('is-bad', att.status === 'loaded' && left < 900);
      if (left <= 0) { clearInterval(timer); $('f-clock').textContent = 'Time is up.'; }
    };
    const render = (a) => {
      att = a;
      skew = a.now - Math.floor(Date.now() / 1000);
      show('f-intro', false); show('f-ready', false); show('f', false);
      if (a.status === 'passed') { badgeView(); return; }
      show('f-attempt', true);
      if (!/^final-[0-9a-f]{8}\.jsonl\.gz$/.test(a.file || '')) throw new Error('The server sent an unexpected file name. Reload the page.');
      const c = commands(a.file);
      $('f-cmd-sh').textContent = c.sh; $('f-cmd-ps').textContent = c.ps;
      $('f-dl').textContent = 'Download ' + a.file;
      $('f-dl').disabled = a.downloads_left <= 0;
      $('f-dl-left').textContent = a.downloads_left + ' download(s) left.';
      $('f-loaded').hidden = a.status === 'loaded';
      $('f-restart').disabled = !a.restart_available;
      const rows = (tbl, list, keys) => $(tbl).tBodies[0].replaceChildren(...list.map((x) => { const tr = el('tr'); keys.forEach((k) => tr.append(el('td', x[k] || ''))); return tr; }));
      rows('f-assets', a.briefing.assets, ['name', 'kind', 'owner', 'priority']);
      rows('f-intel', a.briefing.intel, ['kind', 'value', 'note']);
      $('f-rules').replaceChildren(...(a.briefing.rules || []).map((r) => el('li', r)));
      $('f-qs').replaceChildren(...a.questions.map((q, i) => {
        const box = el('div', undefined, 'q');
        const id = 'q-' + i;
        const lab = el('label', (i + 1) + '. ' + q.text); lab.htmlFor = id;
        let input;
        if (q.choices && q.choices.length) {
          input = el('select');
          input.append(el('option', 'Choose…'));
          input.options[0].value = '';
          q.choices.forEach((ch) => { const o = el('option', ch); o.value = ch; input.append(o); });
        } else {
          input = el('input');
          input.maxLength = 200; input.autocomplete = 'off'; input.spellcheck = false;
        }
        input.id = id; input.dataset.q = q.id;
        input.addEventListener('input', () => { dirty = true; });
        const h = el('p', hint[q.kind] || '', 'small'); h.id = id + '-hint';
        input.setAttribute('aria-describedby', h.id);
        box.append(lab, input, h);
        return box;
      }));
      clearInterval(timer); timer = setInterval(tick, 1000); tick();
    };
    const body = (extra) => Object.assign({ session, attempt: att ? att.attempt : '' }, extra || {});

    const t = frag.get('t');
    if (!t) {
      addressForm('/v1/final/request', null, 'address');
      return;
    }
    try {
      session = (await call('/v1/final/session', { token: t })).session;
    } catch (e) {
      say(e.message + ' Ask for a new link below.', 'bad');
      addressForm('/v1/final/request', null, 'address');
      return;
    }
    show('f-ready', true);
    $('f-start').addEventListener('click', () => busy($('f-start'), async () => { render(await call('/v1/final/start', { session })); say(''); }));
    $('f-dl').addEventListener('click', () => busy($('f-dl'), async () => {
      let r;
      try {
        r = await fetch('/v1/final/file', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body()), credentials: 'same-origin', cache: 'no-store' });
      } catch (_) { throw new Error('The server did not answer. Check your connection and try again.'); }
      if (!r.ok) { const j = await r.json().catch(() => ({})); throw new Error(j.error || 'The download failed.'); }
      const url = URL.createObjectURL(await r.blob());
      const a = el('a'); a.href = url; a.download = att.file; document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      att.downloads_left -= 1;
      $('f-dl-left').textContent = att.downloads_left + ' download(s) left.';
      if (att.downloads_left <= 0) $('f-dl').disabled = true;
      say('Saved as ' + att.file + '. Now load it with the commands below.', 'ok');
    }));
    $('f-loaded').addEventListener('click', () => busy($('f-loaded'), async () => {
      const a = await call('/v1/final/loaded', body());
      att.status = a.status; att.deadline = a.deadline; att.loaded_at = a.loaded_at;
      $('f-loaded').hidden = true; tick();
      say('Your 4 hours have started. Good luck.', 'ok');
    }));
    $('f-restart').addEventListener('click', () => busy($('f-restart'), async () => {
      if (!confirm('Drop this scenario and start a new one? This works once per attempt and cannot be undone.')) return;
      dirty = false;
      render(await call('/v1/final/restart', body()));
      say('A new scenario is ready. Download its file: the old one does not count.', 'ok');
    }));
    $('f-q').addEventListener('submit', (ev) => {
      ev.preventDefault();
      busy($('f-submit'), async () => {
        const answers = {};
        let empty = 0;
        document.querySelectorAll('#f-qs [data-q]').forEach((i) => { const v = i.value.trim(); if (v) answers[i.dataset.q] = v; else empty += 1; });
        const more = empty ? ' ' + empty + ' question(s) have no answer.' : '';
        if (!confirm('Submit your answers? You can submit only once.' + more)) return;
        const r = await call('/v1/final/submit', body({ answers }));
        dirty = false; clearInterval(timer);
        show('f-attempt', false);
        if (r.result === 'pass') { att.status = 'passed'; say(''); result('You passed the Signalith Fundamentals final.', 'ok'); badgeView(); return; }
        if (r.result === 'expired') { result('Time ran out before the answers arrived, so this attempt did not count as a pass. You can try a new scenario after the wait shown when you start again.', 'bad'); return; }
        result('Not a pass this time. A new attempt, with a new scenario, opens 24 hours from now (72 hours after a second fail, then 7 days). Ask for a new link on this page then.', 'bad');
      });
    });
    $('f-issue').addEventListener('click', () => busy($('f-issue'), async () => {
      const name = $('f-name').value.trim();
      if (!name) throw new Error('Type your name.');
      if (!confirm('Your badge will say: ' + name + '\n\nA pass gets one badge. Mail it?')) return;
      await call('/v1/badge/issue', body({ name }));
      show('f-badge', false);
      result('Your badge is on its way to your address, as a link and as the attached file badge.jws. We do not keep the name, so keep that mail.', 'ok');
    }));
    $('f-reissue').addEventListener('click', () => busy($('f-reissue'), async () => {
      const name = $('f-again-name').value.trim();
      if (!name) throw new Error('Type your name as it is on the badge.');
      await call('/v1/badge/reissue', body({ name }));
      show('f-again', false);
      result('Your badge is on its way to your address again, as a link and as the attached file badge.jws.', 'ok');
    }));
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
    final() { return finalPage(); },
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
      // actionPurpose binds the passkey check to what the action acts on
      // (which badge, which recipient), as the server checks it.
      const actionPurpose = async (action, extra) => {
        const text = ['earlier_badges', 'hash', 'id', 'password', 'recipient']
          .filter((k) => extra && extra[k] !== undefined && extra[k] !== null)
          .map((k) => `${k}=${String(extra[k])}\n`).join('');
        if (!text) return 'action:' + action;
        const sum = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
        return 'action:' + action + ':' + Array.from(sum.slice(0, 16), (x) => x.toString(16).padStart(2, '0')).join('');
      };
      const act = async (action, extra) => {
        const a = await assertion(await actionPurpose(action, extra));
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
        $('o-check-updates').hidden = !$('o-install').hidden;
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
        const f = status.final || {};
        const onOff = (v) => (v ? 'on' : 'off');
        const frows = [['Final exam', onOff(f.final_on)], ['Badges', onOff(f.badge_on)], ['Attempts started, last day', f.started], ['Passed, last day', f.passed], ['Failed, last day', f.failed], ['Ran out of time, last day', f.expired], ['Badges issued, last day', f.badges], ['Open attempts', f.open_attempts], ['Passes, all time', f.passed_total], ['Badges issued, all time', f.badges_total], ['Badges revoked', f.revoked_total], ['Issued list complete', f.list_complete ? 'yes' : 'no: unknown badges show as "could not check"']];
        $('o-final').replaceChildren(...frows.flatMap(([k, v]) => { const dt = document.createElement('dt'); dt.textContent = k; const dd = document.createElement('dd'); dd.textContent = String(v === undefined ? '' : v); return [dt, dd]; }));
        const bk = status.badge_key;
        $('o-badge-key').textContent = bk ? `kid ${bk.kid}\nx ${bk.x}\nnot_before ${bk.not_before}\nSHA-256 ${bk.sha256}` : 'No badge key yet: it is made when you start issuing badges.';
        $('o-meta').textContent = `Version ${status.version}. Event log: ${status.events} entries, head ${status.event_head.slice(0, 16)}…` +
          (status.owner_mail_waiting > 0 ? ` ${status.owner_mail_waiting} mail(s) to you could not be sent yet and are retried daily.` : '');
      };
      $('signin').addEventListener('click', () => busy($('signin'), async () => {
        const a = await assertion('signin');
        await call('/v1/owner/signin', a);
        await show();
      }));
      document.querySelectorAll('[data-act]').forEach((b) => b.addEventListener('click', () => busy(b, async () => {
        await act(b.dataset.act, b.dataset.act === 'badge-on' ? { earlier_badges: $('o-earlier-badges').checked } : undefined);
        say(b.dataset.act === 'check-updates' ? 'The server is looking for a newer release. Reload this page in a minute: an Install button appears if there is one.' : 'Done.', 'ok');
        await show();
      })));
      $('o-revoke').addEventListener('click', () => busy($('o-revoke'), async () => {
        const hash = $('o-revoke-hash').value.trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error('A badge hash is 64 hex characters.');
        if (!confirm('Revoke badge ' + hash + '? Its verify page will say Revoked from now on. This cannot be undone here.')) return;
        await act('revoke-badge', { hash });
        $('o-revoke-hash').value = '';
        say('Revoked.', 'ok');
        await show();
      }));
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
