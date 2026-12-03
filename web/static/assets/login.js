// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Sign-in page. Posts the form as JSON and, on success, returns to the page
// the user first asked for.
'use strict';

(function () {
  const $ = (id) => document.getElementById(id);
  const root = document.documentElement;
  const auth = document.querySelector('.auth');
  const form = $('login-form');
  const user = $('username');
  const pass = $('password');
  const remember = $('remember');
  const submit = $('login-submit');
  const submitLabel = $('login-submit-label');
  const reveal = $('reveal');
  const caps = $('caps-hint');
  const forgot = $('forgot');
  const forgotNote = $('forgot-note');
  const params = new URLSearchParams(location.search);
  let lockTimer = null;
  const REFUSED_DISABLED = ['This account is disabled.', 'Ask a Signalith admin to enable it.'];

  // send is fetch with the headers of api() in app.js: it sends back how
  // far the servers had read the shared settings when this browser last
  // saw them, and keeps the newest such token, so behind a load balancer
  // a password just changed is known to the next server too.
  const CONFIG_KEY = 'signalith.config';
  async function send(path, opts) {
    let seen = {};
    try { seen = JSON.parse(sessionStorage.getItem(CONFIG_KEY)) || {}; } catch (_) { /* storage may be blocked */ }
    const headers = new Headers((opts && opts.headers) || {});
    if (seen.id) headers.set('X-Signalith-Config-Min', seen.id + '.' + seen.seq);
    const resp = await fetch(path, { ...(opts || {}), headers });
    const t = resp.headers.get('X-Signalith-Config') || '';
    const i = t.lastIndexOf('.');
    const seq = Number(t.slice(i + 1));
    if (i > 0 && Number.isFinite(seq) && (t.slice(0, i) !== seen.id || seq > seen.seq)) {
      try { sessionStorage.setItem(CONFIG_KEY, JSON.stringify({ id: t.slice(0, i), seq })); } catch (_) { /* storage may be blocked */ }
    }
    return resp;
  }

  // Only a path on this site is allowed as the return address, so a crafted
  // link cannot send someone to another site after signing in. The check
  // compares the resolved origin, because browsers drop tabs and newlines
  // and read \ as /, which turns "/<tab>/evil.example" into another site.
  // Without ?next, a #page the browser kept through the redirect applies.
  // With no page named at all, signing in opens the home page, Dashboards
  // (HOME_PAGE in app.js), rather than whatever page was used last.
  const HOME = '#dashboards';
  function nextPath() {
    const home = new URL('./', location.href).pathname + (location.hash || HOME);
    const next = params.get('next');
    if (!next || !next.startsWith('/')) return home;
    try {
      const u = new URL(next, location.href);
      // The full URL, not the path: "/.//evil.example" resolves to the
      // path "//evil.example", which on its own would leave the site.
      if (u.origin !== location.origin) return home;
      // A server redirect cannot see the #page; the browser kept it here.
      if (!u.hash) u.hash = location.hash || (u.pathname === new URL('./', location.href).pathname ? HOME : '');
      return u.href;
    } catch (_) {
      return home;
    }
  }

  // setView shows one of the messages above the form: error, locked,
  // signedout, or none. invalid is the field the error is about, if any:
  // only a wrong or missing value marks a field, so a refusal for another
  // reason (a disabled account, say) does not look like a wrong password.
  // describedBy adds the id of an error to a field's description while
  // the field is marked invalid, and takes it out again, so a screen
  // reader hears why with the field (UI-ACC-18).
  function describedBy(f, id, on) {
    const ids = (f.getAttribute('aria-describedby') || '').split(' ').filter((x) => x && x !== id);
    if (on) ids.push(id);
    if (ids.length) f.setAttribute('aria-describedby', ids.join(' ')); else f.removeAttribute('aria-describedby');
  }

  function setView(view, invalid) {
    auth.dataset.view = view || '';
    for (const f of [user, pass]) {
      if (f === invalid) f.setAttribute('aria-invalid', 'true');
      else f.removeAttribute('aria-invalid');
      describedBy(f, 'login-error', f === invalid);
    }
  }

  function showError(title, text, invalid) {
    $('login-error-title').textContent = title;
    $('login-error-text').textContent = text || '';
    $('login-error-text').hidden = !text;
    setView('error', invalid);
  }

  function sentence(s) {
    s = String(s || '').trim();
    if (!s) return '';
    s = s.charAt(0).toUpperCase() + s.slice(1);
    return /[.!?]$/.test(s) ? s : s + '.';
  }

  function setBusy(busy) {
    submit.disabled = busy;
    submitLabel.textContent = busy ? 'Signing in…' : 'Sign in';
  }

  // locked pauses the form until the server's Retry-After has passed.
  function locked(message, seconds) {
    $('login-locked-text').textContent = sentence(message) || 'Too many failed sign-ins. Try again later.';
    setView('locked');
    // The button had focus; disabled, it would drop focus to the page, so
    // focus goes to the note that says why (UI-ACC-19).
    const had = document.activeElement === submit;
    submit.disabled = true;
    if (had) $('login-locked').focus();
    clearTimeout(lockTimer);
    const wait = Number(seconds);
    if (wait > 0) {
      lockTimer = setTimeout(() => {
        submit.disabled = false;
        if (auth.dataset.view === 'locked') setView('');
      }, wait * 1000);
    }
  }

  if (params.has('signedout')) setView('signedout');

  // ---- Sign-in notice ----------------------------------------------------
  // The notice an admin set (Settings > Sign-in notice), filled in by the
  // server as plain text. When it asks people to agree, every way of
  // signing in here waits for the tick, and sends it: the server refuses
  // a sign-in without it too.
  const noticeBox = $('notice');
  const agreed = $('notice-agreed');
  const mustAgree = !noticeBox.hidden && !$('notice-agree').hidden;
  const NOTICE_REFUSED = ['Read the notice and tick I agree to sign in.', ''];
  function noticeOK() {
    if (!mustAgree || agreed.checked) return true;
    noticeBox.setAttribute('data-invalid', '');
    agreed.setAttribute('aria-invalid', 'true');
    showError(NOTICE_REFUSED[0], NOTICE_REFUSED[1]);
    agreed.focus();
    return false;
  }
  const noticeAgreed = () => mustAgree && agreed.checked;

  // ---- Single sign-on --------------------------------------------------
  // The button (shown by the server when single sign-on is on) returns to
  // the same page as a password sign-in; the server checks the path again.
  // There is one for OpenID Connect and one for SAML.
  const ssoLinks = [['sso-link', 'api/auth/oidc/start'], ['saml-link', 'api/auth/saml/start']];
  function ssoHrefs() {
    for (const [id, start] of ssoLinks) {
      const link = $(id);
      if (!link) continue;
      const u = new URL(nextPath(), location.href);
      link.href = start + '?next=' + encodeURIComponent(u.pathname + u.search + u.hash) + (noticeAgreed() ? '&agreed=1' : '');
    }
  }
  ssoHrefs();
  for (const [id] of ssoLinks) {
    const link = $(id);
    if (link) link.addEventListener('click', (ev) => { if (!noticeOK()) ev.preventDefault(); });
  }
  agreed.addEventListener('change', () => {
    noticeBox.removeAttribute('data-invalid');
    agreed.removeAttribute('aria-invalid');
    ssoHrefs();
    if (agreed.checked && $('login-error-title').textContent === NOTICE_REFUSED[0]) setView('');
  });
  // A single sign-on that failed comes back here with a code; the reason
  // is in the server log.
  const SSO_REFUSED = {
    off: ['Single sign-on is turned off.', 'Sign in with your Signalith account, or ask a Signalith admin.'],
    provider: ['Signalith can’t reach your identity provider right now.', 'Try again in a minute. If it keeps happening, tell a Signalith admin.'],
    expired: ['That sign-in took too long or started in another browser.', 'Try again.'],
    denied: ['Your identity provider didn’t sign you in.', 'Try again, or ask your identity provider’s admin about your access.'],
    failed: ['Signalith couldn’t confirm your sign-in with your identity provider.', 'Try again. If it keeps happening, tell a Signalith admin: the server log says why.'],
    username: ['Your identity provider didn’t send a username Signalith can use.', 'Ask a Signalith admin to check the username claim or attribute under Settings, Single sign-on.'],
    notice: NOTICE_REFUSED,
    https: ['SAML sign-in needs HTTPS.', 'Open Signalith at its https:// address and try again, or ask a Signalith admin.'],
    replay: ['That sign-in was already used.', 'Start a new sign-in from this page.'],
    mfa: ['Signalith needs you to sign in with two steps at your identity provider.', 'Your identity provider didn’t say you used a second factor. Try again, or ask a Signalith admin.'],
    reauth: ['Sign in again with single sign-on.', 'Your account must now use two steps to sign in at your identity provider, and Signalith did not check them when this session began.'],
    mfa_check: ['Signalith can’t let you in with single sign-on yet.', 'Your account must use two steps to sign in, and Signalith doesn’t yet check that your identity provider asked you for a second factor. Ask a Signalith admin to turn on the two-step sign-in check under Settings, Single sign-on.'],
    domain: ['Your email address isn’t in a domain that can use Signalith.', 'Sign in with your work account, or ask a Signalith admin.'],
    role: ['Your account can’t use Signalith yet.', 'It isn’t in a group that Signalith lets in. Ask a Signalith admin to add you to one.'],
    new: ['You haven’t used Signalith before, and new users aren’t added.', 'Ask a Signalith admin to let you in.'],
    taken: ['Another Signalith user already has your username.', 'Ask a Signalith admin to sort it out.'],
    unconfirmed: ['Signalith couldn’t confirm this is the account your organization set up for you.', 'Ask a Signalith admin to check provisioning under Settings, Single sign-on.'],
    disabled: REFUSED_DISABLED,
    busy: ['Only admins can sign in right now.', 'Signalith can’t reach its storage. Try again later.'],
    store: ['Signalith couldn’t save your sign-in.', 'Try again. If it keeps happening, tell a Signalith admin.'],
  };
  // A session that ended (signed out elsewhere, by an admin or after the
  // idle timeout) comes back here with reason=ended: say so, in words
  // that don't tell which kind of end it was.
  if (params.get('reason') === 'ended') {
    const sub = form.querySelector('.sub');
    if (sub) sub.textContent = 'Your session ended. Sign in again to continue.';
    const clean = new URL(location.href);
    clean.searchParams.delete('reason');
    history.replaceState(null, '', clean.pathname + clean.search + clean.hash);
  }
  const ssoError = params.get('sso_error');
  if (ssoError) {
    const m = SSO_REFUSED[ssoError] || SSO_REFUSED.failed;
    showError(m[0], m[1]);
    // A reload should not show it again.
    const clean = new URL(location.href);
    clean.searchParams.delete('sso_error');
    history.replaceState(null, '', clean.pathname + clean.search + clean.hash);
  }

  reveal.addEventListener('click', () => {
    const show = pass.type === 'password';
    pass.type = show ? 'text' : 'password';
    reveal.setAttribute('aria-pressed', String(show));
    reveal.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    reveal.title = show ? 'Hide password' : 'Show password';
    reveal.querySelector('use').setAttribute('href', show ? '#i-eye-off' : '#i-eye');
    pass.focus();
  });

  forgot.addEventListener('click', () => {
    const open = forgotNote.hidden;
    forgotNote.hidden = !open;
    forgot.setAttribute('aria-expanded', String(open));
  });

  // Caps Lock hint while typing the password.
  const capsCheck = (ev) => {
    if (ev.getModifierState) caps.toggleAttribute('data-on', ev.getModifierState('CapsLock'));
  };
  pass.addEventListener('keydown', capsCheck);
  pass.addEventListener('keyup', capsCheck);
  pass.addEventListener('blur', () => caps.removeAttribute('data-on'));

  // The theme toggle saves the choice under the same key as the app.
  document.querySelectorAll('[data-theme-toggle]').forEach((b) => b.addEventListener('click', () => {
    const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
    root.dataset.theme = dark ? 'light' : 'dark';
    try { localStorage.setItem('signalith.theme', root.dataset.theme); } catch (_) { /* storage may be blocked */ }
  }));

  // Messages for the sign-in refusals the server names with a code.
  const REFUSED = {
    wrong_credentials: ['That username and password don’t match.', 'After 10 failed attempts, sign-in pauses for 15 minutes.'],
    disabled: REFUSED_DISABLED,
    not_in_group: ['Your account can’t use Signalith yet.', 'It isn’t in a directory group that Signalith lets in. Ask a Signalith admin to add you to one.'],
    password_expired: ['Your directory password has expired.', 'Change it the way you usually do, for example by signing in to Windows, then sign in here again.'],
    directory_unavailable: ['Signalith can’t reach your directory right now.', 'Try again in a minute. If it keeps happening, tell a Signalith admin.'],
    demo_password_off: ['Signing in with a password is off on this demo.', 'Use Explore the demo to look around.'],
    notice_not_agreed: NOTICE_REFUSED,
  };

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (submit.disabled) return;
    if (!noticeOK()) return;
    if (!user.value.trim() || !pass.value) {
      const missing = user.value.trim() ? pass : user;
      showError('Enter your username and password.', '', missing);
      missing.focus();
      return;
    }
    setBusy(true);
    let resp;
    try {
      resp = await send('api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: user.value.trim(), password: pass.value, remember: remember.checked, agreed: noticeAgreed() }),
      });
    } catch (_) {
      setBusy(false);
      showError('Could not reach the Signalith server.', 'Check your connection and try again.');
      return;
    }
    const data = await resp.json().catch(() => ({}));
    if (resp.ok) {
      setBusy(false);
      signedIn(data, pass.value);
      return;
    }
    setBusy(false);
    if (data.code === 'mfa_required') {
      // The password was right: the code or passkey is next. The password
      // stays in this page's memory only, to send with it.
      showCode({ username: user.value.trim(), password: pass.value, remember: remember.checked, agreed: noticeAgreed() }, data);
      return;
    }
    if (resp.status === 429) {
      locked(data.error, resp.headers.get('Retry-After'));
      return;
    }
    const wrong = resp.status === 401 || data.code === 'wrong_credentials';
    const known = REFUSED[data.code] || (wrong ? REFUSED.wrong_credentials : null);
    if (known) showError(known[0], known[1], wrong ? pass : null);
    else showError('Sign-in failed.', sentence(data.error) || 'Try again.');
    // Only a wrong password is worth retyping; the other refusals would be
    // refused again (and retries count toward the lockout). Focus stays on
    // the button, which was disabled while signing in.
    if (wrong) pass.select();
    else submit.focus();
  });

  // ---- Public demo ---------------------------------------------------------
  // On a public demo (docs/demo.md) visitors sign in with one click as a
  // read-only viewer, with no password.
  const demoBox = $('demo');
  const demoBtn = $('demo-btn');
  demoBtn.addEventListener('click', async () => {
    if (demoBtn.disabled || !noticeOK()) return;
    demoBtn.disabled = true;
    $('demo-label').textContent = 'Opening the demo…';
    const done = () => { demoBtn.disabled = false; $('demo-label').textContent = 'Explore the demo'; };
    setView('');
    let resp;
    try {
      resp = await send('api/demo', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ agreed: noticeAgreed() }) });
    } catch (_) {
      done();
      showError('Could not reach the Signalith server.', 'Check your connection and try again.');
      return;
    }
    const data = await resp.json().catch(() => ({}));
    done();
    if (resp.ok) { signedIn(data, ''); return; }
    if (resp.status === 429) { locked(data.error, resp.headers.get('Retry-After')); return; }
    showError('The demo could not be opened.', sentence(data.error) || 'Try again.');
  });
  // Visitors need only the button: the admin's password form waits behind
  // a link, and passkeys don't sign in on a demo.
  if (!demoBox.hidden) {
    const adminParts = [...form.querySelectorAll('.field, :scope > .check, #login-submit')];
    adminParts.forEach((el) => el.classList.add('hidden'));
    // "Welcome back" is for the demo's admin; the box below says what the demo is.
    form.querySelector('.sub')?.classList.add('hidden');
    $('demo-admin').addEventListener('click', (ev) => {
      adminParts.forEach((el) => el.classList.remove('hidden'));
      ev.currentTarget.setAttribute('aria-expanded', 'true');
      ev.currentTarget.hidden = true;
      user.focus();
    });
  }

  // ---- Passkeys -----------------------------------------------------------
  // A passkey signs local users in on its own (the server says who may),
  // and is the second step after the password for anyone who added one.
  const PK = window.SignalithPasskey;
  const pkOK = !!(PK && PK.supported());
  const PASSKEY_REFUSED = {
    passkey_wrong: ['That passkey didn’t work.', 'Try again, or sign in with your password.'],
    passkey_expired: ['That took too long.', 'Try the passkey again.'],
    passkey_cloned: ['That passkey was refused.', 'It may have been copied. Sign in another way, then remove it from your account.'],
    passkey_password: ['Enter your password first.', 'Your account signs in with your directory password, then your passkey.'],
    passkey_unavailable: ['Passkeys can’t be used here.', 'Open Signalith by its name over HTTPS, such as https://siem.example.com.'],
    disabled: REFUSED_DISABLED,
  };
  const pkBtn = $('passkey-btn');
  $('passkey-signin').hidden = !pkOK || !demoBox.hidden;
  pkBtn.addEventListener('click', async () => {
    if (pkBtn.disabled || !noticeOK()) return;
    pkBtn.disabled = true;
    $('passkey-label').textContent = 'Waiting for your passkey…';
    const done = () => { pkBtn.disabled = false; $('passkey-label').textContent = 'Sign in with a passkey'; };
    setView('');
    let resp;
    let data;
    try {
      resp = await send('api/login/passkey/options', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        done();
        const m = PASSKEY_REFUSED[data.code];
        showError(m ? m[0] : 'Passkeys can’t be used here.', m ? m[1] : sentence(data.error));
        return;
      }
      let ans;
      try {
        ans = await PK.get(data);
      } catch (e) {
        done();
        const why = PK.problem(e);
        if (why) showError('No passkey was used.', why);
        return;
      }
      $('passkey-label').textContent = 'Signing in…';
      resp = await send('api/login/passkey', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...ans, remember: remember.checked, agreed: noticeAgreed() }) });
      data = await resp.json().catch(() => ({}));
    } catch (_) {
      done();
      showError('Could not reach the Signalith server.', 'Check your connection and try again.');
      return;
    }
    done();
    if (resp.ok) { signedIn(data, ''); return; }
    if (resp.status === 429) { locked(data.error, resp.headers.get('Retry-After')); return; }
    const m = PASSKEY_REFUSED[data.code] || REFUSED[data.code];
    showError(m ? m[0] : 'Sign-in failed.', m ? m[1] : sentence(data.error) || 'Try again.');
  });

  // signedIn goes on after a sign-in the server accepted: to choose a new
  // password or set up two-step sign-in when the server asks, else to the
  // page first asked for. typed is the password just entered.
  function signedIn(me, typed) {
    if (me.must_change_password) { showChange(me, typed); return; }
    if (me.must_setup_mfa) { showSetup(me); return; }
    if (typeof me.recovery_codes_left === 'number') {
      // The app says how many recovery codes are left. The note names
      // the user, since the app reads it before it removes what another
      // user left in this browser.
      try {
        sessionStorage.setItem('signalith.recovery-left', JSON.stringify({ user: me.username || me.user || '', left: me.recovery_codes_left }));
      } catch (_) { /* storage may be blocked */ }
    }
    location.replace(nextPath());
  }

  // showOnly shows one of the page's forms.
  const forms = ['login-form', 'change-form', 'code-form', 'mfa-form', 'codes-form'].map($);
  function showOnly(f) {
    forms.forEach((x) => { x.hidden = x !== f; });
    setView('');
  }

  // ---- Two-step sign-in: the code -----------------------------------------
  const codeForm = $('code-form');
  const code = $('code');
  const codeSubmit = $('code-submit');
  let pending = null; // { username, password, remember } until the code is accepted
  let recoveryMode = false;
  let codeTimer = null;
  let step = { app: true }; // what the second step can be: the server's answer
  let stepOpts = null; // its passkey challenge, when the user has a passkey here

  function codeError(title, text) {
    $('code-error-title').textContent = title;
    $('code-error-text').textContent = text || '';
    $('code-error-text').hidden = !text;
    $('code-error').hidden = false;
    code.setAttribute('aria-invalid', 'true');
    describedBy(code, 'code-error', true);
  }

  function setRecoveryMode(on) {
    recoveryMode = on;
    code.value = '';
    code.dataset.kind = on ? 'recovery' : 'app';
    code.maxLength = on ? 11 : 6;
    code.inputMode = on ? 'text' : 'numeric';
    code.autocomplete = on ? 'off' : 'one-time-code';
    code.placeholder = on ? 'xxxxx-xxxxx' : '123456';
    $('code-label').textContent = on ? 'Recovery code' : 'Code';
    $('code-hint').textContent = on ? 'Each recovery code works once.' : 'The code changes every 30 seconds.';
    $('code-sub').textContent = codeSub(on);
    $('code-recovery').textContent = on ? 'Use a code from the app instead' : 'Use a recovery code instead';
    // Without an app, a recovery code is the only code there is.
    $('code-recovery').hidden = on && !step.app;
    $('code-entry').hidden = !on && !step.app;
    $('code-or').hidden = !step.app && !on;
    $('code-error').hidden = true;
    code.removeAttribute('aria-invalid');
    describedBy(code, 'code-error', false);
    if (!$('code-entry').hidden) code.focus();
  }

  function codeSub(recovery) {
    if (stepOpts && step.app) return 'Use your passkey, or enter the 6-digit code from your authenticator app.';
    if (stepOpts) return recovery ? 'Use your passkey, or one of the recovery codes you saved.' : 'Use your passkey to finish signing in.';
    if (!step.app) return sentence(step.error) || 'Enter one of the recovery codes you saved when you set up two-step sign-in.';
    return recovery ? 'Enter one of the recovery codes you saved when you set up two-step sign-in.' : 'Enter the 6-digit code from your authenticator app.';
  }

  function showCode(p, answer) {
    pending = p;
    step = { app: answer.app !== false, error: answer.error };
    stepOpts = pkOK && answer.passkey ? answer.passkey : null;
    showOnly(codeForm);
    $('code-passkey').hidden = !stepOpts;
    $('code-mark').setAttribute('href', stepOpts ? '#i-fingerprint' : '#i-smartphone');
    $('code-lost').textContent = stepOpts ? 'Lost your passkey?' : 'Lost your phone?';
    // No app and no passkey here: only a recovery code is left.
    setRecoveryMode(!step.app && !stepOpts);
    document.title = 'Two-step sign-in · Signalith';
    if (stepOpts) {
      $('code-passkey-btn').focus();
      // Straight away, while the click on Sign in still counts; the
      // button is there when the browser wants a click of its own.
      usePasskeyStep(true);
    }
  }

  let stepBusy = false;
  async function usePasskeyStep(auto) {
    if (!stepOpts || !pending || stepBusy) return;
    stepBusy = true;
    const btn = $('code-passkey-btn');
    btn.disabled = true;
    $('code-passkey-label').textContent = 'Waiting for your passkey…';
    const done = () => { stepBusy = false; btn.disabled = false; $('code-passkey-label').textContent = 'Use your passkey'; };
    let ans;
    try {
      ans = await PK.get(stepOpts);
    } catch (e) {
      done();
      const why = PK.problem(e);
      if (why && !auto) codeError('No passkey was used.', why);
      return;
    }
    $('code-passkey-label').textContent = 'Signing in…';
    let resp;
    try {
      resp = await send('api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...pending, passkey: ans }) });
    } catch (_) {
      done();
      codeError('Could not reach the Signalith server.', 'Check your connection and try again.');
      return;
    }
    const data = await resp.json().catch(() => ({}));
    done();
    if (resp.ok) {
      const typed = pending.password;
      pending = null;
      signedIn(data, typed);
      return;
    }
    if (resp.status === 429) { codeError('Sign-in is paused.', sentence(data.error) || 'Too many tries. Try again later.'); return; }
    if (data.code === 'wrong_credentials') {
      backToSignIn();
      showError('That username and password don’t match.', 'Sign in again.', pass);
      return;
    }
    if (data.code === 'passkey_expired') {
      // A new challenge comes with the password alone.
      try {
        const again = await send('api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(pending) });
        const a = await again.json().catch(() => ({}));
        if (a.passkey) stepOpts = a.passkey;
      } catch (_) { /* the message below says to try again */ }
    }
    const m = PASSKEY_REFUSED[data.code];
    codeError(m ? m[0] : 'Sign-in failed.', m ? m[1] : sentence(data.error) || 'Try again.');
  }
  $('code-passkey-btn').addEventListener('click', () => usePasskeyStep(false));

  function backToSignIn() {
    pending = null;
    stepOpts = null;
    clearTimeout(codeTimer);
    codeSubmit.disabled = false;
    code.value = '';
    pass.value = '';
    showOnly(form);
    document.title = 'Sign in · Signalith';
    pass.focus();
  }

  $('code-recovery').addEventListener('click', () => setRecoveryMode(!recoveryMode));
  $('code-lost').addEventListener('click', () => {
    const note = $('code-lost-note');
    note.hidden = !note.hidden;
    $('code-lost').setAttribute('aria-expanded', String(!note.hidden));
  });
  $('code-back').addEventListener('click', backToSignIn);
  code.addEventListener('input', () => {
    code.removeAttribute('aria-invalid');
    if (recoveryMode) return;
    // Digits only; six of them are sent at once, as most apps expect.
    const digits = code.value.replace(/\D/g, '').slice(0, 6);
    if (digits !== code.value) code.value = digits;
    if (digits.length === 6 && !codeSubmit.disabled) codeForm.requestSubmit();
  });

  codeForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (codeSubmit.disabled || !pending) return;
    const value = code.value.trim();
    if ($('code-entry').hidden) { usePasskeyStep(false); return; }
    if (!value) { codeError(recoveryMode ? 'Enter a recovery code.' : 'Enter the 6-digit code.'); code.focus(); return; }
    if (!recoveryMode && !/^\d{6}$/.test(value)) { codeError('Enter all 6 digits.'); code.focus(); return; }
    codeSubmit.disabled = true;
    $('code-submit-label').textContent = 'Checking…';
    let resp;
    try {
      resp = await send('api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...pending, code: value }),
      });
    } catch (_) {
      resp = null;
    }
    $('code-submit-label').textContent = 'Verify';
    if (!resp) { codeSubmit.disabled = false; codeError('Could not reach the Signalith server.', 'Check your connection and try again.'); return; }
    const data = await resp.json().catch(() => ({}));
    if (resp.ok) {
      const typed = pending.password;
      pending = null;
      signedIn(data, typed);
      codeSubmit.disabled = false;
      return;
    }
    if (resp.status === 429) {
      codeError('Sign-in is paused.', sentence(data.error) || 'Too many wrong codes. Try again later.');
      const wait = Number(resp.headers.get('Retry-After'));
      clearTimeout(codeTimer);
      if (wait > 0) codeTimer = setTimeout(() => { codeSubmit.disabled = false; }, wait * 1000);
      return;
    }
    codeSubmit.disabled = false;
    if (data.code === 'mfa_wrong') {
      codeError(recoveryMode ? 'That recovery code isn’t right, or was used already.' : 'That code isn’t right.',
        recoveryMode ? 'Check it against the codes you saved.' : 'Wait for the next code in your app, then enter it. Wrong codes count toward the sign-in pause.');
      code.select();
      return;
    }
    if (data.code === 'wrong_credentials') {
      // The password changed meanwhile.
      backToSignIn();
      showError('That username and password don’t match.', 'Sign in again.', pass);
      return;
    }
    codeError('Sign-in failed.', sentence(data.error) || 'Try again.');
  });

  // ---- Two-step sign-in: setting it up ------------------------------------
  // A user it is required of sets it up right after signing in; the server
  // refuses everything else until then.
  const mfaForm = $('mfa-form');
  const mfaCode = $('mfa-code');
  const mfaSubmit = $('mfa-submit');
  let setupKey = '';

  // mfaError shows a problem; with onCode it is about the code typed,
  // which is then marked invalid and described by it.
  function mfaError(title, text, onCode) {
    $('mfa-error-title').textContent = title;
    $('mfa-error-text').textContent = text || '';
    $('mfa-error-text').hidden = !text;
    $('mfa-error').hidden = false;
    if (onCode) mfaCode.setAttribute('aria-invalid', 'true'); else mfaCode.removeAttribute('aria-invalid');
    describedBy(mfaCode, 'mfa-error', !!onCode);
  }

  async function loadSetup() {
    $('mfa-qr').hidden = true;
    $('mfa-qr-wait').hidden = false;
    $('mfa-qr-wait').textContent = 'Making a QR code…';
    let resp;
    try {
      resp = await send('api/me/mfa/setup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    } catch (_) {
      resp = null;
    }
    const data = resp ? await resp.json().catch(() => ({})) : {};
    if (!resp || !resp.ok) {
      $('mfa-qr-wait').textContent = 'No QR code';
      if (resp && resp.status === 401) { backToSignIn(); showError('Your session ended.', 'Sign in again.'); return; }
      if (resp && resp.status === 403 && data.code === 'recheck_required') {
        // The sign-in is too old to set it up from: sign in again.
        try { await send('api/logout', { method: 'POST' }); } catch (_) { /* it ends anyway */ }
        backToSignIn();
        showError('Sign in again to set up two-step sign-in.', 'Setting it up needs a sign-in from the last few minutes.');
        return;
      }
      mfaError('Two-step sign-in could not be set up.', sentence(data.error) || 'Reload the page and try again.');
      return;
    }
    setupKey = data.secret;
    $('mfa-key').textContent = data.secret;
    $('mfa-qr').src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(data.qr_svg);
    $('mfa-qr').hidden = false;
    $('mfa-qr-wait').hidden = true;
  }

  // A passkey instead of the app: the browser makes one, and the first
  // turns two-step sign-in on, with recovery codes as for the app.
  $('mfa-passkey-btn').addEventListener('click', async () => {
    const btn = $('mfa-passkey-btn');
    if (btn.disabled) return;
    btn.disabled = true;
    $('mfa-passkey-label').textContent = 'Waiting for your passkey…';
    const done = () => { btn.disabled = false; $('mfa-passkey-label').textContent = 'Use a passkey instead'; };
    $('mfa-error').hidden = true;
    try {
      let resp = await send('api/me/passkeys/options', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      let data = await resp.json().catch(() => ({}));
      if (resp.status === 403 && data.code === 'recheck_required') {
        try { await send('api/logout', { method: 'POST' }); } catch (_) { /* it ends anyway */ }
        done();
        backToSignIn();
        showError('Sign in again to set up two-step sign-in.', 'Setting it up needs a sign-in from the last few minutes.');
        return;
      }
      if (!resp.ok) { done(); mfaError('A passkey can’t be added here.', sentence(data.error)); return; }
      let ans;
      try {
        ans = await PK.create(data);
      } catch (e) {
        done();
        const why = PK.problem(e, true);
        if (why) mfaError('No passkey was made.', why);
        return;
      }
      resp = await send('api/me/passkeys', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...ans, name: PK.guessName() }) });
      data = await resp.json().catch(() => ({}));
      done();
      if (!resp.ok) { mfaError('The passkey was not added.', sentence(data.error)); return; }
      if (data.recovery_codes) { showCodes(data.recovery_codes); return; }
      location.replace(nextPath());
    } catch (_) {
      done();
      mfaError('Could not reach the Signalith server.', 'Check your connection and try again.');
    }
  });

  function showSetup(me) {
    $('mfa-passkey').hidden = !pkOK;
    const who = me && (me.name || me.username);
    $('mfa-sub').textContent = (who ? who + ', your' : 'Your') + ' Signalith admin asks for a code from an authenticator app each time you sign in. It takes a minute.';
    $('mfa-error').hidden = true;
    mfaCode.value = '';
    showOnly(mfaForm);
    document.title = 'Set up two-step sign-in · Signalith';
    loadSetup();
    mfaCode.focus();
  }

  $('mfa-key-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(setupKey.replace(/\s/g, '')); $('mfa-key-copy').title = 'Copied'; } catch (_) { /* select it by hand */ }
  });
  mfaCode.addEventListener('input', () => {
    const digits = mfaCode.value.replace(/\D/g, '').slice(0, 6);
    if (digits !== mfaCode.value) mfaCode.value = digits;
  });

  mfaForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (mfaSubmit.disabled) return;
    if (!/^\d{6}$/.test(mfaCode.value)) { mfaError('Enter the 6-digit code the app shows.', '', true); mfaCode.focus(); return; }
    mfaSubmit.disabled = true;
    $('mfa-submit-label').textContent = 'Checking…';
    let resp;
    try {
      resp = await send('api/me/mfa/confirm', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: mfaCode.value }) });
    } catch (_) {
      resp = null;
    }
    mfaSubmit.disabled = false;
    $('mfa-submit-label').textContent = 'Turn on two-step sign-in';
    if (!resp) { mfaError('Could not reach the Signalith server.', 'Check your connection and try again.'); return; }
    const data = await resp.json().catch(() => ({}));
    if (resp.ok) { showCodes(data.recovery_codes || []); return; }
    if (data.code === 'mfa_no_setup') {
      mfaError('That QR code expired.', 'Scan the new one, then enter the code it shows.');
      mfaCode.value = '';
      loadSetup();
      return;
    }
    if (data.code === 'mfa_wrong') {
      mfaError('That code isn’t right.', 'Check the app shows Signalith, then enter the code it shows now.', true);
      mfaCode.select();
      return;
    }
    mfaError('Two-step sign-in was not turned on.', sentence(data.error));
  });

  $('mfa-signout').addEventListener('click', async () => {
    try { await send('api/logout', { method: 'POST' }); } catch (_) { /* signing out locally is enough */ }
    backToSignIn();
    setView('signedout');
  });

  // ---- Recovery codes, shown once -----------------------------------------
  const codesForm = $('codes-form');
  let codes = [];
  function showCodes(list) {
    codes = list;
    $('codes-list').replaceChildren(...list.map((c) => {
      const li = document.createElement('li');
      li.textContent = c;
      return li;
    }));
    $('codes-saved').checked = false;
    $('codes-submit').disabled = true;
    showOnly(codesForm);
    document.title = 'Save your recovery codes · Signalith';
    $('codes-copy').focus();
  }
  const codesText = () => 'Signalith recovery codes for ' + location.host + '\nEach code signs you in once.\n\n' + codes.join('\n') + '\n';
  $('codes-copy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(codesText());
      $('codes-copy').querySelector('span').textContent = 'Copied';
    } catch (_) { /* select them by hand */ }
  });
  $('codes-download').addEventListener('click', () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([codesText()], { type: 'text/plain' }));
    a.download = 'signalith-recovery-codes.txt';
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  $('codes-saved').addEventListener('change', () => { $('codes-submit').disabled = !$('codes-saved').checked; });
  codesForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    if (!$('codes-saved').checked) return;
    codes = [];
    location.replace(nextPath());
  });

  // ---- Choose a new password -------------------------------------------
  // After signing in with a temporary password the only way on is to
  // choose a new one. The server refuses everything else until then.
  const change = $('change-form');
  const cCurrent = $('change-current');
  const cNew = $('change-new');
  const cAgain = $('change-again');
  const cSubmit = $('change-submit');
  const cLabel = $('change-submit-label');
  let temporary = '';
  let tooShort = false;

  function changeError(title, text, input) {
    $('change-error-title').textContent = title;
    $('change-error-text').textContent = text || '';
    $('change-error-text').hidden = !text;
    $('change-error').hidden = false;
    [cCurrent, cNew, cAgain].forEach((el) => { el.removeAttribute('aria-invalid'); describedBy(el, 'change-error', false); });
    if (input) {
      input.setAttribute('aria-invalid', 'true');
      describedBy(input, 'change-error', true);
      input.focus();
      input.select();
    }
  }

  function showChange(me, typed) {
    temporary = typed || '';
    // A password set before 15 characters were asked for, on an account
    // with no second step, is replaced like a temporary one.
    tooShort = !!(me && me.password_too_short);
    const who = me && (me.name || me.username);
    // The built-in admin's first password is one Signalith made.
    const made = me && me.source === 'builtin' ? 'the first password Signalith made' : 'a temporary password';
    $('change-sub').textContent = tooShort
      ? (who ? who + ', your' : 'Your') + ' password is shorter than 15 characters; choose a longer one to continue.'
      : (who ? who + ', you' : 'You') + ' signed in with ' + made + '. Choose your own to continue.';
    $('change-current-label').textContent = tooShort ? 'Current password' : 'Temporary password';
    $('change-current-field').hidden = !!temporary;
    $('change-error').hidden = true;
    showOnly(change);
    document.title = 'Choose a new password · Signalith';
    // A reload then still asks for the new password (UI-ACC-06).
    try {
      const u = new URL(location.href);
      if (u.searchParams.get('change') !== '1') { u.searchParams.set('change', '1'); history.replaceState(null, '', u.pathname + u.search + u.hash); }
    } catch (_) { /* the form still works */ }
    (temporary ? cNew : cCurrent).focus();
  }

  function showSignIn() {
    showOnly(form);
    temporary = '';
    [cCurrent, cNew, cAgain].forEach((el) => { el.value = ''; });
    pass.value = '';
    document.title = 'Sign in · Signalith';
    setView('signedout');
    user.focus();
  }

  change.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (cSubmit.disabled) return;
    const current = temporary || cCurrent.value;
    const kind = tooShort ? 'current' : 'temporary';
    if (!current) { changeError('Enter your ' + kind + ' password.', '', cCurrent); return; }
    if ([...cNew.value].length < 15) { changeError('Use at least 15 characters.', '', cNew); return; }
    if (cNew.value !== cAgain.value) { changeError('The two new passwords don’t match.', 'Type the same password in both boxes.', cAgain); return; }
    if (cNew.value === current) { changeError('Choose a password that is different from the ' + kind + ' one.', '', cNew); return; }
    cSubmit.disabled = true;
    cLabel.textContent = 'Saving…';
    let resp;
    try {
      resp = await send('api/me/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_password: current, new_password: cNew.value }),
      });
    } catch (_) {
      resp = null;
    }
    cSubmit.disabled = false;
    cLabel.textContent = 'Save and continue';
    if (!resp) { changeError('Could not reach the Signalith server.', 'Check your connection and try again.'); return; }
    const data = await resp.json().catch(() => ({}));
    if (resp.ok) {
      if (data.must_setup_mfa) { showSetup(data); return; }
      location.replace(nextPath());
      return;
    }
    if (resp.status === 401) { showSignIn(); showError('Your session ended.', tooShort ? 'Sign in again.' : 'Sign in again with your temporary password.'); return; }
    if (resp.status === 429) { changeError('Too many tries.', sentence(data.error)); return; }
    if (data.field === 'current_password') {
      // The typed temporary password was replaced in the meantime: ask for it.
      temporary = '';
      $('change-current-field').hidden = false;
      if (tooShort) changeError('Your current password is not right.', '', cCurrent);
      else changeError('Your temporary password is not right.', 'An admin may have reset it again. Ask them for the newest one.', cCurrent);
      return;
    }
    changeError(sentence(data.error) || 'Your password could not be changed.', '', data.field === 'new_password' ? cNew : null);
  });

  $('change-signout').addEventListener('click', async () => {
    try { await send('api/logout', { method: 'POST' }); } catch (_) { /* signing out locally is enough */ }
    showSignIn();
  });

  // A session that still needs a new password is sent here from the app
  // with ?change=1. Asking api/me without a session would log a 401.
  if (params.has('change')) send('api/me', { headers: { Accept: 'application/json' } })
    .then((r) => (r.ok ? r.json() : null))
    .then((me) => { if (me && me.must_change_password && change.hidden) showChange(me, ''); })
    .catch(() => { /* not signed in */ });
  // One that must set up two-step sign-in first comes with ?mfa=setup.
  if (params.get('mfa') === 'setup') send('api/me', { headers: { Accept: 'application/json' } })
    .then((r) => (r.ok ? r.json() : null))
    .then((me) => { if (me && me.must_setup_mfa && !me.must_change_password && mfaForm.hidden) showSetup(me); })
    .catch(() => { /* not signed in */ });

  if (!demoBox.hidden) demoBtn.focus();
  else (user.value ? pass : user).focus();
}());
