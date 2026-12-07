// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Signalith Fundamentals course pages: lab checklists, answer checks, the
// knowledge check, progress and the table of contents. Progress is kept only
// in this browser (localStorage); nothing is sent anywhere. No dependencies.
//
// These checks are for the learner. Each lab answer is stored as SHA-256
// hashes of the accepted answers, salted with the question's id; that hides
// the answer from a glance, not from someone who wants to cheat themselves.
// Only the practical final, graded by a service, will count toward a badge.
'use strict';

// Wrapped so its names never clash with site.js, which shares the page.
(() => {
  const KEY = 'signalith.learn.v1';
  const plain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
  const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

  // Stored progress is checked before use: the docs share this origin and its
  // storage, so anything could be there. Only plain objects of booleans count.
  function clean(raw) {
    const out = Object.create(null);
    if (!plain(raw)) return out;
    for (const m of Object.keys(raw)) {
      if (!/^m[1-6]$/.test(m) || !plain(raw[m])) continue;
      const src = raw[m];
      const ms = Object.create(null);
      for (const part of ['tasks', 'ans']) {
        if (!plain(src[part])) continue;
        ms[part] = Object.create(null);
        for (const k of Object.keys(src[part])) {
          if (/^m[1-6]-[ta]\d{1,2}$/.test(k) && src[part][k] === true) ms[part][k] = true;
        }
      }
      if (src.quiz === true) ms.quiz = true;
      if (src.done === true) ms.done = true;
      out[m] = ms;
    }
    return out;
  }
  function load() {
    try { return clean(JSON.parse(localStorage.getItem(KEY))); } catch (_) { return clean(null); }
  }
  function save(s) {
    try { localStorage.setItem(KEY, JSON.stringify(s)); } catch (_) { /* storage may be blocked */ }
  }
  const state = load();
  const mod = document.body.dataset.module;
  // A module's entry is written only once the learner does something in it.
  const ms = mod ? (state[mod] || Object.create(null)) : null;
  function commit() {
    if (!ms) return;
    state[mod] = ms;
    save(state);
  }

  // Answers are compared in a canonical form, so the forms people really type
  // are accepted: "16 failures", CORP\dan.sato, dan.sato@corp.example,
  // ws-fin-07.corp.example, curly quotes from a phone keyboard, a trailing dot.
  // data-kind on each answer picks the rules; the build hashes the same form.
  function base(v) {
    return String(v).normalize('NFKC').trim()
      .replace(/^[\s"'`‘’“”]+|[\s"'`‘’“”]+$/g, '')
      .replace(/[.,;:!?)]+$/, '')
      .replace(/\s+/g, ' ')
      .toLowerCase();
  }
  const dropField = (v) => v.replace(/^[a-z_.]+\s*=\s*/, '').replace(/^["']|["']$/g, '');
  const norm = {
    text: (v) => dropField(base(v)),
    number: (v) => {
      const m = base(v).replace(/(\d),(?=\d{3}\b)/g, '$1').match(/-?\d+(\.\d+)?/);
      return m ? m[0] : '';
    },
    account: (v) => dropField(base(v)).replace(/^[a-z0-9.-]+\\/, '').replace(/@[a-z0-9.-]+$/, ''),
    host: (v) => {
      const s = dropField(base(v)).replace(/^\\\\/, '').replace(/^[a-z]+:\/\//, '');
      return /^\d+\.\d+\.\d+\.\d+$/.test(s) ? s : s.split('.')[0];
    },
    domain: (v) => dropField(base(v)).replace(/^[a-z]+:\/\//, '').replace(/\/.*$/, '').replace(/\.+$/, ''),
    ip: (v) => dropField(base(v)).replace(/^[a-z]+:\/\//, '').replace(/:\d+$/, ''),
    technique: (v) => {
      const m = base(v).match(/t\d{4}(\.\d{3})?/);
      return m ? m[0] : '';
    },
    path: (v) => dropField(base(v)).replace(/\//g, '\\').replace(/\\+$/, ''),
    file: (v) => dropField(base(v)).replace(/\//g, '\\').replace(/\\+$/, '').split('\\').pop(),
    word: (v) => {
      const b = base(v);
      const m = b.match(/[a-z0-9.]*_[a-z0-9_.]*/);
      return m ? m[0] : dropField(b).split(' ')[0];
    },
  };

  let subtle = null;
  try { subtle = window.crypto && window.crypto.subtle; } catch (_) { subtle = null; }
  async function digest(qid, v) {
    const buf = await subtle.digest('SHA-256', new TextEncoder().encode(`signalith-fundamentals:${qid}:${v}`));
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  // The explanations name the right answers, so the page holds them sealed
  // with a stream only the right answers rebuild (learnlib.seal).
  async function unseal(seed, b64) {
    const data = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    const out = new Uint8Array(data.length);
    const enc = new TextEncoder().encode(seed);
    for (let i = 0; i * 32 < data.length; i += 1) {
      const block = new Uint8Array(enc.length + 4);
      block.set(enc);
      new DataView(block.buffer).setUint32(enc.length, i);
      const ks = new Uint8Array(await subtle.digest('SHA-256', block));
      for (let j = 0; j < 32 && i * 32 + j < data.length; j += 1) out[i * 32 + j] = data[i * 32 + j] ^ ks[j];
    }
    return JSON.parse(new TextDecoder().decode(out));
  }
  const NO_CHECK = 'This browser cannot check answers on this page (it needs HTTPS and a current browser). The lessons and labs still work.';

  // Progress: lab tasks + answer checks + passing the knowledge check -------------
  const tasks = [...document.querySelectorAll('.task input[type="checkbox"]')];
  const answers = [...document.querySelectorAll('[data-answer]')];
  const quiz = document.querySelector('[data-quiz]');
  function steps() {
    const total = tasks.length + answers.length + (quiz ? 1 : 0);
    let done = tasks.filter((t) => t.checked).length;
    done += answers.filter((a) => ms.ans && ms.ans[a.dataset.answer]).length;
    if (quiz && ms.quiz) done += 1;
    return { done, total };
  }
  function paintProgress(write) {
    if (!ms) return;
    const { done, total } = steps();
    ms.done = total > 0 && done === total;
    if (write) commit();
    const box = document.querySelector('[data-progress]');
    const bar = document.querySelector('[data-progress] i');
    const txt = document.querySelector('[data-progress-text]');
    const pct = total ? Math.round((done / total) * 100) : 0;
    if (box) box.setAttribute('aria-valuenow', String(pct));
    if (bar) bar.style.width = `${pct}%`;
    if (txt) txt.textContent = ms.done ? 'Module complete' : `${done} of ${total} steps done`;
  }

  tasks.forEach((t) => {
    t.checked = Boolean(ms && ms.tasks && ms.tasks[t.id]);
    t.addEventListener('change', () => {
      ms.tasks = ms.tasks || Object.create(null);
      if (t.checked) ms.tasks[t.id] = true; else delete ms.tasks[t.id];
      paintProgress(true);
    });
  });

  // Lab answer checks. data-hash holds the accepted answers' hashes, comma-separated.
  answers.forEach((box) => {
    const input = box.querySelector('input');
    const btn = box.querySelector('button');
    const out = box.querySelector('.verdict');
    const accept = box.dataset.hash.split(',');
    const id = box.dataset.answer;
    const kind = own(norm, box.dataset.kind || '') ? box.dataset.kind : 'text';
    const earlier = () => Boolean(ms.ans && ms.ans[id]);
    const say = (text, cls) => { out.textContent = text; out.className = `verdict${cls ? ` ${cls}` : ''}`; };
    const hintAt = box.closest('[data-hint]');
    const hint = (hintAt && hintAt.dataset.hint) || 'Go back to the evidence and look again.';
    const check = async () => {
      if (kind === 'number' && input.value.trim() && !/[0-9\uFF10-\uFF19]/.test(input.value)) { say('Type the number in digits, such as 12.', 'is-wrong'); return; }
      const v = norm[kind](input.value);
      if (!v) { say('', ''); return; }
      if (!subtle) { say(NO_CHECK, 'is-wrong'); return; }
      let ok = false;
      try { ok = accept.includes(await digest(id, v)); } catch (_) { say(NO_CHECK, 'is-wrong'); return; }
      if (ok) {
        say('Correct.', 'is-right');
        ms.ans = ms.ans || Object.create(null);
        ms.ans[id] = true;
        paintProgress(true);
      } else if (earlier()) {
        say('Not that one, though you answered this correctly before. The step stays done.', 'is-wrong');
      } else {
        say(`Not quite. ${hint}`, 'is-wrong');
      }
    };
    btn.addEventListener('click', check);
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); check(); } });
    if (earlier()) say('Answered correctly earlier.', 'is-right');
  });

  // Knowledge check: a failed attempt says only "not yet", never how many or
  // which answers were wrong, the options are shuffled on every load and
  // after every failed attempt, and Check rests for a minute after a fail.
  // That makes changing one answer at a time a slow way to pass. It is a
  // self-check all the same: one key over all the answers is in the page,
  // and a script could try every combination.
  // A pass marks every answer and shows why it is right.
  if (quiz) {
    const qs = [...quiz.querySelectorAll('.q')];
    const score = quiz.querySelector('[data-score]');
    const checkBtn = quiz.querySelector('[data-check]');
    const REST = 60;
    const shuffle = () => {
      qs.forEach((q) => {
        const box = q.querySelector('.q__opts');
        const labels = [...box.children];
        for (let i = labels.length - 1; i > 0; i -= 1) {
          const j = Math.floor(Math.random() * (i + 1));
          [labels[i], labels[j]] = [labels[j], labels[i]];
        }
        labels.forEach((l) => box.appendChild(l));
      });
    };
    shuffle();
    const rest = () => {
      let left = REST;
      checkBtn.disabled = true;
      const base = checkBtn.textContent;
      const tick = () => {
        if (left <= 0) { checkBtn.disabled = false; checkBtn.textContent = base; return; }
        checkBtn.textContent = `Check again in ${left}s`;
        left -= 1;
        setTimeout(tick, 1000);
      };
      tick();
    };
    const clear = () => {
      qs.forEach((q) => {
        q.classList.remove('is-answered');
        q.querySelectorAll('label').forEach((l) => l.classList.remove('is-right'));
        q.querySelectorAll('.q__mark').forEach((m) => m.remove());
        q.querySelector('.q__why').hidden = true;
      });
    };
    const markPassed = () => {
      qs.forEach((q) => {
        const picked = q.querySelector('input:checked');
        q.classList.add('is-answered');
        if (picked) {
          const label = picked.closest('label');
          label.classList.add('is-right');
          const mark = document.createElement('span');
          mark.className = 'q__mark';
          mark.textContent = 'Correct';
          label.appendChild(mark);
        }
        q.querySelector('.q__why').hidden = false;
      });
    };
    checkBtn.addEventListener('click', async () => {
      clear();
      const unanswered = qs.filter((q) => !q.querySelector('input:checked')).length;
      if (unanswered) { score.textContent = `Answer every question first (${unanswered} left).`; return; }
      if (!subtle) { score.textContent = NO_CHECK; return; }
      const mid = quiz.dataset.quiz;
      const picks = qs.map((q) => q.querySelector('input:checked').value).join('');
      let passed = false;
      let whys = null;
      try {
        passed = (await digest(`${mid}-quiz`, picks)) === quiz.dataset.key;
        if (passed) whys = await unseal(`signalith-fundamentals-why:${mid}:${picks}`, quiz.dataset.why);
      } catch (_) { score.textContent = NO_CHECK; return; }
      if (passed) {
        qs.forEach((q, i) => { q.querySelector('.q__why').innerHTML = whys[i]; });
        markPassed();
        score.textContent = `All ${qs.length} correct: this check is passed. Read why each answer is right below it.`;
        ms.quiz = true;
        paintProgress(true);
      } else {
        score.textContent = `Not yet: you need all ${qs.length} right. This check does not say how many or which were wrong. The options have been reshuffled; go back to the lessons, then try again in a minute.`;
        shuffle();
        rest();
      }
    });
    quiz.querySelector('[data-reset]').addEventListener('click', () => {
      clear();
      qs.forEach((q) => q.querySelectorAll('input').forEach((i) => { i.checked = false; }));
      score.textContent = '';
    });
  }

  // Table of contents: mark the section on screen ---------------------------------
  const tocLinks = [...document.querySelectorAll('.toc:not(.toc--phone) a[href^="#"]')];
  if ('IntersectionObserver' in window && tocLinks.length) {
    const secs = tocLinks.map((a) => document.getElementById(a.getAttribute('href').slice(1))).filter(Boolean);
    const seen = new Set();
    const io = new IntersectionObserver((entries) => {
      entries.forEach((e) => { if (e.isIntersecting) seen.add(e.target); else seen.delete(e.target); });
      let on = null;
      secs.forEach((s) => { if (seen.has(s)) on = s; });
      if (!on) return;
      tocLinks.forEach((a) => { if (a.getAttribute('href') === `#${on.id}`) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current'); });
    }, { rootMargin: '-30% 0px -60% 0px' });
    secs.forEach((s) => io.observe(s));
  }
  document.querySelectorAll('.toc--phone a').forEach((a) => a.addEventListener('click', () => { a.closest('details').open = false; }));

  // Course outline: show which modules are done in this browser ------------------
  document.querySelectorAll('[data-mod-status]').forEach((el) => {
    const s = state[el.dataset.modStatus];
    if (s && s.done) {
      el.className = 'pill pill--done';
      el.textContent = 'Done';
    }
  });

  // Landing page: forget this browser's progress.
  const reset = document.querySelector('[data-reset-progress]');
  if (reset) {
    const note = document.querySelector('[data-reset-note]');
    reset.addEventListener('click', () => {
      try { localStorage.removeItem(KEY); } catch (_) { /* storage may be blocked */ }
      Object.keys(state).forEach((k) => { delete state[k]; });
      document.querySelectorAll('[data-mod-status]').forEach((el) => { el.className = 'pill pill--open'; el.textContent = 'Available'; });
      if (note) note.textContent = 'Your progress in this browser is cleared.';
    });
  }

  paintProgress(false);
})();
