// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Signalith Fundamentals course pages: lab checklists, answer checks, the
// knowledge check, progress and the table of contents. Progress is kept only
// in this browser (localStorage); nothing is sent anywhere. No dependencies.
'use strict';

// Wrapped so its names never clash with site.js, which shares the page.
(() => {
  const KEY = 'signalith.learn.v1';
  function load() {
    try { return JSON.parse(localStorage.getItem(KEY)) || {}; } catch (_) { return {}; }
  }
  function save(s) {
    try { localStorage.setItem(KEY, JSON.stringify(s)); } catch (_) { /* storage may be blocked */ }
  }
  const state = load();
  const mod = document.body.dataset.module;
  if (mod && !state[mod]) state[mod] = {};
  const ms = mod ? state[mod] : null;

  // Answers are never in the page: each check holds SHA-256 hashes of the
  // accepted answers, salted with the question's id. These checks are for the
  // learner; only the practical final counts toward the badge.
  const norm = (v) => String(v).trim().toLowerCase()
    .replace(/^["'`]+|["'`]+$/g, '').replace(/\s+/g, ' ')
    .replace(/^[a-z0-9-]+\\(?=\S)/, '');
  async function digest(qid, v) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`signalith-fundamentals:${qid}:${v}`));
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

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
  function paintProgress() {
    if (!ms) return;
    const { done, total } = steps();
    ms.done = total > 0 && done === total;
    save(state);
    const bar = document.querySelector('[data-progress] i');
    const txt = document.querySelector('[data-progress-text]');
    if (bar) bar.style.width = `${total ? Math.round((done / total) * 100) : 0}%`;
    if (txt) txt.textContent = ms.done ? 'Module complete' : `${done} of ${total} steps done`;
  }

  tasks.forEach((t) => {
    t.checked = Boolean(ms.tasks && ms.tasks[t.id]);
    t.addEventListener('change', () => {
      ms.tasks = ms.tasks || {};
      ms.tasks[t.id] = t.checked;
      paintProgress();
    });
  });

  // Lab answer checks. data-hash holds the accepted answers' hashes, comma-separated.
  answers.forEach((box) => {
    const input = box.querySelector('input');
    const btn = box.querySelector('button');
    const out = box.querySelector('.verdict');
    const accept = box.dataset.hash.split(',');
    const id = box.dataset.answer;
    const check = async () => {
      const v = norm(input.value);
      if (!v) { out.textContent = ''; out.className = 'verdict'; return; }
      const ok = accept.includes(await digest(id, v));
      out.textContent = ok ? 'Correct.' : 'Not quite. Go back to the evidence and look again.';
      out.className = `verdict ${ok ? 'is-right' : 'is-wrong'}`;
      ms.ans = ms.ans || {};
      if (ok) ms.ans[id] = true;
      paintProgress();
    };
    btn.addEventListener('click', check);
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); check(); } });
    if (ms.ans && ms.ans[id]) { out.textContent = 'Answered correctly earlier.'; out.className = 'verdict is-right'; }
  });

  // Knowledge check -----------------------------------------------------------------
  if (quiz) {
    const qs = [...quiz.querySelectorAll('.q')];
    const score = quiz.querySelector('[data-score]');
    quiz.querySelector('[data-check]').addEventListener('click', async () => {
      const unanswered = qs.filter((q) => !q.querySelector('input:checked')).length;
      if (unanswered) { score.textContent = `Answer every question first (${unanswered} left).`; return; }
      let right = 0;
      for (const q of qs) {
        const picked = q.querySelector('input:checked');
        const ok = (await digest(q.dataset.q, picked.value)) === q.dataset.key;
        q.classList.add('is-answered');
        q.querySelectorAll('label').forEach((l) => l.classList.remove('is-right', 'is-wrong'));
        picked.closest('label').classList.add(ok ? 'is-right' : 'is-wrong');
        q.querySelector('.q__why').hidden = !ok;
        if (ok) right += 1;
      }
      const pass = right === qs.length;
      score.textContent = pass
        ? `${right} of ${qs.length}. All correct: this check is passed.`
        : `${right} of ${qs.length}. You need all ${qs.length}. Wrong answers are marked, not explained: reread the lesson and try again.`;
      if (pass) ms.quiz = true;
      paintProgress();
    });
    quiz.querySelector('[data-reset]').addEventListener('click', () => {
      qs.forEach((q) => {
        q.classList.remove('is-answered');
        q.querySelectorAll('input').forEach((i) => { i.checked = false; });
        q.querySelectorAll('label').forEach((l) => l.classList.remove('is-right', 'is-wrong'));
        q.querySelector('.q__why').hidden = true;
      });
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
      el.innerHTML = '<svg class="icon" aria-hidden="true"><use href="#i-check"/></svg>Done';
    }
  });

  paintProgress();
})();
