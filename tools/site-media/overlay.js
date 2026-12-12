// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Cursor, click ripple, caption and title card drawn over the app for
// recordings. Colours and font come from CSS variables set by overlayStyle().
const OVERLAY = `
(() => {
  if (window.__tour) return;
  const css = \`
  #tour-cursor{position:fixed;inset:auto;margin:0;padding:0;border:0;background:none;overflow:visible;left:0;top:0;width:22px;height:22px;z-index:2147483647;pointer-events:none;transform:translate(-100px,-100px);transition:none;filter:drop-shadow(0 2px 3px rgba(0,0,0,.55))}
  #tour-ripple{position:fixed;inset:auto;padding:0;background:none;overflow:visible;width:34px;height:34px;margin:-17px 0 0 -17px;border-radius:50%;border:2px solid var(--tour-acc,#8b8cf8);z-index:2147483646;pointer-events:none;opacity:0}
  #tour-ripple.on{animation:tr .45s ease-out}
  @keyframes tr{0%{opacity:.9;transform:scale(.4)}100%{opacity:0;transform:scale(1.4)}}
  #tour-cap{position:fixed;inset:auto;margin:0;left:var(--tour-cap-left,236px);bottom:22px;transform:translateY(12px);max-width:800px;z-index:2147483645;pointer-events:none;opacity:0;transition:opacity .35s ease,transform .35s ease;
    background:var(--tour-bg,rgba(13,15,28,.92));backdrop-filter:blur(8px);border:1px solid var(--tour-line,rgba(139,140,248,.35));border-radius:14px;padding:14px 22px 15px;box-shadow:0 12px 40px rgba(0,0,0,.45);
    font-family:var(--tour-font,Inter,system-ui,sans-serif);color:#eef0ff;text-align:left}
  #tour-cap.on{opacity:1;transform:translateY(0)}
  #tour-cap .k{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--tour-acc2,#a5a6ff);font-weight:600;margin-bottom:4px}
  #tour-cap .t{font-size:18px;line-height:1.4;font-weight:500}
  #tour-card{position:fixed;inset:0;z-index:2147483640;display:flex;align-items:center;justify-content:center;flex-direction:column;gap:18px;
    background:var(--tour-card-bg,radial-gradient(ellipse at 50% 40%,#1d1f4a 0%,#090b16 65%));font-family:var(--tour-font,Inter,system-ui,sans-serif);color:#f4f5ff;opacity:0;transition:opacity .6s ease;pointer-events:none}
  #tour-card.on{opacity:1}
  #tour-card .logo{width:72px;height:72px;border-radius:18px;background:var(--tour-logo,linear-gradient(160deg,#eef0ff 0 48%,#6d6ff2 48% 100%));display:flex;align-items:center;justify-content:center;font-size:44px;font-weight:800;color:#3a3cc4;box-shadow:0 0 60px rgba(109,111,242,.55)}
  #tour-card h1{margin:0;font-size:52px;font-weight:700;letter-spacing:-.02em}
  #tour-card p{margin:0;font-size:22px;color:#c3c5ee}
  #tour-card small{margin-top:10px;font-size:15px;color:#8d90c0}
  \`;
  const add = () => {
    const s = document.createElement('style'); s.textContent = css; document.head.appendChild(s);
    const c = document.createElement('div'); c.id = 'tour-cursor';
    // The app enforces Trusted Types, so everything is built without innerHTML.
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('width', '22'); svg.setAttribute('height', '22');
    const path = document.createElementNS(NS, 'path');
    for (const [k, v] of Object.entries({ d: 'M4 2.5 L4 19.5 L8.6 15.4 L11.6 22 L14.6 20.7 L11.7 14.2 L18 14.2 Z', fill: '#fff', stroke: '#111', 'stroke-width': '1.4', 'stroke-linejoin': 'round' })) path.setAttribute(k, v);
    svg.appendChild(path); c.appendChild(svg);
    const r = document.createElement('div'); r.id = 'tour-ripple';
    const cap = document.createElement('div'); cap.id = 'tour-cap';
    for (const k of ['k', 't']) { const d = document.createElement('div'); d.className = k; cap.appendChild(d); }
    const card = document.createElement('div'); card.id = 'tour-card';
    document.body.append(c, r, cap, card);
    [cap, r, c].forEach(e => e.setAttribute('popover', 'manual'));
    const raise = () => [cap, r, c].forEach(e => { try { if (e.matches(':popover-open')) e.hidePopover(); e.showPopover(); } catch (_) {} });
    raise();
    new MutationObserver(raise).observe(document.body, { subtree: true, attributes: true, attributeFilter: ['open'] });
    const pos = (sessionStorage.getItem('tour-pos') || '-100,-100').split(',');
    c.style.transform = 'translate(' + pos[0] + 'px,' + pos[1] + 'px)';
    addEventListener('mousemove', e => { c.style.transform = 'translate(' + (e.clientX - 3) + 'px,' + (e.clientY - 2) + 'px)'; try { sessionStorage.setItem('tour-pos', (e.clientX - 3) + ',' + (e.clientY - 2)); } catch (_) {} }, true);
    addEventListener('mousedown', e => { r.style.left = e.clientX + 'px'; r.style.top = e.clientY + 'px'; r.classList.remove('on'); void r.offsetWidth; r.classList.add('on'); }, true);
    window.__tour = {
      cap(k, t) { if (!t) { cap.classList.remove('on'); return; } cap.querySelector('.k').textContent = k; cap.querySelector('.t').textContent = t; cap.classList.add('on'); raise(); },
      // card({ logo, title, sub, small }) shows a full-screen title card; card(null) hides it.
      card(o) {
        if (!o) { card.classList.remove('on'); return; }
        card.replaceChildren();
        for (const [tag, cls, text] of [['div', 'logo', o.logo], ['h1', '', o.title], ['p', '', o.sub], ['small', '', o.small]]) {
          if (text == null) continue;
          const e = document.createElement(tag); if (cls) e.className = cls; e.textContent = text; card.appendChild(e);
        }
        card.classList.add('on');
      },
    };
  };
  if (document.body) add(); else addEventListener('DOMContentLoaded', add);
})();`;


// The look of the overlay. BRAND=1 (the 1.0 blue) or BRAND=0 (0.x violet).
function overlayStyle() {
  if (process.env.BRAND === '0') return '';
  return `(() => { const s = document.createElement('style'); s.textContent = ':root{--tour-acc:#7DB4F5;--tour-acc2:#7DB4F5;--tour-line:rgba(125,180,245,.35);--tour-bg:rgba(14,20,28,.94);--tour-card-bg:radial-gradient(ellipse at 50% 40%,#1A2330 0%,#0E141C 65%);--tour-logo:linear-gradient(160deg,#EAF0F7 0 48%,#1F5FAF 48% 100%);--tour-cap-left:${process.env.LAYOUT === 'sidebar' ? '236px' : '120px'}}'; const put = () => (document.head || document.documentElement).appendChild(s); if (document.documentElement) put(); else addEventListener('DOMContentLoaded', put); })();`;
}
module.exports = { OVERLAY, overlayStyle };
