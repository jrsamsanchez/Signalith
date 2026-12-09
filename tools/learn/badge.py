# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""The badge check page, /learn/badge/.

A badge is a compact JWS mailed to whoever passed the final, as a link
https://signalith.io/learn/badge/#<jws> and as badge.jws. The page checks it
in the browser (site/assets/learn-badge.js): the signature against the keys
in /learn/badge-keys.json, then the issued and revoked lists: live on the
sign-up server first, and the copies the Website workflow publishes
(/learn/issued.json, /learn/revoked.json) when the server cannot answer. It loads no visit counter, and nothing on it is written as HTML from
the badge: every field is shown as text.
"""
from learnlib import BADGE_KEYS, LISTS_ORIGIN, icon, page

SOON = f'''  <div class="callout vsoon">{icon("i-info")}<div><b>The final has not opened yet,</b> so no badge has been issued and none is valid. Any badge shown here now is not ours.</div></div>
'''


def build():
    body = f'''
<section class="mhead">
  <div class="wrap">
    <nav class="crumbs" aria-label="Breadcrumb"><a href="../">Signalith Fundamentals</a><span aria-hidden="true">/</span><span>Badge check</span></nav>
    <h1>Check a badge</h1>
    <p class="mhead__lede">See whether a Signalith Fundamentals completion badge is one we issued. Open the badge link its holder gave you, or paste the badge or choose its <code>badge.jws</code> file below.</p>
  </div>
</section>

<div class="wrap vbody">
{SOON if not BADGE_KEYS else ''}  <noscript><p class="noscript">Checking a badge needs JavaScript: the signature is checked in this browser.</p></noscript>

  <section class="vresult" data-result aria-labelledby="vstate-h" hidden>
    <div class="vstate" data-state>
      <span class="vstate__icon"><svg class="icon" aria-hidden="true"><use data-state-icon href="#i-badge-warn"/></svg></span>
      <div>
        <p class="vstate__kicker">Result</p>
        <h2 id="vstate-h" data-state-title tabindex="-1"></h2>
        <p class="vstate__text" data-state-text></p>
      </div>
    </div>
    <dl class="vfields" data-fields hidden>
      <div><dt>Name</dt><dd class="vfields__name" data-field="name"></dd></div>
      <div><dt>Passed on</dt><dd data-field="date"></dd></div>
      <div><dt>Course</dt><dd data-field="course"></dd></div>
      <div class="vfields__wide"><dt>Statement</dt><dd data-field="statement"></dd></div>
    </dl>
    <details class="vhow" data-how hidden>
      <summary>How this was checked</summary>
      <ul data-how-list></ul>
    </details>
  </section>

  <section class="vcheck" aria-labelledby="vcheck-h">
    <h2 id="vcheck-h" data-check-title>Check a badge</h2>
    <label for="badge-in">Badge</label>
    <textarea id="badge-in" rows="4" spellcheck="false" autocomplete="off" autocapitalize="off" placeholder="eyJhbGciOiJFZERTQSIs&hellip;"></textarea>
    <div class="vcheck__row">
      <button class="btn btn--primary" type="button" data-check>Check badge</button>
      <button class="btn btn--soft" type="button" data-choose>{icon("i-file")}Choose badge.jws</button>
      <input type="file" accept=".jws,text/plain" data-file hidden>
      <p class="vcheck__busy" data-busy role="status" aria-live="polite"></p>
    </div>
    <p class="vcheck__fine">The check runs in this browser. To see whether the badge was issued and not revoked, it sends the badge&rsquo;s SHA-256 hash, not the badge or the name, to learn.signalith.io, and reads the copy of our lists this site publishes.</p>
  </section>

  <section class="vlimits" aria-labelledby="vlimits-h">
    <h2 id="vlimits-h">What a valid badge shows, and what it does not</h2>
    <ul class="ticks">
      <li>{icon("i-check")}<div><b>It is a completion badge.</b> It shows that an attempt of the Signalith Fundamentals practical final passed, and that the attempt was tied to an email address verified with a link.</div></li>
      <li>{icon("i-check")}<div><b>It is not proof of identity.</b> The name is the holder&rsquo;s own statement. We do not check it, and we do not keep it. The badge does not show who sat at the keyboard.</div></li>
      <li>{icon("i-check")}<div><b>It is not a certification.</b> The final&rsquo;s events run on the learner&rsquo;s own machine, so it is not proof against a determined cheat. When Signalith reaches 1.0, the final grows into a certification exam with an identity check.</div></li>
      <li>{icon("i-check")}<div><b>How it is checked.</b> The signature is checked in this browser against the keys we publish in <a href="../badge-keys.json">badge-keys.json</a>. Then our list of issued and revoked badges decides: a badge must be on it, and not revoked, to be valid. The page asks learn.signalith.io, and reads the copy this site publishes every six hours (<code>/learn/issued.json</code> and <code>/learn/revoked.json</code>) when the server cannot answer; revoked in either wins.</div></li>
    </ul>
  </section>
</div>
'''
    script = f'<script src="{{a}}learn-badge.js" data-keys="../badge-keys.json" data-lists="{LISTS_ORIGIN}/v1/lists/check" data-issued="../issued.json" data-revoked="../revoked.json" defer></script>'
    page('learn/badge/index.html', 'Check a badge · Signalith Fundamentals',
         'Check a Signalith Fundamentals completion badge: whether we issued it, and what it shows.',
         'https://signalith.io/learn/badge/', body, '../../', badge=script)
