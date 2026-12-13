# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""The course landing page, /learn/."""
from learnlib import BADGE_KEYS, CHECKED_VERSION, FINAL_URL, MEDAL, MIN_VERSION, PASS_KEYS, icon, page, start_href

MODULES = [
    ('1', 'get-running', 'Get Signalith running',
     'Install Signalith, check and trust its certificate, replace the first password, turn on two-step sign-in, fix what the security check finds, and load a week of sample data with attacks hidden in it.',
     '1 to 2 hours', 'Lab: secure your practice range, then follow a phishing intrusion'),
    ('2', 'bring-in-data', 'Bring in your data',
     'Install the Signalith Agent, send syslog over TLS, write a parser for a VPN log the suggester gets wrong, send it in with a token of its own, and catch a source that goes quiet.',
     '2 to 3 hours', 'Lab: an agent, TLS syslog, a parser to correct and a blind spot to find'),
    ('3', 'search', 'Search like an analyst',
     'Ask in plain English, then read and rewrite the query it makes. Filter, count, chart and pivot across data models, from host names to addresses, and keep what you will need again.',
     '2 to 3 hours', 'Lab: seven questions about the sample, answered with queries you can explain'),
    ('4', 'detections', 'Detections that hold up',
     'Choose which rules to turn on, import a Sigma rule, read ATT&amp;CK coverage honestly, quiet a benign finding narrowly, and write a correlation rule you prove with a backtest.',
     '2 to 3 hours', 'Lab: prove, tune, then write a rule that catches one behaviour and nothing else'),
    ('5', 'investigate', 'Investigate and respond',
     'Triage against the clock, scope an incident across findings, use the storyline, risk and threat intel, pin evidence, run a response action and decide when to contain.',
     '2 to 3 hours', 'Lab: scope a ransomware precursor from first finding to signed report'),
    ('6', 'run-safely', 'Run it safely',
     'Roles and least privilege, required two-step sign-in, break-glass recovery, the audit log and its alerts, tokens and keys, backups you have restored, upgrades and retention.',
     '2 to 3 hours', 'Lab: lock it down, then restore a backup and prove what came back'),
]

# The badge check exists once a badge key is published.
CHECK_NOTE = ('Anyone you show it to can check it on signalith.io, against our published key and our list of issued and revoked badges.'
              if BADGE_KEYS else 'Anyone you show it to will be able to check it on signalith.io.')

# What the landing page says about reading without an address depends on
# whether the email step is on (a pass key is listed).
if PASS_KEYS:
    OPEN_NOTE = 'The course is open source, so its pages can also be read in the public repository.'
    OPEN_FAQ = 'The course is open source, so the lessons can also be read in the public repository without it.'
    ASKS, ASK = 'asks', 'asks'
else:
    OPEN_NOTE = 'The lessons stay readable without it.'
    OPEN_FAQ = 'The lessons themselves stay open to everyone, with or without it.'
    ASKS, ASK = 'will ask', 'will ask'


def final_parts():
    """What the landing page says about the final: "coming soon" while no
    badge key is published, links to the final and the badge check once one is."""
    if not BADGE_KEYS:
        return {
            'row': f'''<h3>Practical final</h3>
          <p>An intrusion built for each attempt, loaded into your own Signalith, to find, scope and answer against the clock, graded by a service rather than the page. It is coming soon.</p>
          <div class="mod-row__meta"><span>{icon("i-clock")}About 4 hours, one sitting</span><span>{icon("i-award")}Pass to earn the badge</span></div>
        </div>
        <div class="mod-row__end"><span class="pill pill--soon">Coming soon</span></div>''',
            'card': 'The practical final is the only part that earns the badge. Its answers are graded by a service, not the page, and its scenario changes between attempts. It is coming soon.',
            'medal': 'The completion badge, coming with the final',
            'h2': 'Final exam: coming soon.',
            'lede': 'The final and its badge are not open yet. This is how they will work, and what the badge will mean.',
            'cta': '',
        }
    return {
        'row': f'''<h3><a href="{FINAL_URL}">Practical final</a></h3>
          <p>An intrusion built for your attempt, loaded into your own Signalith, to find, scope and answer against the clock, graded by a service rather than the page.</p>
          <div class="mod-row__meta"><span>{icon("i-clock")}4 hours, one sitting</span><span>{icon("i-award")}8 of 10 to earn the badge</span></div>
        </div>
        <div class="mod-row__end"><span class="pill pill--open">Open</span><a class="btn btn--primary btn--sm" href="{FINAL_URL}">Take the final{icon("i-arrow-right")}</a></div>''',
        'card': 'The practical final is the only part that earns the badge. Its answers are graded by a service, not the page, and its scenario changes between attempts. Take it once the six modules are behind you.',
        'medal': 'The completion badge, earned in the final',
        'h2': 'Take the final, earn the badge.',
        'lede': 'Finish the six modules first. The final is taken on learn.signalith.io with the address you verified, and the badge is sent there.',
        'cta': f'''
    <div class="hero__cta final-cta">
      <a class="btn btn--primary" href="{FINAL_URL}">Take the final{icon("i-arrow-right")}</a>
      <a class="btn btn--soft" href="badge/">Check a badge</a>
    </div>''',
    }


def build():
    fin = final_parts()
    rows = []
    for num, slug, t, d, dur, lab in MODULES:
        rows.append(f'''      <li class="mod-row">
        <span class="mod-row__num" aria-hidden="true">{num}</span>
        <div>
          <h3><span class="sr">Module {num}: </span><a href="{slug}/">{t}</a></h3>
          <p>{d}</p>
          <div class="mod-row__meta"><span>{icon("i-clock")}{dur}</span><span>{icon("i-flask")}{lab}</span></div>
        </div>
        <div class="mod-row__end"><span class="pill pill--open" data-mod-status="m{num}">Available</span><a class="btn btn--primary btn--sm" href="{slug}/">Start{icon("i-arrow-right")}</a></div>
      </li>''')
    rows.append(f'''      <li class="mod-row mod-row--final">
        <span class="mod-row__num" aria-hidden="true">{icon("i-target")}</span>
        <div>
          {fin["row"]}
      </li>''')
    ROWS = '\n'.join(rows)

    body = f'''
<section class="lhero">
  <div class="wrap lhero__in">
    <div>
      <p class="eyebrow"><span class="dot"></span>Free course · Hands-on · On your own install</p>
      <h1>Signalith <em>Fundamentals</em></h1>
      <p class="lhero__lede">Learn to run a SIEM by running one. Six modules take you from an empty computer to scoping a real-looking intrusion, each ending in a lab on your own Signalith, with questions you can only answer from what you find there.</p>
      <div class="hero__cta">
        <a class="btn btn--primary btn--lg" {start_href("get-running/")}>Start module 1{icon("i-arrow-right")}</a>
        <a class="btn btn--glass btn--lg" href="#outline">See the outline</a>
      </div>
      <ul class="hero__facts">
        <li>6 modules, each with a lab</li>
        <li>About 11 to 17 hours of hands-on work</li>
        <li>Free</li>
      </ul>
    </div>
    <div class="medal">
      {MEDAL}
      <p class="medal__cap">{fin["medal"]}</p>
    </div>
  </div>
</section>

<section class="section" id="how-it-works">
  <div class="wrap">
    <div class="section__head">
      <p class="kicker">How it works</p>
      <h2>Do the work, not the reading.</h2>
      <p class="section__lede">Reading about a SIEM does not teach you to use one. Every module ends with a lab you do in Signalith yourself, and with questions whose answers are in the data, not in the lessons.</p>
    </div>
    <div class="grid how">
      <article class="card">
        <span class="card__icon">{icon("i-server")}</span>
        <h3>Your own practice range</h3>
        <p>You install Signalith on your computer and load its sample data: six days at a fictional company with sixteen stories in it, eight of them intrusions. Nothing touches a real network. Want a look first? The <a href="https://demo.signalith.io">live demo</a> has the same data, read-only.</p>
      </article>
      <article class="card">
        <span class="card__icon">{icon("i-flask")}</span>
        <h3>Labs, not slides</h3>
        <p>Each lab asks for an address, an account, a count, a technique, found with the skills of that module. The page checks your answer without showing it. The checks are for you: anyone set on cheating themselves can get round them, so they count toward nothing.</p>
      </article>
      <article class="card">
        <span class="card__icon">{icon("i-award")}</span>
        <h3>A final you will have to work for</h3>
        <p>{fin["card"]}</p>
      </article>
    </div>
  </div>
</section>

<section class="section section--alt" id="outline">
  <div class="wrap">
    <div class="section__head">
      <p class="kicker">Course outline</p>
      <h2>Six modules, and a final.</h2>
      <p class="section__lede">Take them in order: each lab builds on the install, data and work of the one before. The labs need Signalith {MIN_VERSION} or later, with the sample data loaded on it. The lab answers were last checked against Signalith {CHECKED_VERSION}, and a test in the repository checks them against the sample data on every change.</p>
    </div>
    <div class="callout callout--start">{icon("i-flag")}<div><b>Before you start.</b> Module 1 begins with an empty computer. You install two free programs, <a href="https://www.docker.com/products/docker-desktop/">Docker Desktop</a> and <a href="https://git-scm.com/downloads">Git</a>, then download Signalith, start it and load its sample data. Lesson 1.2 walks you through each install as numbered steps, so there is nothing to set up beforehand. You need a computer running Windows, macOS or Linux with at least 8&nbsp;GB of memory, an internet connection, and an authenticator app on your phone or a passkey.</div></div>
    <ol class="outline">
{ROWS}
    </ol>
    <div class="reset-progress"><span>Your progress is kept only in this browser.</span><button class="btn btn--ghost btn--sm" type="button" data-reset-progress>Reset my progress</button><span data-reset-note role="status" aria-live="polite"></span></div>
  </div>
</section>

<section class="section" id="badge">
  <div class="wrap">
    <div class="section__head">
      <p class="kicker">Final exam and badge</p>
      <h2>{fin["h2"]}</h2>
      <p class="section__lede">{fin["lede"]}</p>{fin["cta"]}
    </div>
    <ul class="ticks ticks--cols">
      <li>{icon("i-check")}<div><b>Earned in the final only.</b> Finishing the modules is not enough.</div></li>
      <li>{icon("i-check")}<div><b>Graded by a service.</b> The answer key is kept on the grading server, never sent to your browser.</div></li>
      <li>{icon("i-check")}<div><b>Different each attempt.</b> The scenario is built for each attempt, so last week&rsquo;s answers are no help.</div></li>
      <li>{icon("i-check")}<div><b>Signed and checkable.</b> {CHECK_NOTE}</div></li>
      <li>{icon("i-check")}<div><b>An e-mail address, verified.</b> Starting the course {ASKS} for one, confirmed with a link. It is what lets you take the final, limits retries, and is where the badge is sent. {OPEN_NOTE} The badge also carries the name you type. Nothing else, and no sign-up agreement.</div></li>
      <li>{icon("i-check")}<div><b>Honest about what it proves.</b> That an attempt tied to a verified e-mail address passed the final, not who sat it. The final&rsquo;s events are on your own machine, so it is a completion badge, not proof against a determined cheat. When Signalith reaches 1.0, the final grows into a certification exam.</div></li>
    </ul>
  </div>
</section>

<section class="section section--alt" id="faq">
  <div class="wrap">
    <div class="section__head">
      <p class="kicker">Questions</p>
      <h2>Before you start.</h2>
    </div>
    <div class="faq">
      <details><summary>Who is it for?</summary><p>Anyone who will run or use a SIEM: analysts starting out, IT staff who have been handed security monitoring, and experienced people who want to know Signalith before they trust it. You should be comfortable typing commands into a terminal. You do not need to know Signalith already.</p></details>
      <details><summary>What do I need?</summary><p>A computer with 8&nbsp;GB of memory or more (16&nbsp;GB is comfortable) and room for Docker&rsquo;s images and data, running Windows, macOS or Linux, with <a href="https://www.docker.com/products/docker-desktop/">Docker</a> and <a href="https://git-scm.com/downloads">Git</a>. An authenticator app on your phone, or a passkey. <code>curl</code>, which Windows 10 and later, macOS and Linux include. Lesson 1.2 walks you through installing Docker and Git. Module 2 is closer to the real thing with a second computer or a virtual machine for the agent.</p></details>
      <details><summary>Does it cost anything, or need an account?</summary><p>No. The course and Signalith are free, with no sign-up agreement. The course {ASK} for an e-mail address, confirmed with a link, when you start: the final and the badge need it, and the badge is sent there. {OPEN_FAQ} Your progress is kept only in your browser, and <a href="../docs/privacy/">Privacy</a> says how to clear it.</p></details>
      <details><summary>Can I use the live demo instead of installing?</summary><p>For looking around, yes: the <a href="https://demo.signalith.io">live demo</a> has the same sample data and needs no install. The labs need an admin account on your own Signalith, so the course is done on an install of your own.</p></details>
      <details><summary>How hard is it?</summary><p>Hard enough to be worth it. Module 1 is the gentlest. The labs ask you to use what the lessons taught on things they did not show you, the parser suggestion in module 2 is wrong on purpose, and a knowledge check says only whether you passed, reshuffling its options after a miss. Expect to get things wrong and go back.</p></details>
      <details><summary>What does it not cover?</summary><p>It is a fundamentals course. It touches dashboards, notifications and the incident lifecycle without going deep, and leaves out sizing and scaling, several servers sharing one OpenSearch, single sign-on and directory setup, compliance reporting, writing playbooks, and the network sensor. The <a href="../docs/">documentation</a> covers each.</p></details>
      <details><summary>Is this a certification?</summary><p>Not yet. Signalith is still before version 1.0, so the badge will say you passed the course&rsquo;s practical final. When Signalith reaches 1.0, the final grows into a certification exam.</p></details>
    </div>
  </div>
</section>

<section class="cta">
  <div class="wrap cta__in">
    <svg class="cta__mark" viewBox="6 2 20 28" aria-hidden="true"><path fill="currentColor" d="M6 4.5A2.5 2.5 0 0 1 8.5 2H22A4 4 0 0 1 26 6V6H16A6 6 0 0 0 10 12A6 6 0 0 0 16 18A2 2 0 0 1 18 20A2 2 0 0 1 16 22H6Z"/><path fill="#8E90FF" d="M26 27.5A2.5 2.5 0 0 1 23.5 30H10A4 4 0 0 1 6 26V26H16A6 6 0 0 0 22 20A6 6 0 0 0 16 14A2 2 0 0 1 14 12A2 2 0 0 1 16 10H26Z"/></svg>
    <h2>Start with a running SIEM.</h2>
    <p>Module 1 takes one to two hours and ends with your first investigation.</p>
    <div class="hero__cta">
      <a class="btn btn--primary btn--lg" {start_href("get-running/")}>Start module 1{icon("i-arrow-right")}</a>
    </div>
  </div>
</section>
'''
    page('learn/index.html', 'Signalith Fundamentals: a free, hands-on SIEM course',
         'A free, hands-on course in running a SIEM with Signalith: six modules with labs on your own install, from install and data to detections, investigation and running it safely.',
         'https://signalith.io/learn/', body, '../')
