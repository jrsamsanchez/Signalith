# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Shared pieces of the Signalith Fundamentals pages: the page template, the
lesson, lab and knowledge-check helpers, and answer hashing.

The canonical forms here must match learn.js (site/assets/learn.js): the page
hashes what the learner types after the same rules, so an accepted answer is
written here in the form those rules produce.
"""
import base64
import hashlib
import html
import json
import os
import random
import re
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
SALT = 'signalith-fundamentals'
DC = 'docker compose -f deploy/docker/docker-compose.yml'
# The release the answers were last checked against: the quick start's
# default image, read at build time, so the page never names an unreleased one.
CHECKED_VERSION = re.search(r'signalith:\$\{SIGNALITH_VERSION:-([0-9.]+)\}',
                            open(os.path.join(HERE, '..', '..', 'deploy', 'docker', 'docker-compose.yml')).read()).group(1)
# The labs need this release or later: its sample data has the event order
# module 5 relies on. A repository test holds the course back until the
# quick start runs it.
MIN_VERSION = '0.4.5'



def load_pass_keys(path):
    """The sign-up server's course pass keys: {"keys": [{"kid", "x"}]}, x the
    raw Ed25519 public key in base64url. An empty list means there is no
    email step and the pages are built without one."""
    keys = json.load(open(path, encoding='utf-8'))['keys']
    for k in keys:
        if sorted(k) != ['kid', 'x'] or not re.fullmatch(r'[A-Za-z0-9_-]{43}', k['x']):
            raise SystemExit(f'{path}: each key is {{"kid", "x"}} with a 32-byte base64url x')
        raw = base64.urlsafe_b64decode(k['x'] + '=')
        if k['kid'] != hashlib.sha256(raw).hexdigest()[:16]:
            raise SystemExit(f'{path}: kid {k["kid"]} is not the first 16 hex characters of its key\'s SHA-256')
    if len({k['kid'] for k in keys}) != len(keys):
        raise SystemExit(f'{path}: a kid is listed twice')
    return keys


# SIGNALITH_LEARN_PASS_KEYS lets a test build the pages with a key of its own.
PASS_KEYS = load_pass_keys(os.environ.get('SIGNALITH_LEARN_PASS_KEYS') or os.path.join(HERE, 'pass-keys.json'))
START_URL = 'https://learn.signalith.io/start/'


BADGE_KEY_STATUS = ('active', 'retired', 'compromised')


def load_badge_keys(path):
    """The badge signing keys: {"keys": [{"kid", "x", "status", "not_before",
    "not_after"}]}, x the raw Ed25519 public key in base64url, times in Unix
    seconds. An empty list means the final has not opened: the pages say
    "coming soon" and link to neither the final nor the badge check."""
    keys = json.load(open(path, encoding='utf-8'))['keys']
    for k in keys:
        if sorted(k) != ['kid', 'not_after', 'not_before', 'status', 'x'] or not re.fullmatch(r'[A-Za-z0-9_-]{43}', k['x']):
            raise SystemExit(f'{path}: each key is {{"kid", "x", "status", "not_before", "not_after"}} with a 32-byte base64url x')
        raw = base64.urlsafe_b64decode(k['x'] + '=')
        if base64.urlsafe_b64encode(raw).decode().rstrip('=') != k['x']:
            raise SystemExit(f'{path}: x of {k["kid"]} is not in canonical base64url')
        if k['kid'] != hashlib.sha256(raw).hexdigest()[:16]:
            raise SystemExit(f'{path}: kid {k["kid"]} is not the first 16 hex characters of its key\'s SHA-256')
        if k['status'] not in BADGE_KEY_STATUS:
            raise SystemExit(f'{path}: status of {k["kid"]} is one of {", ".join(BADGE_KEY_STATUS)}')

        def unix(v):
            return type(v) is int and 0 <= v < 2 ** 53
        if not unix(k['not_before']):
            raise SystemExit(f'{path}: not_before of {k["kid"]} is a Unix time in seconds')
        if k['not_after'] is None:
            if k['status'] != 'active':
                raise SystemExit(f'{path}: a {k["status"]} key ({k["kid"]}) needs a not_after')
        elif not unix(k['not_after']) or k['not_after'] <= k['not_before']:
            raise SystemExit(f'{path}: not_after of {k["kid"]} is a Unix time after not_before, or null')
    if len({k['kid'] for k in keys}) != len(keys):
        raise SystemExit(f'{path}: a kid is listed twice')
    return keys


# SIGNALITH_LEARN_BADGE_KEYS lets a test build the pages with a key of its own.
BADGE_KEYS = load_badge_keys(os.environ.get('SIGNALITH_LEARN_BADGE_KEYS') or os.path.join(HERE, 'badge-keys.json'))
FINAL_URL = 'https://learn.signalith.io/final/'
# The live issued and revoked check (GET /v1/lists/check) on the sign-up server.
LISTS_ORIGIN = 'https://learn.signalith.io'


def start_href(local):
    """The link that starts the course: the sign-up page when there is an
    email step (learn-gate.js points it back once this browser has a pass)."""
    if not PASS_KEYS:
        return f'href="{local}"'
    return f'href="{START_URL}" data-start="{local}"'


CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: "
       "https://signalith.goatcounter.com; connect-src 'self' https://signalith.goatcounter.com; font-src 'self'; "
       "media-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none'; upgrade-insecure-requests")
# The badge check: no visit counter, and the one outside host it talks to is
# the sign-up server's issued and revoked check.
BADGE_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
             f"connect-src 'self' {LISTS_ORIGIN}; font-src 'self'; "
             "media-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none'; upgrade-insecure-requests")

EXTRA_ICONS = '''<symbol id="i-award" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><path d="m15.477 12.89 1.515 8.526a.5.5 0 0 1-.81.47l-3.58-2.687a1 1 0 0 0-1.197 0l-3.586 2.686a.5.5 0 0 1-.81-.469l1.514-8.526"/><circle cx="12" cy="8" r="6"/></symbol>
<symbol id="i-clock" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></symbol>
<symbol id="i-cap" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><path d="M21.42 10.922a1 1 0 0 0-.019-1.838L12.83 5.18a2 2 0 0 0-1.66 0L2.6 9.08a1 1 0 0 0 0 1.832l8.57 3.908a2 2 0 0 0 1.66 0z"/><path d="M22 10v6"/><path d="M6 12.5V16a6 3 0 0 0 12 0v-3.5"/></symbol>
<symbol id="i-info" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></symbol>
<symbol id="i-target" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></symbol>'''


def _sprite():
    with open(os.path.join(HERE, 'sprite.txt'), encoding='utf-8') as f:
        syms = f.read()
    return ('<svg width="0" height="0" style="position:absolute" aria-hidden="true" focusable="false">\n'
            '<!-- Icons: Lucide (https://lucide.dev), ISC License. -->\n' + syms + '\n' + EXTRA_ICONS + '\n</svg>')


SPRITE = _sprite()
with open(os.path.join(HERE, 'medal.svg'), encoding='utf-8') as _f:
    MEDAL = _f.read()

# ------------------------------------------------------------------ answers

QUOTES = '"\'`‘’“”'


def _base(v):
    s = unicodedata.normalize('NFKC', str(v)).strip()
    s = s.strip(QUOTES + ' \t\r\n')
    s = re.sub(r'[.,;:!?)]+$', '', s)
    s = re.sub(r'\s+', ' ', s)
    return s.lower()


def _drop_field(v):
    v = re.sub(r'^[a-z_.]+\s*=\s*', '', v)
    return re.sub(r'^["\']|["\']$', '', v)


def _word(v):
    # A field name is the token with an underscore in it, wherever it stands
    # ("device_time=*", "the device_time field"); else the first word.
    m = re.search(r'[a-z0-9.]*_[a-z0-9_.]*', v)
    return m.group(0) if m else _drop_field(v).split(' ')[0]


def _number(v):
    s = re.sub(r'(\d),(?=\d{3}\b)', r'\1', _base(v))
    m = re.search(r'-?\d+(\.\d+)?', s)
    return m.group(0) if m else ''


def _host(v):
    s = re.sub(r'^[a-z]+://', '', re.sub(r'^\\\\', '', _drop_field(_base(v))))
    return s if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', s) else s.split('.')[0]


def _technique(v):
    m = re.search(r't\d{4}(\.\d{3})?', _base(v))
    return m.group(0) if m else ''


def _path(v):
    return re.sub(r'\\+$', '', _drop_field(_base(v)).replace('/', '\\'))


NORM = {
    'text': lambda v: _drop_field(_base(v)),
    'number': _number,
    'account': lambda v: re.sub(r'@[a-z0-9.-]+$', '', re.sub(r'^[a-z0-9.-]+\\', '', _drop_field(_base(v)))),
    'host': _host,
    'domain': lambda v: re.sub(r'\.+$', '', re.sub(r'/.*$', '', re.sub(r'^[a-z]+://', '', _drop_field(_base(v))))),
    'ip': lambda v: re.sub(r':\d+$', '', re.sub(r'^[a-z]+://', '', _drop_field(_base(v)))),
    'technique': _technique,
    'path': _path,
    'file': lambda v: _path(v).split('\\')[-1],
    'word': lambda v: _word(_base(v)),
}

ANSWERS = {}  # qid -> {"kind", "accepted"}, written to answers.json for the repository's tests


def digest(qid, v):
    return hashlib.sha256(f'{SALT}:{qid}:{v}'.encode()).hexdigest()


# ------------------------------------------------------------------ small helpers

def icon(i):
    return f'<svg class="icon" aria-hidden="true"><use href="#{i}"/></svg>'


def code(txt, label):
    return (f'<div class="code"><pre><code>{txt}</code></pre><button class="copy" type="button" '
            f'aria-label="{label}">{icon("i-copy")}</button></div>')


def table(head, rows):
    th = ''.join(f'<th scope="col">{c}</th>' for c in head)
    tr = '\n'.join('          <tr>' + ''.join(f'<td>{c}</td>' for c in r) + '</tr>' for r in rows)
    return f'''      <div class="tablewrap"><table>
          <thead><tr>{th}</tr></thead>
          <tbody>
{tr}
          </tbody>
        </table></div>'''


def why(text):
    return f'      <div class="callout callout--why">{icon("i-shield")}<div><b>Why it matters.</b> {text}</div></div>'


def note(text, ic='i-info'):
    return f'      <div class="callout">{icon(ic)}<div>{text}</div></div>'


def shot(name, alt, caption):
    """A product screenshot from site/assets/shots (a 1440 and a 720 wide
    file), with alt text that says what it shows and a caption. The picture
    links to the full-size file, which a phone can zoom."""
    return (f'      <figure>\n        <a href="../../assets/shots/{name}.webp" target="_blank" rel="noopener" title="Open the picture full size">'
            f'<img src="../../assets/shots/{name}-720.webp" srcset="../../assets/shots/{name}-720.webp 720w, '
            f'../../assets/shots/{name}.webp 1440w" sizes="(max-width: 760px) 100vw, 720px" width="1440" height="900" loading="lazy" '
            f'alt="{alt}"></a>\n        <figcaption>{caption}</figcaption>\n      </figure>')


def p(text):
    return f'      <p>{text}</p>'


def ul(items):
    return '      <ul>\n' + '\n'.join(f'        <li>{i}</li>' for i in items) + '\n      </ul>'


def steps(items):
    return '      <ol class="steps">\n' + '\n'.join(f'        <li>{i}</li>' for i in items) + '\n      </ol>'


def task(tid, title, detail, extra=''):
    # Only the title and the short detail sit in the label; commands and
    # notes go after it, so selecting text in them does not tick the task.
    body = f'<div class="task__body">{extra}</div>' if extra else ''
    return (f'        <li class="task"><label><input type="checkbox" id="{tid}"><div><b>{title}</b>'
            f'<span>{detail}</span></div></label>{body}</li>')


def ans(qid, label, kind, accepted, placeholder):
    canon = []
    for a in accepted:
        c = NORM[kind](a)
        if not c:
            raise ValueError(f'{qid}: accepted answer {a!r} is empty after the {kind} rules')
        if c not in canon:
            canon.append(c)
    ANSWERS[qid] = {'kind': kind, 'accepted': canon}
    hs = ','.join(digest(qid, a) for a in canon)
    return f'''        <div class="ans" data-answer="{qid}" data-kind="{kind}" data-hash="{hs}">
          <label for="in-{qid}">{label}</label>
          <div class="ans__row"><input id="in-{qid}" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="{placeholder}"><button class="btn btn--soft btn--sm" type="button">Check</button></div>
          <p class="verdict" role="status" aria-live="polite"></p>
        </div>'''


# ------------------------------------------------------------------ knowledge checks

def seal(seed, text):
    """XOR text with a SHA-256 counter stream from seed. The seed is built
    from the right answers, so the explanations (which name them) cannot be
    read in the page source. It stops reading, not a script: with 4**n
    combinations, a script finds the key in milliseconds. A self-check only;
    never use this for anything graded."""
    data = text.encode()
    stream = b''
    i = 0
    while len(stream) < len(data):
        stream += hashlib.sha256(seed.encode() + i.to_bytes(4, 'big')).digest()
        i += 1
    return base64.b64encode(bytes(a ^ b for a, b in zip(data, stream))).decode()


QUIZ_SEAL = {}  # module prefix -> (key of all answers, sealed explanations)


def make_quiz(prefix, qs):
    """qs: (qid, question, options, index of the right option, explanation).

    Options are written with the right one anywhere; the build moves it so the
    right answers of a module are spread evenly over a to d, with no pattern
    a learner could lean on."""
    # The right option must not give itself away by its length: across a
    # module it may be the longest at most twice and the shortest at most
    # twice (prose questions; options of code are left as they are).
    def plain(t):
        return len(re.sub(r'&[a-z]+;', ' ', re.sub(r'<[^>]+>', '', t)))
    longest = shortest = 0
    for qid, _, opts, right, _ in qs:
        lens = [plain(o) for o in opts]
        if min(lens) < 40:
            continue
        longest += lens[right] >= max(lens)
        shortest += lens[right] <= min(lens)
    if longest > 2 or shortest > 2:
        raise ValueError(f'{prefix}: the right option is the longest in {longest} and the shortest in {shortest} questions; at most 2 each')
    rnd = random.Random(f'{SALT}:{prefix}')
    slots = []
    while len(slots) < len(qs):
        block = [0, 1, 2, 3]
        rnd.shuffle(block)
        slots += block
    out = []
    picks = ''
    whys = []
    for (qid, text, opts, right, whytext), slot in zip(qs, slots):
        if len(opts) != 4:
            raise ValueError(f'{prefix}-{qid}: four options expected')
        others = [o for i, o in enumerate(opts) if i != right]
        rnd.shuffle(others)
        order = others[:slot] + [opts[right]] + others[slot:]
        letters = 'abcd'
        o = '\n'.join(f'            <label><input type="radio" name="{prefix}-{qid}" value="{letters[i]}"><span>{t}</span></label>'
                      for i, t in enumerate(order))
        picks += letters[slot]
        whys.append(whytext)
        out.append(f'''        <fieldset class="q" data-q="{prefix}-{qid}" aria-describedby="{prefix}-{qid}-why">
          <legend>{text}</legend>
          <div class="q__opts">
{o}
          </div>
          <p class="q__why" id="{prefix}-{qid}-why" hidden></p>
        </fieldset>''')
    # One key over every answer of the module, in question order: no single
    # question can be tested on its own, and a fail says nothing about which.
    QUIZ_SEAL[prefix] = (digest(f'{prefix}-quiz', picks),
                         seal(f'{SALT}-why:{prefix}:{picks}', json.dumps(whys)))
    return '\n'.join(out)


# ------------------------------------------------------------------ pages

PAGES = {}  # path under site/ -> html

COURSE_SCRIPTS = '''<script src="{a}learn.js" defer></script>
<script data-goatcounter="https://signalith.goatcounter.com/count" async src="{a}vendor/goatcounter-count.js" integrity="sha384-ibA+WLRCY3W4rrf/Qi6Z02iu3FWDJOW41oKXAKzGUka17bnDTswba03X3emshpZS"></script>'''
FOOT_COURSE = ('Your course progress is kept only in this browser. Visits are counted with '
               '<a href="https://www.goatcounter.com">GoatCounter</a>, which sets no cookies and keeps no personal data '
               '(see <a href="{up}docs/privacy/">Privacy</a>).')
FOOT_BADGE = ('This page counts no visits and keeps nothing. Checking a badge sends only its hash to learn.signalith.io '
              '(see <a href="{up}docs/privacy/">Privacy</a>).')
BADGE_ICONS = '''<symbol id="i-badge-ok" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></symbol>
<symbol id="i-badge-x" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></symbol>
<symbol id="i-badge-ban" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/></symbol>
<symbol id="i-badge-warn" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></symbol>
<symbol id="i-file" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/></symbol>
'''


_A = re.compile(r'(<a\b[^>]*>)(.*?)(</a>)', re.S)
_NEW_TAB_HINT = '<span class="vh"> (opens in a new tab)</span>'


def new_tabs(body):
    """Open every link in a page's content that leaves the course in a new
    tab, so the lesson stays open: other sites, the documentation and the
    home page. Links within the course, and to the course's own sign-up
    and final on learn.signalith.io, stay in the same tab."""
    def fix(m):
        tag, text, end = m.groups()
        h = re.search(r'href="([^"]*)"', tag)
        if not h or 'target=' in tag:
            return m.group(0)
        href = h.group(1)
        if href.startswith(('http://', 'https://')):
            leaves = not href.startswith('https://learn.signalith.io/')
        else:
            leaves = re.match(r'(\.\./)+(docs/|#|$)', href) is not None
        if not leaves:
            return m.group(0)
        rel = '' if 'rel=' in tag else ' rel="noopener noreferrer"'
        return tag[:-1] + ' target="_blank"' + rel + '>' + text + _NEW_TAB_HINT + end
    return _A.sub(fix, body)


def page(path, title, desc, canonical, body, up, module=None, badge=None):
    """badge: the badge check page's script tags. That page has its own CSP,
    no visit counter and no email step: anyone may check a badge."""
    a = up + 'assets/'
    mod = f' data-module="{module}"' if module else (' data-page="badge"' if badge else '')
    gate = ''
    if PASS_KEYS and not badge:
        keys = html.escape(json.dumps(PASS_KEYS, separators=(',', ':')), quote=True)
        gate = f'\n<script src="{a}learn-gate.js" data-page="{"module" if module else "landing"}" data-keys="{keys}"></script>'
    PAGES[path] = f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{BADGE_CSP if badge else CSP}">
<meta name="referrer" content="strict-origin-when-cross-origin">
<title>{title}</title>
<meta name="description" content="{desc}">
<meta name="theme-color" content="#F6F7FB" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#070A12" media="(prefers-color-scheme: dark)">
<link rel="canonical" href="{canonical}">
<meta property="og:type" content="website">
<meta property="og:url" content="{canonical}">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{desc}">
<meta property="og:image" content="https://signalith.io/assets/og.jpg">
<meta property="og:site_name" content="Signalith">
<meta name="twitter:card" content="summary_large_image">
<meta name="author" content="Samuel Sanchez Jr.">
<link rel="icon" href="{a}favicon.svg" type="image/svg+xml">
<link rel="preload" href="{a}fonts/space-grotesk.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{a}site.css">
<link rel="stylesheet" href="{a}learn.css">
<script src="{a}theme.js"></script>{gate}
</head>
<body{mod}>
{SPRITE[:-len('</svg>')] + BADGE_ICONS + '</svg>' if badge else SPRITE}

<a class="skip" href="#main">Skip to content</a>

<header class="nav" data-nav>
  <div class="wrap nav__in">
    <a class="nav__brand" href="{up}" aria-label="Signalith home"><svg viewBox="0 0 156.53 28" width="123" height="22" aria-hidden="true"><use href="#logo-lockup"/></svg></a>
    <nav class="nav__links" aria-label="Main">
      <a href="https://demo.signalith.io">Demo</a>
      <a href="{up}#features">Features</a>
      <a href="{up}learn/" aria-current="page">Learn</a>
      <a href="{up}#start">Get started</a>
      <a href="{up}docs/">Docs</a>
    </nav>
    <div class="nav__end">
      <button class="icon-btn" type="button" data-theme-toggle aria-label="Switch between light and dark theme" title="Switch theme"><svg class="icon when-light" aria-hidden="true"><use href="#i-moon"/></svg><svg class="icon when-dark" aria-hidden="true"><use href="#i-sun"/></svg></button>
      <a class="btn btn--ghost btn--sm nav__gh nav__sponsor" href="https://github.com/sponsors/jrsamsanchez"><svg class="icon" aria-hidden="true"><use href="#i-heart"/></svg>Sponsor</a>
      <a class="btn btn--ghost btn--sm nav__gh" href="https://github.com/jrsamsanchez/Signalith"><svg class="icon" aria-hidden="true"><use href="#i-github"/></svg>GitHub</a>
      <button class="icon-btn nav__menu" type="button" data-menu aria-expanded="false" aria-controls="mobile-nav" aria-label="Menu"><svg class="icon" aria-hidden="true"><use href="#i-menu"/></svg></button>
    </div>
  </div>
  <nav class="nav__mobile" id="mobile-nav" aria-label="Menu" hidden>
    <a href="https://demo.signalith.io">Demo</a>
    <a href="{up}#features">Features</a>
    <a href="{up}learn/" aria-current="page">Learn</a>
    <a href="{up}#start">Get started</a>
    <a href="{up}docs/">Docs</a>
    <a href="https://github.com/jrsamsanchez/Signalith">GitHub</a>
    <a href="https://github.com/sponsors/jrsamsanchez">Sponsor</a>
  </nav>
</header>

<main id="main">
{new_tabs(body)}
</main>

<footer class="foot">
  <div class="wrap foot__in">
    <div class="foot__brand">
      <svg viewBox="0 0 156.53 28" width="112" height="20" aria-hidden="true"><use href="#logo-lockup"/></svg>
      <p>An open-source personal project by <a class="foot__me" href="https://www.linkedin.com/in/samuel-sanchez-ab2ab3124" rel="noopener me" title="Samuel Sanchez Jr. on LinkedIn">Samuel Sanchez Jr.</a>, <a href="{up}docs/built-with-ai/">written with AI</a></p>
    </div>
    <nav class="foot__links" aria-label="Footer">
      <a href="{up}">Home</a>
      <a href="{up}learn/">Signalith Fundamentals</a>
      <a href="{up}docs/">Documentation</a>
      <a href="{up}docs/query-language/">Query language</a>
      <a href="https://demo.signalith.io">Live demo</a>
      <a href="https://github.com/jrsamsanchez/Signalith">GitHub</a>
      <a href="https://github.com/jrsamsanchez/Signalith/blob/main/SECURITY.md">Security policy</a>
      <a href="https://github.com/jrsamsanchez/Signalith/blob/main/LICENSE">Apache License 2.0</a>
    </nav>
    <p class="foot__legal">Signalith Fundamentals is free, and so is Signalith, under the Apache License 2.0. Signalith is an independent personal project; it is not a product of its author&rsquo;s employer or of Anthropic. Splunk and SPL are trademarks or registered trademarks of Splunk LLC, a Cisco company; Signalith is not affiliated with or endorsed by Splunk, and names them only to describe its search syntax and the rules it can run. OpenSearch, Fluent Bit, Sigma and MITRE ATT&amp;CK are trademarks of their respective owners. Fonts: Space Grotesk and JetBrains Mono (SIL Open Font License). Icons: Lucide (ISC). {(FOOT_BADGE if badge else FOOT_COURSE).format(up=up)}</p>
  </div>
</footer>

<script src="{a}site.js" defer></script>
{(badge or COURSE_SCRIPTS).format(a=a)}
</body>
</html>
'''


GATE_PANEL = f'''<section class="gate" aria-labelledby="gate-h">
  <div class="wrap">
    <div class="gate__card">
      <h2 id="gate-h">Verify your email to start</h2>
      <p>Signalith Fundamentals is free. Starting it asks for an email address, confirmed with a link we send you. It is what lets you take the final later and is where the badge is sent. No password and no account.</p>
      <p><a class="btn btn--primary" href="{START_URL}">Verify my email{icon("i-arrow-right")}</a></p>
      <p class="gate__fine">Verified before? The step is remembered per browser, so do it once in this one. The course is open source: its pages are also in the <a href="https://github.com/jrsamsanchez/Signalith/tree/main/site/learn">public repository</a>. What happens to your address is on the <a href="../../docs/privacy/#signalith-fundamentals">privacy page</a>.</p>
    </div>
  </div>
</section>
<div class="wrap gate-note"><p class="noscript">This browser cannot check the email step, so the lessons are open here. To take the final later you will still need a verified address.</p></div>

'''
FINAL_END_OFF = 'The practical final and its completion badge are coming soon; the course page will say when they open.'
FINAL_END_ON = ('Next is the practical final: an intrusion built for your attempt, loaded into your own Signalith, '
                'with ten questions to answer against the clock. Pass it to earn the completion badge.')
NOSCRIPT = '<noscript><p class="noscript">Ticking steps and checking answers need JavaScript. The lessons and labs work without it.</p></noscript>'


def lesson(id_, no, title, body):
    return f'''    <article class="lesson" id="{id_}">
      <p class="lesson__no">Lesson {no}</p>
      <h2>{title}</h2>
{body}
    </article>'''


def make_module(num, slug, title, lede, minutes, lessons, lab_title, lab_intro, tasks, ans_title, ans_intro,
                answers, quiz, nxt, desc, hint='Go back to the evidence and look again.'):
    """lessons: (id, title, html). tasks: (title, detail[, extra]).
    answers: (question, kind, accepted, placeholder). nxt: (slug, title, text) or None."""
    mid = f'm{num}'
    toc = [(l[0], f'{num}.{i + 1} {l[1]}') for i, l in enumerate(lessons)] + [('lab', 'Lab'), ('knowledge', 'Knowledge check')]
    toc_items = '\n'.join(f'        <li><a href="#{i}">{t}</a></li>' for i, t in toc)
    lessons_html = '\n\n'.join(lesson(l[0], f'{num}.{i + 1}', l[1], l[2]) for i, l in enumerate(lessons))
    tasks_html = '\n'.join(task(f'{mid}-t{i + 1}', *t) for i, t in enumerate(tasks))
    ans_html = '\n'.join(ans(f'{mid}-a{i + 1}', f'{i + 1}. {a[0]}', a[1], a[2], a[3]) for i, a in enumerate(answers))
    if nxt:
        nslug, ntitle, ntext = nxt
        next_html = f'''    <div class="next">
      <div><p>Next</p><h3>{ntitle}</h3><span>{ntext}</span></div>
      <a class="btn btn--primary" href="../{nslug}/">Start module {num + 1}{icon("i-arrow-right")}</a>
    </div>'''
    else:
        next_html = f'''    <div class="next next--end">
      <div><p>You finished the six modules</p><h3>You can now run a SIEM, not just use one.</h3><span>You installed and hardened Signalith, brought in three kinds of data and a log it had never seen, wrote and proved a detection, worked an intrusion to a signed report, and restored a backup you took yourself. Keep your practice install: it is where you will try every new release. {FINAL_END_ON if BADGE_KEYS else FINAL_END_OFF}</span></div>
      {f'<a class="btn btn--primary" href="{FINAL_URL}">Take the final{icon("i-arrow-right")}</a>' if BADGE_KEYS else f'<a class="btn btn--soft" href="../#badge">The final and the badge{icon("i-arrow-right")}</a>'}
    </div>'''
    body = f'''
<section class="mhead">
  <div class="wrap">
    <nav class="crumbs" aria-label="Breadcrumb"><a href="../">Signalith Fundamentals</a><span aria-hidden="true">/</span><span>Module {num} of 6</span></nav>
    <h1>{title}</h1>
    <p class="mhead__lede">{lede}</p>
    <div class="chips-row">
      <span class="mchip">{icon("i-clock")}{minutes}</span>
      <span class="mchip">{icon("i-flask")}Lab with {len(tasks)} tasks and {len(answers)} questions</span>
      <span class="mchip">{icon("i-cap")}Knowledge check: {len(quiz)} of {len(quiz)} to pass</span>
    </div>
    <div class="progress" data-progress role="progressbar" aria-label="Your progress in this module" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><div class="progress__bar"><i></i></div><span data-progress-text>0 steps done</span></div>
  </div>
</section>

{GATE_PANEL if PASS_KEYS else ''}<div class="wrap mbody">
  <aside class="toc" aria-label="In this module">
    <p>In this module</p>
    <ol>
{toc_items}
    </ol>
  </aside>
  <div class="mbody__main">
    <details class="toc toc--phone"><summary>In this module</summary><ol>
{toc_items}
    </ol></details>

{lessons_html}

    <section class="lab" id="lab" aria-labelledby="lab-h">
      <div class="lab__head"><span class="card__icon">{icon("i-flask")}</span><h2 id="lab-h">Lab: {lab_title}</h2></div>
      {NOSCRIPT}
      <p>{lab_intro}</p>
      <ol class="tasks">
{tasks_html}
      </ol>
      <div class="answers" data-hint="{hint}">
        <h3>Lab questions: {ans_title}</h3>
        <p>{ans_intro}</p>
{ans_html}
      </div>
    </section>

    <section class="lesson" id="knowledge" aria-labelledby="kc-h" style="margin-top:56px">
      <p class="lesson__no">Knowledge check</p>
      <h2 id="kc-h">{len(quiz)} questions, all {len(quiz)} to pass</h2>
      <p>Most questions are situations, not definitions. A failed attempt says only &ldquo;not yet&rdquo;, not how many or which answers were wrong; the options are shuffled again and Check rests for a minute, so go back to the lessons rather than guessing. Once you pass, each answer shows why it is right.</p>
      {NOSCRIPT}
      <div class="quiz" data-quiz="{mid}" data-key="{{QUIZKEY}}" data-why="{{QUIZWHY}}">
{make_quiz(mid, quiz)}
        <div class="quiz__foot"><button class="btn btn--primary" type="button" data-check>Check my answers</button><button class="btn btn--ghost" type="button" data-reset>Start over</button><p class="quiz__score" data-score role="status" aria-live="polite"></p></div>
      </div>
    </section>

{next_html}
  </div>
</div>
'''
    qkey, qwhy = QUIZ_SEAL[mid]
    body = body.replace('{QUIZKEY}', qkey).replace('{QUIZWHY}', qwhy)
    page(f'learn/{slug}/index.html', f'Module {num}: {title} · Signalith Fundamentals', desc,
         f'https://signalith.io/learn/{slug}/', body, '../../', module=mid)
