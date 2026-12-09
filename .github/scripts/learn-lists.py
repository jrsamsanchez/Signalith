#!/usr/bin/env python3
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Fetch the course badge lists and write them as static files for the site.

Usage: python3 -I learn-lists.py [--out DIR]

The badge check page (/learn/badge/) asks learn.signalith.io first and
falls back to /learn/issued.json and /learn/revoked.json when it cannot
(docs/learn-service.md, "The published badge lists"). The Website workflow
runs this before it uploads the site: it pulls GET /v1/lists from the
server (which holds no GitHub credential), checks it against the copies
signalith.io serves now, and writes the two files into DIR (default
site/learn), each {"updated": <unix>, "hashes": [...]}.

Everything is checked strictly and any doubt fails the run, which fails the
deploy and opens a CI alert: https only, no redirects, a timeout and a size
cap on every fetch; sorted, unique, lowercase 64-hex hashes; revoked a
subset of issued; the issued and revoked lists only grow against the
deployed copies; and at most 5 new badges an hour and 20 a day since the
deployed copy was made. A missing deployed copy is allowed only for the
first publication, which needs the server's list to be complete. With
LEARN_LISTS_ALLOW_GROWTH=1 (the owner's word, from a run started by hand)
the growth ceiling only warns; every other check still holds.

While tools/learn/badge-keys.json lists no key (the final is not open), it
does nothing: no fetch, no files, exit 0. Standard library only.
"""
import http.client
import json
import math
import os
import re
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.request

LISTS_URL = 'https://learn.signalith.io/v1/lists'
SITE_URL = 'https://signalith.io/learn/'
NAMES = ('issued.json', 'revoked.json')
MAX_HASHES = 50000              # the server's listsMax
MAX_LISTS_BYTES = 8 << 20       # the server's answer holds both lists
MAX_FILE_BYTES = 4 << 20        # one published file; the page caps the same
TIMEOUT = 30                    # seconds, per request
PER_HOUR = 5                    # new badges since the deployed copy
PER_DAY = 20
SKEW = 300                      # seconds a deployed copy may be ahead of us

HASH = re.compile(r'[0-9a-f]{64}', re.ASCII)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class Fail(Exception):
    """A check failed: nothing is written and the run fails."""


# Fetching -----------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Fail(f'{req.full_url} redirects to {newurl}; refused')


_opener = urllib.request.build_opener(
    _NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def fetch(url, max_bytes, missing_ok=False):
    """GET url over https: its body, or None for a 404 when missing_ok."""
    if not url.startswith('https://'):
        raise Fail(f'{url}: only https')
    req = urllib.request.Request(url, headers={
        'User-Agent': 'signalith-learn-lists', 'Accept': 'application/json', 'Cache-Control': 'no-cache'})
    try:
        with _opener.open(req, timeout=TIMEOUT) as r:
            if r.status != 200:
                raise Fail(f'{url}: HTTP {r.status}')
            n = r.headers.get('Content-Length')
            if n is not None and (not n.isdigit() or int(n) > max_bytes):
                raise Fail(f'{url}: {n} bytes, more than {max_bytes}')
            body = r.read(max_bytes + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404 and missing_ok:
            return None
        raise Fail(f'{url}: HTTP {e.code}') from None
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
        raise Fail(f'{url}: {e}') from None
    if len(body) > max_bytes:
        raise Fail(f'{url}: more than {max_bytes} bytes')
    return body


# Checking -----------------------------------------------------------------

def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Fail(f'key {k!r} given twice')
        out[k] = v
    return out


def _bad_constant(c):
    raise Fail(f'{c} is not JSON')


def strict_json(data, keys, what):
    """A JSON object whose keys are exactly keys."""
    try:
        text = data.decode('utf-8')
        o = json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_bad_constant)
    except (UnicodeDecodeError, ValueError) as e:
        raise Fail(f'{what}: not JSON ({e})') from None
    if not isinstance(o, dict) or sorted(o) != sorted(keys):
        raise Fail(f'{what}: want exactly the keys {", ".join(keys)}')
    return o


def hashes(v, what):
    """A sorted list of unique lowercase 64-hex hashes, at most MAX_HASHES."""
    if not isinstance(v, list):
        raise Fail(f'{what}: not a list')
    if len(v) > MAX_HASHES:
        raise Fail(f'{what}: {len(v)} hashes, more than {MAX_HASHES}')
    for i, h in enumerate(v):
        if not isinstance(h, str) or not HASH.fullmatch(h):
            raise Fail(f'{what}: entry {i} is not 64 lowercase hex characters')
        if i and v[i - 1] >= h:
            raise Fail(f'{what}: not sorted, or {h} is listed twice')
    return v


def subset(small, big, what):
    missing = set(small) - set(big)
    if missing:
        raise Fail(f'{what}: {len(missing)} revoked hash(es) are not on the issued list, e.g. {min(missing)}')


def parse_server(data):
    """GET /v1/lists: (issued, revoked, complete)."""
    o = strict_json(data, ('issued', 'revoked', 'complete'), 'the server lists')
    if not isinstance(o['complete'], bool):
        raise Fail('the server lists: complete is not true or false')
    issued = hashes(o['issued'], 'the server issued list')
    revoked = hashes(o['revoked'], 'the server revoked list')
    subset(revoked, issued, 'the server lists')
    return issued, revoked, o['complete']


def parse_static(data, what):
    """A published file: (updated, hashes)."""
    o = strict_json(data, ('updated', 'hashes'), what)
    u = o['updated']
    if type(u) is not int or u <= 0:
        raise Fail(f'{what}: updated is not a positive whole number')
    return u, hashes(o['hashes'], what)


STALE_AFTER = 2 * 86400  # seconds an outage may keep the published lists before the run fails


def allowed_growth(elapsed):
    """How many new badges may appear in elapsed seconds."""
    elapsed = max(elapsed, 1)
    return min(PER_HOUR * math.ceil(elapsed / 3600), PER_DAY * math.ceil(elapsed / 86400))


def merge(server, deployed, now, allow_growth=False):
    """The lists to publish, from the server's answer and the deployed
    copies (None on the first publication). Raises Fail on any doubt."""
    s_issued, s_revoked, complete = server
    if deployed is None:
        if not complete:
            raise Fail('nothing is published yet and the server says its issued list is not complete '
                       '(a restored or rebuilt server): the first publication must come from a complete list')
        issued, revoked = list(s_issued), list(s_revoked)
        updated = None
    else:
        (updated, d_issued), (_, d_revoked) = deployed
        subset(d_revoked, d_issued, 'the deployed lists')
        if updated > now + SKEW:
            raise Fail(f'the deployed issued.json is dated {updated}, after now ({now})')
        gone = set(d_issued) - set(s_issued)
        gone_rev = set(d_revoked) - set(s_revoked)
        if complete and gone:
            raise Fail(f'{len(gone)} published hash(es) left the server issued list, e.g. {min(gone)}; '
                       'the issued list only grows')
        if complete and gone_rev:
            raise Fail(f'{len(gone_rev)} published hash(es) left the server revoked list, e.g. {min(gone_rev)}; '
                       'a revocation is never undone')
        if gone or gone_rev:
            # A restored server lacks what was issued or revoked after its
            # backup: the published copies keep those.
            print(f'::warning::The server issued list is not complete; kept {len(gone)} issued and '
                  f'{len(gone_rev)} revoked hash(es) from the published copies.')
        issued = sorted(set(s_issued) | set(d_issued))
        revoked = sorted(set(s_revoked) | set(d_revoked))
        new = len(issued) - len(d_issued)
        limit = allowed_growth(now - updated)
        if new > limit and allow_growth:
            print(f'::warning::{new} new badges since the published lists, more than the {limit} expected; '
                  'published because the run was started with allow_growth.')
        elif new > limit:
            raise Fail(f'{new} new badges since the published lists of {updated} ({now - updated} s ago); '
                       f'at most {limit} are expected (5 an hour, 20 a day). Check the owner page and the '
                       'server mail before publishing: see docs/learn-service.md, "The published badge lists".')
    for v, what in ((issued, 'issued'), (revoked, 'revoked')):
        hashes(v, f'the {what} list to publish')
    subset(revoked, issued, 'the lists to publish')
    return issued, revoked


def render(updated, hs):
    return (json.dumps({'updated': updated, 'hashes': hs}, separators=(',', ':')) + '\n').encode()


def has_keys(path):
    """Whether the site's badge keys file lists a key."""
    try:
        with open(path, 'rb') as f:
            o = strict_json(f.read(), ('keys',), path)
    except OSError as e:
        raise Fail(f'{path}: {e}') from None
    if not isinstance(o['keys'], list):
        raise Fail(f'{path}: keys is not a list')
    return bool(o['keys'])


# Running ------------------------------------------------------------------

def run(out, keys_path, get=fetch, now=None, allow_growth=False):
    """Returns the paths written; [] while there is no badge key."""
    if not has_keys(keys_path):
        print('No badge key is listed in tools/learn/badge-keys.json: no lists to publish.')
        return []
    now = int(time.time()) if now is None else now
    got = [get(f'{SITE_URL}{n}?v={now}', MAX_FILE_BYTES, missing_ok=True) for n in NAMES]
    if got[0] is None and got[1] is None:
        deployed = None
    elif got[0] is None or got[1] is None:
        raise Fail('signalith.io serves one of issued.json and revoked.json but not the other')
    else:
        deployed = tuple(parse_static(g, f'the published {n}') for g, n in zip(got, NAMES))
    try:
        raw = get(LISTS_URL, MAX_LISTS_BYTES)
    except Fail as e:
        # The course server being down is not a sign of tampering, and it
        # must not hold back every other change to the website. Publish the
        # deployed lists again unchanged, keeping their date, so the badge
        # page treats badges newer than them as "could not check". What the
        # server answers is still checked strictly below.
        if deployed is None:
            raise
        subset(deployed[1][1], deployed[0][1], 'the published lists')
        if now - deployed[0][0] > STALE_AFTER and not allow_growth:
            # A warning alone opens no alert; after two days of outage the
            # run fails so CI alerts mails the owner. A run started by hand
            # with allow growth still deploys (an urgent site fix), with the
            # old lists and their old date.
            raise Fail(f'could not reach the course server ({e}), and the published lists are '
                       f'{(now - deployed[0][0]) // 3600} hours old')
        print(f'::warning::learn-lists: could not reach the course server ({e}); '
              'publishing the deployed lists again unchanged.', file=sys.stderr)
        return write(out, deployed[0][0], deployed[0][1], deployed[1][1], deployed)
    server = parse_server(raw)
    issued, revoked = merge(server, deployed, now, allow_growth)
    return write(out, now, issued, revoked, deployed)


def write(out, updated, issued, revoked, deployed):
    if len(render(updated, issued)) > MAX_FILE_BYTES:
        raise Fail('the issued list is larger than the page reads')
    os.makedirs(out, exist_ok=True)
    written = []
    for name, hs in zip(NAMES, (issued, revoked)):
        fd, tmp = tempfile.mkstemp(dir=out, prefix='.' + name)
        with os.fdopen(fd, 'wb') as f:
            f.write(render(updated, hs))
        os.chmod(tmp, 0o644)
        dest = os.path.join(out, name)
        os.replace(tmp, dest)
        written.append(dest)
    print(f'Published lists: {len(issued)} issued, {len(revoked)} revoked'
          + (' (first publication).' if deployed is None else f', {len(issued) - len(deployed[0][1])} new.'))
    return written


def main(argv):
    out = os.path.join(ROOT, 'site', 'learn')
    args = argv[1:]
    if args[:1] == ['--out'] and len(args) == 2:
        out = args[1]
    elif args:
        print(__doc__.split('\n\n')[1], file=sys.stderr)
        return 2
    try:
        run(out, os.path.join(ROOT, 'tools', 'learn', 'badge-keys.json'),
            allow_growth=os.environ.get('LEARN_LISTS_ALLOW_GROWTH') == '1')
    except Fail as e:
        print(f'::error::learn-lists: {e}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
