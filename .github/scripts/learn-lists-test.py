#!/usr/bin/env python3
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Tests for learn-lists.py, with no network: every fetch is faked.

Usage: python3 -I learn-lists-test.py
Run by internal/repocheck (TestLearnListsScript).
"""
import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('learn_lists', os.path.join(HERE, 'learn-lists.py'))
ll = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ll)

NOW = 1800000000
bad = 0


def h(i):
    return f'{i:064x}'


def server(issued=(), revoked=(), complete=True, raw=None):
    if raw is not None:
        return raw.encode()
    return json.dumps({'issued': [h(i) for i in issued], 'revoked': [h(i) for i in revoked], 'complete': complete}).encode()


def static(hs, updated=NOW - 6 * 3600):
    return json.dumps({'updated': updated, 'hashes': [h(i) for i in hs]}).encode()


def fake(answers):
    """A fetch that answers by URL prefix; None stands for a 404."""
    def get(url, max_bytes, missing_ok=False):
        for prefix, body in answers.items():
            if url.startswith(prefix):
                if isinstance(body, Exception):
                    raise body
                if body is None:
                    if missing_ok:
                        return None
                    raise ll.Fail(f'{url}: HTTP 404')
                if len(body) > max_bytes:
                    raise ll.Fail('too large')
                return body
        raise AssertionError(f'unexpected fetch {url}')
    return get


def keys_file(d, keys):
    p = os.path.join(d, 'badge-keys.json')
    with open(p, 'w') as f:
        json.dump({'keys': keys}, f)
    return p


KEY = [{'kid': '0' * 16, 'x': 'A' * 43, 'status': 'active', 'not_before': 1, 'not_after': None}]


def case(name, srv, issued, revoked, want, keys=KEY, allow_growth=False, updated=NOW):
    """want is a tuple (issued ints, revoked ints), 'none' (nothing
    written), or a substring of the expected failure."""
    global bad
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, 'out')
        get = fake({ll.LISTS_URL: srv, ll.SITE_URL + 'issued.json': issued, ll.SITE_URL + 'revoked.json': revoked})
        try:
            written = ll.run(out, keys_file(d, keys), get=get, now=NOW, allow_growth=allow_growth)
        except ll.Fail as e:
            if isinstance(want, str) and want in str(e):
                return
            bad += 1
            print(f'FAIL {name}: failed with {e}, want {want}')
            return
        if isinstance(want, str):
            if want == 'none' and written == [] and not os.path.exists(out):
                return
            bad += 1
            print(f'FAIL {name}: passed (wrote {written}), want {want}')
            return
        got = []
        for n in ll.NAMES:
            with open(os.path.join(out, n), 'rb') as f:
                raw = f.read()
            o = json.loads(raw)
            if raw != ll.render(updated, o['hashes']) or o['updated'] != updated:
                bad += 1
                print(f'FAIL {name}: {n} is not in the published form')
            got.append(o['hashes'])
        exp = [[h(i) for i in sorted(want[0])], [h(i) for i in sorted(want[1])]]
        if got != exp:
            bad += 1
            print(f'FAIL {name}: wrote {got}, want {exp}')


# No key: nothing fetched (the fake would refuse every URL), nothing written.
with tempfile.TemporaryDirectory() as d:
    try:
        if ll.run(os.path.join(d, 'out'), keys_file(d, []), get=fake({})) != [] or os.path.exists(os.path.join(d, 'out')):
            bad += 1
            print('FAIL no keys: wrote files')
    except Exception as e:  # noqa: BLE001
        bad += 1
        print(f'FAIL no keys: {e}')
case('no keys, server down', ll.Fail('down'), None, None, 'none', keys=[])

# First publication.
case('first publication', server([1, 2, 3], [2]), None, None, ([1, 2, 3], [2]))
case('first publication, empty', server([]), None, None, ([], []))
case('first publication from an incomplete server', server([1], complete=False), None, None, 'first publication must come from a complete list')
case('only one file deployed', server([1]), static([1]), None, 'but not the other')
case('first publication, too many is fine', server(range(1, 40)), None, None, (range(1, 40), []))

# Growth and shrinking.
case('steady', server([1, 2, 3], [2]), static([1, 2]), static([2]), ([1, 2, 3], [2]))
case('nothing new', server([1, 2]), static([1, 2]), static([]), ([1, 2], []))
case('a new revocation', server([1, 2], [1, 2]), static([1, 2]), static([1]), ([1, 2], [1, 2]))
case('issued shrinks', server([1, 3]), static([1, 2]), static([]), 'left the server issued list')
case('revoked shrinks', server([1, 2], []), static([1, 2]), static([1]), 'a revocation is never undone')
case('incomplete server keeps the published copies', server([1, 5], [5], complete=False), static([1, 2, 3]), static([3]), ([1, 2, 3, 5], [3, 5]))
case('incomplete server, published revoked wins', server([1, 3], [], complete=False), static([1, 3]), static([3]), ([1, 3], [3]))
case('20 new in 6 hours', server(range(1, 23)), static([1, 2]), static([]), (range(1, 23), []))
case('21 new in 6 hours', server(range(1, 24)), static([1, 2]), static([]), 'new badges since')
case('6 new in 30 minutes', server(range(1, 9)), static([1, 2], updated=NOW - 1800), static([], updated=NOW - 1800), 'at most 5 are expected')
case('5 new in 30 minutes', server(range(1, 8)), static([1, 2], updated=NOW - 1800), static([], updated=NOW - 1800), (range(1, 8), []))
case('40 new in two days', server(range(1, 43)), static([1, 2], updated=NOW - 2 * 86400), static([]), (range(1, 43), []))
case('41 new in two days', server(range(1, 44)), static([1, 2], updated=NOW - 2 * 86400), static([]), 'new badges since')
case('21 new in 6 hours, allowed by hand', server(range(1, 24)), static([1, 2]), static([]), (range(1, 24), []), allow_growth=True)
case('allowed by hand still refuses a shrink', server(range(3, 24)), static([1, 2]), static([]), 'left the server issued list', allow_growth=True)
case('a deployed copy from the future', server([1]), static([1], updated=NOW + 3600), static([]), 'after now')

# The server's answer, strictly.
bad_server = [
    ('not sorted', server(raw=json.dumps({'issued': [h(2), h(1)], 'revoked': [], 'complete': True})), 'not sorted'),
    ('a duplicate', server(raw=json.dumps({'issued': [h(1), h(1)], 'revoked': [], 'complete': True})), 'listed twice'),
    ('upper case', server(raw=json.dumps({'issued': [h(10).upper()], 'revoked': [], 'complete': True})), 'lowercase hex'),
    ('63 hex', server(raw=json.dumps({'issued': [h(1)[1:]], 'revoked': [], 'complete': True})), 'lowercase hex'),
    ('a number', server(raw=json.dumps({'issued': [1], 'revoked': [], 'complete': True})), 'lowercase hex'),
    ('unicode digits', server(raw=json.dumps({'issued': ['١' * 64], 'revoked': [], 'complete': True})), 'lowercase hex'),
    ('a trailing newline in a hash', server(raw=json.dumps({'issued': [h(1) + '\n'], 'revoked': [], 'complete': True})), 'lowercase hex'),
    ('revoked not issued', server([1], [2]), 'not on the issued list'),
    ('an extra key', server(raw=json.dumps({'issued': [], 'revoked': [], 'complete': True, 'more': 1})), 'want exactly the keys'),
    ('a missing key', server(raw=json.dumps({'issued': [], 'revoked': []})), 'want exactly the keys'),
    ('a key twice', server(raw='{"issued":[],"revoked":[],"complete":true,"complete":false}'), 'given twice'),
    ('complete as text', server(raw=json.dumps({'issued': [], 'revoked': [], 'complete': 'true'})), 'complete is not'),
    ('not JSON', b'<html>', 'not JSON'),
    ('NaN', b'{"issued":[],"revoked":[],"complete":NaN}', 'not JSON'),
    ('a list', b'[]', 'want exactly the keys'),
    ('not UTF-8', b'\xff', 'not JSON'),
]
for name, srv, want in bad_server:
    case(f'server: {name}', srv, static([]), static([]), want)
case('server: too many hashes', server(range(1, ll.MAX_HASHES + 2)), None, None, 'more than')
# The course server down: the deployed lists go out again unchanged, with
# their own date, so the site still deploys; with nothing deployed yet, fail.
case('server unreachable', ll.Fail('timed out'), static([1, 2]), static([2]), ([1, 2], [2]), updated=NOW - 6 * 3600)
case('server 404', None, static([3]), static([]), ([3], []), updated=NOW - 6 * 3600)
case('server unreachable two days', ll.Fail('timed out'), static([1], updated=NOW - 2 * 86400 - 1), static([]), 'hours old')
case('server unreachable two days, by hand', ll.Fail('timed out'), static([1], updated=NOW - 3 * 86400), static([]), ([1], []), allow_growth=True, updated=NOW - 3 * 86400)
case('server unreachable, nothing published', ll.Fail('timed out'), None, None, 'timed out')
case('server unreachable, revoked not issued', ll.Fail('timed out'), static([1]), static([2]), 'not on the issued list')
case('server unreachable, bad deployed copy', ll.Fail('timed out'), static([2, 1]), static([]), 'not sorted')
case('site unreachable', server([1]), ll.Fail('site down'), static([]), 'site down')

# The deployed copies, strictly.
for name, body, want in [
    ('updated as text', json.dumps({'updated': str(NOW), 'hashes': []}).encode(), 'positive whole number'),
    ('updated true', json.dumps({'updated': True, 'hashes': []}).encode(), 'positive whole number'),
    ('updated zero', json.dumps({'updated': 0, 'hashes': []}).encode(), 'positive whole number'),
    ('an extra key', json.dumps({'updated': NOW, 'hashes': [], 'x': 1}).encode(), 'want exactly the keys'),
    ('not sorted', json.dumps({'updated': NOW, 'hashes': [h(2), h(1)]}).encode(), 'not sorted'),
]:
    case(f'deployed issued: {name}', server([1, 2]), body, static([]), want)
case('deployed revoked not issued', server([1, 2]), static([1]), static([2]), 'not on the issued list')

# allowed_growth itself.
for elapsed, want in [(0, 5), (1, 5), (3600, 5), (3601, 10), (4 * 3600, 20), (6 * 3600, 20), (86400, 20), (86401, 40)]:
    if ll.allowed_growth(elapsed) != want:
        bad += 1
        print(f'FAIL allowed_growth({elapsed}) = {ll.allowed_growth(elapsed)}, want {want}')

# fetch refuses anything but https before any request.
try:
    ll.fetch('http://learn.signalith.io/v1/lists', 10)
    bad += 1
    print('FAIL fetch over http')
except ll.Fail:
    pass

# The command line refuses unknown arguments.
if ll.main(['learn-lists.py', '--nope']) != 2:
    bad += 1
    print('FAIL unknown argument accepted')

if bad:
    sys.exit(1)
print('learn-lists: all cases pass')
