#!/usr/bin/env python3
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Builds the Signalith Fundamentals pages (site/learn/) and their lab files.

    python3 tools/learn/build.py            write the pages
    python3 tools/learn/build.py --check    fail if a page differs from what is committed
    python3 tools/learn/build.py --print site/learn/index.html    print one built file

It also writes tools/learn/answers.json, the accepted lab answers, which the
repository's tests compare with the pages and with the sample data.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import learnlib  # noqa: E402
import vpn  # noqa: E402
import badge, landing, m1, m2, m3, m4, m5, m6  # noqa: E402,F401  (each module builds its page on import)


def outputs():
    landing.build()
    badge.build()
    files = {os.path.join('site', k): v for k, v in learnlib.PAGES.items()}
    lines = vpn.build()
    files['site/learn/files/northwind-vpn.log'] = '\n'.join(lines) + '\n'
    files['site/learn/files/northwind-vpn.jsonl'] = ''.join(json.dumps({'log': l}) + '\n' for l in lines)
    files['tools/learn/answers.json'] = json.dumps(learnlib.ANSWERS, indent=2, sort_keys=True) + '\n'
    # The published copy of the course pass keys, for anyone who wants to
    # compare it with what the sign-up server reports.
    files['site/learn/pass-keys.json'] = json.dumps({'keys': learnlib.PASS_KEYS}, indent=2) + '\n'
    # The badge signing keys, read by the badge check page (site/learn/badge/).
    files['site/learn/badge-keys.json'] = json.dumps({'keys': learnlib.BADGE_KEYS}, indent=2) + '\n'
    files['tools/learn/norm_cases.json'] = json.dumps(norm_cases(), indent=1, ensure_ascii=False) + '\n'
    return files


# Typed answers, in the forms people really type, with what the Python rules
# make of each. normcheck.mjs runs the page's JavaScript rules over the same
# inputs, so the two cannot drift apart unnoticed.
NORM_INPUTS = [
    '16', '16.', '16 failures', 'count=16', '１６', '1,024', 'nine', '90.0', '-3',
    'bob.okafor', 'CORP\\bob.okafor', 'bob.okafor@corp.example', 'user=bob.okafor', '\u201cbob.okafor\u201d.',
    'ws-fin-07', 'ws-fin-07.corp.example', '\\\\ws-fin-07', 'https://ws-fin-07', '192.0.2.26',
    'kqzvtrwplmnxab.example.', 'http://kqzvtrwplmnxab.example/x', '198.51.100.23:443', 'src=198.51.100.23',
    'T1003.001', 't1003.001 LSASS Memory', 'T1003', 'technique T1490',
    'C:\\ProgramData\\SyncSvc\\', 'C:/ProgramData/SyncSvc', 'c:\\windows\\system32\\powershell.exe', 'powershell.exe',
    'Q3-forecast.xlsx', 'role=analyst', 'an analyst', 'sessions_ended', 'user disabled', '"Password changed"',
    'two-step sign-in turned on', 'device_time', 'device_time=*', 'auth-password-spray', 'Get-BackupJob', '  ', '',
]


def norm_cases():
    return [{'kind': k, 'input': v, 'want': learnlib.NORM[k](v)} for k in sorted(learnlib.NORM) for v in NORM_INPUTS]


def main():
    check = '--check' in sys.argv[1:]
    if '--print' in sys.argv[1:]:
        # One built file on standard output, nothing written (used by tests).
        sys.stdout.write(outputs()[sys.argv[sys.argv.index('--print') + 1]])
        return
    stale = []
    for rel, text in sorted(outputs().items()):
        path = os.path.join(ROOT, rel)
        if check:
            try:
                with open(path, encoding='utf-8', newline='') as f:
                    if f.read() != text:
                        stale.append(rel)
            except FileNotFoundError:
                stale.append(rel)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
    if stale:
        print('Out of date; run python3 tools/learn/build.py:\n  ' + '\n  '.join(stale))
        sys.exit(1)


if __name__ == '__main__':
    main()
