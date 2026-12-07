#!/usr/bin/env python3
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Builds the Signalith Fundamentals pages (site/learn/) and their lab files.

    python3 tools/learn/build.py            write the pages
    python3 tools/learn/build.py --check    fail if a page differs from what is committed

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
import landing, m1, m2, m3, m4, m5, m6  # noqa: E402,F401  (each builds its page on import)


def outputs():
    landing.build()
    files = {os.path.join('site', k): v for k, v in learnlib.PAGES.items()}
    lines = vpn.build()
    files['site/learn/files/northwind-vpn.log'] = '\n'.join(lines) + '\n'
    files['site/learn/files/northwind-vpn.jsonl'] = ''.join(json.dumps({'log': l}) + '\n' for l in lines)
    files['tools/learn/answers.json'] = json.dumps(learnlib.ANSWERS, indent=2, sort_keys=True) + '\n'
    return files


def main():
    check = '--check' in sys.argv[1:]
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
