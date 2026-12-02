#!/usr/bin/env python3
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Make internal/users/common-passwords.txt.gz, the list of common passwords
that new passwords are checked against (users.CheckNewPassword).

Usage: common-passwords.py OUT.gz LIST.txt [LIST.txt ...]

The lists come from SecLists (MIT License, see NOTICE):
Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt and
Passwords/Common-Credentials/10k-most-common.txt.

Entries are kept in NFKC and lower case. An entry the Go check refuses
anyway through another entry (password1 through password, p@ssw0rd
through password) is left out, and so is a short one that can never
match. The folding here must stay the same as in passwordcheck.go.
"""
import gzip
import sys
import unicodedata

MIN_LENGTH = 8  # users.minKeptPasswordLength, the minimum when the list was made
MIN_BASE = 4    # minCommonBase in passwordcheck.go
FOLD = {'@': 'a', '4': 'a', '0': 'o', '3': 'e', '5': 's', '$': 's', '7': 't', '!': 'i'}


def fold(s, one):
    return ''.join(one if c == '1' else FOLD.get(c, c) for c in s)


def strip_tail(s):
    i = len(s)
    while i > 0 and not s[i - 1].isalpha():
        i -= 1
    return s[:i]


def derived(lower):
    """The forms of lower, other than itself, that the Go check looks up."""
    out = set()
    for x in (lower, strip_tail(lower)):
        for y in (x, fold(x, 'i'), fold(x, 'l')):
            if len(y) >= MIN_BASE:
                out.add(y)
    out.discard(lower)
    return out


def can_match(e):
    """Whether some password the length rules allow can find e."""
    if len(e) >= MIN_LENGTH:
        return True
    # Shorter entries are found only as a stripped and folded form, which
    # ends with a letter and has no characters left to fold.
    return e[-1].isalpha() and '1' not in e and not any(c in FOLD for c in e)


def main():
    out, sources = sys.argv[1], sys.argv[2:]
    entries = set()
    for path in sources:
        with open(path, encoding='utf-8', errors='replace') as f:
            for line in f:
                e = unicodedata.normalize('NFKC', line.strip()).lower()
                if len(e) >= MIN_BASE and '�' not in e and can_match(e):
                    entries.add(e)
    # Entries with fewer characters to strip or fold go first, so the
    # entry another is found through is always kept.
    kept = set()
    for e in sorted(entries, key=lambda e: (sum(not c.isalpha() for c in e), len(e), e)):
        if not derived(e) & kept:
            kept.add(e)
    data = ''.join(e + '\n' for e in sorted(kept)).encode('utf-8')
    with open(out, 'wb') as f:
        with gzip.GzipFile(filename='', mode='wb', fileobj=f, compresslevel=9, mtime=0) as g:
            g.write(data)
    print(f'{len(entries)} entries, {len(kept)} kept, {len(data)} bytes')


if __name__ == '__main__':
    main()
