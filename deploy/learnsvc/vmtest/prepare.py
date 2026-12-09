#!/usr/bin/env python3
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Makes the test VM's cloud config from deploy/learnsvc/cloud-init.yaml.

    prepare.py <version> <ok|wrongkey> > user-data

The file is changed as text, so everything else stays byte for byte what an
owner pastes. The changes, all of them:
  - LEARNSVC is the version under test (a pseudo-version of this commit).
  - Caddy makes its own certificate instead of asking Let's Encrypt, which
    could not reach the VM and counts failed requests for the real name.
  - checks.sh and a unit that runs it again after the reboot are added, and
    run once after the first-boot script.
  - wrongkey: the pinned Caddy key fingerprint is changed, so first boot
    must stop at that step.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def once(text, old, new):
    if text.count(old) != 1:
        sys.exit(f'prepare.py: expected one {old!r} in cloud-init.yaml, found {text.count(old)}')
    return text.replace(old, new)


def main():
    version, mode = sys.argv[1], sys.argv[2]
    if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?', version) or mode not in ('ok', 'wrongkey'):
        sys.exit(__doc__)
    text = open(os.path.join(HERE, '..', 'cloud-init.yaml'), encoding='utf-8').read()
    text, n = re.subn(r'(?m)^(      LEARNSVC=)v[0-9A-Za-z.+-]+$', lambda m: m.group(1) + version, text)
    if n != 1:
        sys.exit('prepare.py: no LEARNSVC line in cloud-init.yaml')
    text = once(text, '''          issuer acme {
            disable_http_challenge
          }
''', '''          issuer internal
''')
    if mode == 'wrongkey':
        text = once(text, '= 65760C51EDEA2017CEA2CA15155B6D79CA56EA34', '= 0000000000000000000000000000000000000000')
    checks = open(os.path.join(HERE, 'checks.sh'), encoding='utf-8').read()
    added = '''  - path: /usr/local/sbin/learnsvc-vmtest
    permissions: "0700"
    content: |
''' + ''.join(('      ' + line).rstrip() + '\n' for line in checks.splitlines()) + '''  - path: /etc/systemd/system/learnsvc-vmtest.service
    content: |
      [Unit]
      Description=learnsvc VM test, after the reboot
      After=multi-user.target
      [Service]
      Type=oneshot
      ExecStart=/usr/local/sbin/learnsvc-vmtest boot2
      [Install]
      WantedBy=multi-user.target
'''
    text = once(text, 'runcmd:\n  - [/usr/local/sbin/learnsvc-firstboot]\n',
                added + 'runcmd:\n  - [/usr/local/sbin/learnsvc-firstboot]\n  - [/usr/local/sbin/learnsvc-vmtest, '
                + ('boot1' if mode == 'ok' else 'wrongkey') + ']\n')
    sys.stdout.write(text)


if __name__ == '__main__':
    main()
