#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Sets up two-step sign-in for the admin signed in with the cookies in
# $COOKIES, as an admin of the Docker quick start is asked to right after
# choosing a password: a new authenticator key, then a code made from it.
# The session's cookie is renewed in $COOKIES. Needs SIGNALITH (the web
# address), SIGNALITH_CA (its CA file) and COOKIES; curl, jq and python3.
set -eu
setup=$(curl -sf -b "$COOKIES" -c "$COOKIES" --cacert "$SIGNALITH_CA" -H 'Content-Type: application/json' \
  -d '{}' "$SIGNALITH/api/me/mfa/setup")
# The key goes through the environment, never a command line.
code=$(KEY=$(printf '%s' "$setup" | jq -r .secret) python3 -c '
import base64, hashlib, hmac, os, struct, time
k = os.environ["KEY"].replace(" ", "").upper()
k = base64.b32decode(k + "=" * (-len(k) % 8))
step = int(time.time()) // 30
# A code from the next step, if this one is about to end.
if 30 - int(time.time()) % 30 < 3:
    step += 1
    time.sleep(3)
h = hmac.new(k, struct.pack(">Q", step), hashlib.sha1).digest()
o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000))')
jq -n --arg c "$code" '{code: $c}' |
  curl -sf -b "$COOKIES" -c "$COOKIES" --cacert "$SIGNALITH_CA" -H 'Content-Type: application/json' \
    -d @- "$SIGNALITH/api/me/mfa/confirm" | jq -e '.recovery_codes | length > 0' > /dev/null
echo "two-step sign-in set up for the admin"
