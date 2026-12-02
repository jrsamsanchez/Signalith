#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Sets up two-step sign-in for the admin signed in with the cookies in
# $COOKIES, as an admin of the Docker quick start is asked to right after
# choosing a password: a new authenticator key, then a code made from it.
# The session's cookie is renewed in $COOKIES. Needs SIGNALITH (the web
# address), SIGNALITH_CA (its CA file), COOKIES and PASSWORD (the admin's,
# for when the server asks for it again); curl, jq and python3.
set -eu
out=$(mktemp)
trap 'rm -f "$out"' EXIT
# post <path> <json>: the reply in $out, the status printed. The body
# goes through stdin (printf is built in), never a command line.
post() {
  printf '%s' "$2" | curl -s -o "$out" -w '%{http_code}' -b "$COOKIES" -c "$COOKIES" --cacert "$SIGNALITH_CA" \
    -H 'Content-Type: application/json' -d @- "$SIGNALITH$1"
}
# setup posts /api/me/mfa/setup, waiting while the server answers 503:
# just after it starts it may still be moving its users into the cluster.
setup() {
  for _ in $(seq 1 30); do
    s=$(post /api/me/mfa/setup '{}')
    [ "$s" = 503 ] || break
    sleep 2
  done
  printf '%s' "$s"
}
status=$(setup)
if [ "$status" = 403 ] && jq -e '.code == "recheck_required"' "$out" > /dev/null; then
  # Setting it up asks for the password again, unless it was just entered.
  status=$(post /api/me/recheck "$(jq -n '{password: env.PASSWORD}')")
  [ "$status" = 200 ] || { echo "recheck: $status $(cat "$out")"; exit 1; }
  status=$(setup)
fi
[ "$status" = 200 ] || { echo "setup: $status $(cat "$out")"; exit 1; }
setup=$(cat "$out")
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
status=$(post /api/me/mfa/confirm "$(jq -n --arg c "$code" '{code: $c}')")
[ "$status" = 200 ] && jq -e '.recovery_codes | length > 0' "$out" > /dev/null || { echo "confirm: $status"; exit 1; }
echo "two-step sign-in set up for the admin"
