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
# A server that just started answers 503 for a moment while it moves its
# users to the other servers' store: that is tried again, for up to two
# minutes.
post() {
  i=0
  while :; do
    st=$(printf '%s' "$2" | curl -s -o "$out" -w '%{http_code}' -b "$COOKIES" -c "$COOKIES" --cacert "$SIGNALITH_CA" \
      -H 'Content-Type: application/json' -d @- "$SIGNALITH$1")
    i=$((i + 1))
    [ "$st" = 503 ] && [ "$i" -lt 40 ] || break
    sleep 3
  done
  echo "$st"
}
# setup starts setting it up and prints the code from the app for it.
setup() {
  status=$(post /api/me/mfa/setup '{}')
  if [ "$status" = 403 ] && jq -e '.code == "recheck_required"' "$out" > /dev/null; then
    # Setting it up asks for the password again, unless it was just entered.
    status=$(post /api/me/recheck "$(jq -n '{password: env.PASSWORD}')")
    [ "$status" = 200 ] || { echo "recheck: $status $(cat "$out")" >&2; exit 1; }
    status=$(post /api/me/mfa/setup '{}')
  fi
  [ "$status" = 200 ] || { echo "setup: $status $(cat "$out")" >&2; exit 1; }
  # The key goes through the environment, never a command line.
  KEY=$(jq -r .secret "$out") python3 -c '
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
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000))'
}
code=$(setup)
status=$(post /api/me/mfa/confirm "$(jq -n --arg c "$code" '{code: $c}')")
# A set-up started as the server moved its users is started again once.
if [ "$status" = 409 ] && jq -e '.code == "mfa_no_setup"' "$out" > /dev/null; then
  echo "confirm: $status $(cat "$out"); starting again"
  code=$(setup)
  status=$(post /api/me/mfa/confirm "$(jq -n --arg c "$code" '{code: $c}')")
fi
[ "$status" = 200 ] && jq -e '.recovery_codes | length > 0' "$out" > /dev/null || { echo "confirm: $status $(cat "$out")"; exit 1; }
echo "two-step sign-in set up for the admin"
