#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# Checks the key that the scanner trusts for Greenbone's feed before the
# scanner starts. The gpg-data image puts a GnuPG keyring in gpg_data_vol,
# and openvasd and ospd-openvas accept vulnerability tests signed by the
# keys in it. Greenbone's images are not pinned (Greenbone removes old
# digests), so that keyring comes from the same registry as the tests it
# is meant to vouch for. This makes it a fixed anchor: the keyring must
# hold exactly one key, Greenbone's Community Feed integrity key, and
# nothing else may be trusted. Otherwise this exits 1 and the scanner does
# not start (fail closed). If Greenbone ever rotates the key, this fails
# until FEED_KEY below is updated from Greenbone's documentation.
set -eu

# The Greenbone Community Feed integrity key, as published in Greenbone's
# Community Edition documentation ("Importing the Greenbone Signing Key"
# and "Setting up an OpenPGP keyring", which import
# https://www.greenbone.net/GBCommunitySigningKey.asc and give it ultimate
# trust by this fingerprint):
# https://greenbone.github.io/docs/latest/22.4/source-build/index.html
FEED_KEY=8AE4BE429B60A59B311C2E739823FAA60ED1E580

keyring=/etc/openvas/gnupg
fail() {
  echo "feed key check: $*" >&2
  echo "feed key check: the scanner will not start. See https://signalith.io/docs/docker/#adding-openvas-for-deeper-scans" >&2
  exit 1
}
command -v gpg >/dev/null 2>&1 || fail "gpg is not in this image"
[ -d "$keyring" ] || fail "no keyring at $keyring (gpg-data did not run)"

# Options that change what the scanner trusts beyond the keyring's keys.
for conf in "$keyring/gpg.conf" "$keyring/common.conf"; do
  if [ -f "$conf" ] && grep -Eq '^[[:space:]]*(trust-model|keyring|primary-keyring|no-default-keyring)([[:space:]]|$)' "$conf"; then
    fail "$conf sets trust-model or keyring options"
  fi
done

# gpg needs to write lock files, and the keyring stays read-only.
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
cp -R "$keyring/." "$home/"
chmod 700 "$home"
g() { gpg --homedir "$home" --batch --no-autostart --with-colons "$@" 2>/dev/null; }

keys=$(g --fingerprint | awk -F: '$1 == "pub" { p = 1; next } $1 == "fpr" && p { print $10 } { p = 0 }')
[ -n "$keys" ] || fail "the keyring holds no key"
if [ "$keys" != "$FEED_KEY" ]; then
  g --list-keys | awk -F: '$1 == "pub" || $1 == "fpr" || $1 == "uid" { print "feed key check: keyring " $1 ": " ($1 == "fpr" ? $10 : $1 == "uid" ? $10 : $5 " created " $6 " expires " $7) }' >&2
fi
[ "$keys" = "$FEED_KEY" ] || fail "the keyring holds $(echo "$keys" | tr '\n' ' ')but only $FEED_KEY, Greenbone's Community Feed integrity key, is expected"
[ -z "$(g --list-secret-keys | grep '^sec' || true)" ] || fail "the keyring holds a secret key"
trusted=$(gpg --homedir "$home" --batch --no-autostart --export-ownertrust 2>/dev/null | grep -v '^#' | cut -d: -f1 | grep . || true)
for t in $trusted; do
  [ "$t" = "$FEED_KEY" ] || fail "the keyring trusts $t, which is not Greenbone's feed key"
done
echo "feed key check: the keyring holds only Greenbone's Community Feed integrity key ($FEED_KEY)"
