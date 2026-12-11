#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# Gives the scanner a keyring that trusts only Greenbone's Community Feed
# integrity key, before the scanner starts. openvasd and ospd-openvas
# accept vulnerability tests signed by the keys in their keyring. The
# gpg-data image ships one, but Greenbone's images are not pinned
# (Greenbone removes old digests), so that keyring comes from the same
# registry as the tests it is meant to vouch for, and it holds more than
# one key. So this takes only the key with the fingerprint below out of
# gpg-data's keyring (/signalith/gpg-data, read-only), imports it into a
# new keyring of its own (/etc/openvas/gnupg, the feed_key_vol volume the
# scanners mount read-only) with ultimate trust, and checks that the new
# keyring holds exactly that key. If gpg-data has no such key, it exits 1
# and the scanner does not start (fail closed). If Greenbone ever rotates
# the key, this fails until FEED_KEY is updated from Greenbone's
# documentation.
set -eu

# The Greenbone Community Feed integrity key, as published in Greenbone's
# Community Edition documentation ("Importing the Greenbone Signing Key"
# and "Setting up an OpenPGP keyring", which import
# https://www.greenbone.net/GBCommunitySigningKey.asc and give it ultimate
# trust by this fingerprint):
# https://greenbone.github.io/docs/latest/22.4/source-build/index.html
FEED_KEY=8AE4BE429B60A59B311C2E739823FAA60ED1E580

source=/signalith/gpg-data
out=/etc/openvas/gnupg
fail() {
  echo "feed key check: $*" >&2
  echo "feed key check: the scanner will not start. See https://signalith.io/docs/docker/#adding-openvas-for-deeper-scans" >&2
  exit 1
}
command -v gpg >/dev/null 2>&1 || fail "gpg is not in this image"
[ -d "$source" ] || fail "no keyring at $source (gpg-data did not run)"
[ -d "$out" ] || fail "no folder for the scanner's keyring at $out"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# gpg needs to write lock files, and gpg-data's keyring stays read-only.
# Only its key files are read: its gpg.conf and trust database are not.
mkdir -m 700 "$tmp/src" "$tmp/new"
for f in pubring.kbx pubring.gpg; do
  [ -f "$source/$f" ] && cp "$source/$f" "$tmp/src/$f"
done
g() { home=$1; shift; gpg --homedir "$home" --batch --no-autostart --no-options --with-colons "$@" 2>/dev/null; }
primaries() { g "$1" --fingerprint | awk -F: '$1 == "pub" { p = 1; next } $1 == "fpr" && p { print $10 } { p = 0 }'; }

found=$(primaries "$tmp/src")
for k in $found; do
  [ "$k" = "$FEED_KEY" ] && continue
  # Shown, not used: a key's name and dates are whatever its maker wrote.
  echo "feed key check: not used, gpg-data also holds $k ($(g "$tmp/src" --list-keys "$k" | awk -F: '$1 == "uid" { print $10; exit }'))"
done
echo "$found" | grep -qx "$FEED_KEY" || fail "gpg-data's keyring does not hold $FEED_KEY, Greenbone's Community Feed integrity key"

g "$tmp/src" --export "$FEED_KEY" >"$tmp/feed-key.gpg"
g "$tmp/new" --import "$tmp/feed-key.gpg" || fail "could not import $FEED_KEY"
[ "$(primaries "$tmp/new")" = "$FEED_KEY" ] || fail "the new keyring does not hold exactly $FEED_KEY"
echo "$FEED_KEY:6:" | gpg --homedir "$tmp/new" --batch --no-autostart --no-options --import-ownertrust 2>/dev/null ||
  fail "could not trust $FEED_KEY"
gpg --homedir "$tmp/new" --batch --no-autostart --no-options --check-trustdb >/dev/null 2>&1 || true

# Replace what the scanners read. Public keys only, so readable by all:
# the scanners run as gvmd's user, not root.
find "$out" -mindepth 1 -delete
for f in pubring.kbx pubring.gpg trustdb.gpg; do
  [ -f "$tmp/new/$f" ] && cp "$tmp/new/$f" "$out/$f" && chmod 644 "$out/$f"
done
chmod 755 "$out"
[ "$(primaries "$out")" = "$FEED_KEY" ] || fail "the scanner's keyring at $out does not hold exactly $FEED_KEY"
echo "feed key check: the scanner's keyring holds only Greenbone's Community Feed integrity key ($FEED_KEY), with ultimate trust"
