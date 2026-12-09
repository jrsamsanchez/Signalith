#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# Usage: .github/scripts/pin-greenbone-images.sh [-check]
# The Docker quick start's OpenVAS add-on (deploy/docker/openvas/greenbone.yml)
# pins each Greenbone image as NAME:TAG@DIGEST. Greenbone publishes new
# digests under the same tags: engine fixes for gvmd and the scanner, and
# each day's feed of vulnerability tests. This moves every pin to the
# digest its tag names now. With -check it changes nothing and prints the
# pins that are behind with the diff that would move them; it exits 1
# only when a program image (gvmd, the scanner, PostgreSQL, Redis) is
# behind, since the feed images move every day and their update can wait
# for the next weekly bump. It needs Docker with buildx and Greenbone's registry
# (registry.community.greenbone.net). Run it from the repository's top
# folder; after a change, the Greenbone OpenVAS workflow on the pull
# request scans with the new images.
set -eu
file=deploy/docker/openvas/greenbone.yml
check=false
case "${1:-}" in
  -check) check=true ;;
  "") ;;
  *) echo "usage: pin-greenbone-images.sh [-check]" >&2; exit 2 ;;
esac

tmp=$(mktemp)
trap 'rm -f "$tmp" "$tmp.new"' EXIT
cp "$file" "$tmp"
behind=0
engine=0
for ref in $(sed -n 's#^    image: \(registry\.community\.greenbone\.net/community/[a-z0-9-]*:[a-z0-9._-]*\)@sha256:[0-9a-f]\{64\}$#\1#p' "$file" | sort -u); do
  old=$(grep -m1 -o "$ref@sha256:[0-9a-f]\{64\}" "$file")
  new=$(docker buildx imagetools inspect "$ref" --format '{{.Manifest.Digest}}')
  # Exactly a digest, nothing else: it goes into sed below.
  if ! printf '%s\n' "$new" | grep -qx 'sha256:[0-9a-f]\{64\}' || [ "$(printf '%s\n' "$new" | wc -l)" -ne 1 ]; then
    echo "pin-greenbone-images.sh: no valid digest for $ref" >&2; exit 2
  fi
  if [ "$old" != "$ref@$new" ]; then
    behind=$((behind + 1))
    case "$ref" in
      */vulnerability-tests:* | */notus-data:* | */scap-data:* | */cert-bund-data:* | */dfn-cert-data:* | */data-objects:* | */report-formats:* | */gpg-data:*) ;;
      *) engine=$((engine + 1)) ;;
    esac
    echo "behind: $old"
    echo "   now: $ref@$new"
    sed "s#$old#$ref@$new#" "$tmp" >"$tmp.new" && mv "$tmp.new" "$tmp"
  fi
done

if [ "$behind" -eq 0 ]; then
  echo "Every Greenbone image is pinned to its tag's current digest."
  exit 0
fi
if $check; then
  echo "$behind Greenbone image(s) have newer digests. Run .github/scripts/pin-greenbone-images.sh and commit the change."
  echo "The diff it makes:"
  diff -u "$file" "$tmp" || true
  if [ "$engine" -gt 0 ]; then
    echo "::error::$engine Greenbone program image(s) are behind: bump them now for their fixes."
    exit 1
  fi
  exit 0
fi
cp "$tmp" "$file"
echo "Moved $behind pin(s) in $file."
