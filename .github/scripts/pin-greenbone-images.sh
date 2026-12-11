#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# Usage: .github/scripts/pin-greenbone-images.sh [-check]
# The OpenVAS add-on (deploy/docker/openvas/greenbone.yml) uses Greenbone's
# images by tag, as Greenbone's own compose file does, not by digest:
# Greenbone removes old digests within days, so a pinned image soon stops
# downloading. This checks that every tag the add-on names still resolves
# in Greenbone's registry, and prints the digest each one names today. It
# exits 1 when a tag is gone (the add-on would fail to install). -check is
# accepted for the weekly job and does the same. It needs Docker with
# buildx and Greenbone's registry (registry.community.greenbone.net). Run
# it from the repository's top folder. (The name is from when it moved
# digest pins.)
set -eu
file=deploy/docker/openvas/greenbone.yml
case "${1:-}" in
  -check | "") ;;
  *) echo "usage: pin-greenbone-images.sh [-check]" >&2; exit 2 ;;
esac

refs=$(sed -n 's#^    image: \(registry\.community\.greenbone\.net/community/[a-z0-9-]*:[a-z0-9._-]*\)$#\1#p' "$file" | sort -u)
if [ -z "$refs" ]; then
  echo "::error::no Greenbone images found in $file" >&2
  exit 1
fi
if grep -q '^    image: registry\.community\.greenbone\.net/.*@sha256:' "$file"; then
  echo "::error::$file pins a Greenbone image by digest; Greenbone removes old digests, so use the tag only" >&2
  exit 1
fi
gone=0
for ref in $refs; do
  if digest=$(docker buildx imagetools inspect "$ref" --format '{{.Manifest.Digest}}' 2>/dev/null) &&
    printf '%s\n' "$digest" | grep -qx 'sha256:[0-9a-f]\{64\}'; then
    echo "ok:   $ref ($digest)"
  else
    echo "::error::$ref no longer downloads from Greenbone's registry"
    gone=$((gone + 1))
  fi
done
if [ "$gone" -gt 0 ]; then
  echo "$gone Greenbone image tag(s) are gone: move them to the tags in Greenbone's current compose file (github.com/greenbone/docs, src/_static/compose.yaml)."
  exit 1
fi
echo "Every Greenbone image tag of the OpenVAS add-on still downloads."
