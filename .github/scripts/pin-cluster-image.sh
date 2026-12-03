#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# Usage: .github/scripts/pin-cluster-image.sh VERSION
# Points the load balancer lab (deploy/docker/docker-compose.cluster.yml)
# at a published release's image by digest, IMAGE:VERSION@DIGEST (SH-37),
# reading the digest the release locked its Docker quick start to: the
# signalith-VERSION-docker.tar.gz on the Releases page, checked against
# the release's SHA256SUMS. Run it from the repository's top folder after
# the Release workflow published VERSION, and commit the change. Check the
# release's SHA256SUMS signature first (docs/install-packages.md, "Check a
# download") if you do not trust the connection to GitHub.
set -eu
version=${1:?usage: pin-cluster-image.sh VERSION}
version=${version#v}
# The whole of it, not a prefix: it goes into URLs, a file name and sed.
if ! printf '%s\n' "$version" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?' ||
  [ "$(printf '%s\n' "$version" | wc -l)" -ne 1 ]; then
  echo "pin-cluster-image.sh: $version is not like 1.2.3" >&2; exit 1
fi
repo=https://github.com/jrsamsanchez/Signalith/releases/download/v$version
file=deploy/docker/docker-compose.cluster.yml
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/SHA256SUMS" "$repo/SHA256SUMS"
curl -fsSL -o "$tmp/signalith-$version-docker.tar.gz" "$repo/signalith-$version-docker.tar.gz"
(cd "$tmp" && grep " signalith-$version-docker.tar.gz\$" SHA256SUMS | sha256sum -c -)
pinned=$(tar -xzOf "$tmp/signalith-$version-docker.tar.gz" "signalith-$version-docker/deploy/docker/docker-compose.yml" |
  sed -n 's#^ *image: \(ghcr.io/jrsamsanchez/signalith:'"$version"'@sha256:[0-9a-f]\{64\}\)$#\1#p' | sort -u)
if [ -z "$pinned" ] || [ "$(printf '%s\n' "$pinned" | wc -l)" -ne 1 ]; then
  echo "pin-cluster-image.sh: the release's quick start does not lock one image by digest" >&2; exit 1
fi
sed -i "s#\${SIGNALITH_IMAGE:-ghcr.io/jrsamsanchez/signalith:[^}]*}#\${SIGNALITH_IMAGE:-$pinned}#" "$file"
n=$(grep -cF "\${SIGNALITH_IMAGE:-$pinned}" "$file")
[ "$n" -ge 3 ] || { echo "pin-cluster-image.sh: $file has $n images locked to $pinned, expected 3" >&2; exit 1; }
echo "$file now runs $pinned"
