#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# Fails when the osquery version the Windows and macOS agent installers
# pin by hand (deploy/agent/install.ps1, deploy/agent/install-macos.sh)
# falls behind osquery's releases (SH-38). Linux installs take osquery
# from osquery's own signed repository and need no pin.
#
# It reads osquery's release tags with git ls-remote (no API token) and
# fails when the newest X.Y.Z tag is more than MAX_MINOR_LAG minor
# versions (default 1) or any major version ahead of the pin, so that a
# release a day old does not fail it: move the pin once a release has
# been out a couple of weeks. To move it, change both files and
# deploy/agent_macos_test.go, and check the new MSI and package install
# (the installers check osquery's Authenticode signature on Windows and
# its Apple team ID on macOS, not a checksum).
#
# Usage: .github/scripts/check-osquery-pin.sh [repo root]
set -eu
root=${1:-.}
lag=${MAX_MINOR_LAG:-1}
win=$(sed -n 's/^\$OsqueryVersion = "\([0-9.]*\)".*/\1/p' "$root/deploy/agent/install.ps1")
mac=$(sed -n 's/^OSQUERY_VERSION=\([0-9.]*\).*/\1/p' "$root/deploy/agent/install-macos.sh")
if [ -z "$win" ] || [ -z "$mac" ]; then
  echo "could not read the pinned osquery version (install.ps1: '$win', install-macos.sh: '$mac')" >&2
  exit 2
fi
if [ "$win" != "$mac" ]; then
  echo "install.ps1 pins osquery $win but install-macos.sh pins $mac; pin the same version" >&2
  exit 1
fi
latest=$(git ls-remote --tags --refs https://github.com/osquery/osquery |
  sed -n 's#.*refs/tags/\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$#\1#p' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
if [ -z "$latest" ]; then
  echo "could not list osquery's release tags" >&2
  exit 2
fi
pmaj=${win%%.*}; rest=${win#*.}; pmin=${rest%%.*}
lmaj=${latest%%.*}; rest=${latest#*.}; lmin=${rest%%.*}
echo "osquery pinned: $win; newest release tag: $latest"
if [ "$lmaj" -gt "$pmaj" ] || { [ "$lmaj" -eq "$pmaj" ] && [ "$lmin" -gt $((pmin + lag)) ]; }; then
  echo "the pinned osquery $win is more than $lag minor version(s) behind $latest: move the pin (see the top of this script)" >&2
  exit 1
fi
