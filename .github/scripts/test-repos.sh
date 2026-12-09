#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Builds the apt and dnf repositories from PKGDIR with a throwaway signing
# key, serves them on this machine, and installs Signalith from them in
# Ubuntu, Debian, Rocky Linux and Fedora containers, with every signature
# checked.
#   test-repos.sh PKGDIR VERSION
set -eu
pkgs=$(cd "$1" && pwd); want=$2
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d)
port=8765
url=http://127.0.0.1:$port
cleanup() { [ -z "${server:-}" ] || kill "$server" 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT

# A key with a passphrase, to test that path too.
export GNUPGHOME=$tmp/gnupg SIGNALITH_GPG_PASSPHRASE=test-passphrase
mkdir -m 700 "$GNUPGHOME"
if ! gpg --batch --quiet --pinentry-mode loopback --passphrase "$SIGNALITH_GPG_PASSPHRASE" \
  --quick-gen-key 'Signalith test <test@signalith.invalid>' rsa3072 sign 1d; then
  # Seen once on a hosted runner ("Corrupted protection") and never
  # locally: show what the next failure needs to find the cause.
  echo "Making the throwaway key failed. gpg and libgcrypt:" >&2
  gpg --version | sed -n '1,3p' >&2
  grep -m1 'model name' /proc/cpuinfo >&2 || true
  grep -m1 '^flags' /proc/cpuinfo | tr ' ' '\n' | grep -E '^(aes|avx2|avx512f|vaes|vpclmulqdq|sha_ni)$' | tr '\n' ' ' >&2 || true
  echo >&2
  exit 1
fi
# A release build signs the .rpm files with the real key, which this test
# cannot check against; drop those signatures so the repository signs the
# copies with the throwaway key, as it does unsigned CI builds.
mkdir "$tmp/packages"
cp "$pkgs"/*.deb "$pkgs"/*.rpm "$tmp/packages/"
for f in "$tmp"/packages/*.rpm; do rpmsign --delsign "$f" >/dev/null; done
"$root/deploy/repos/build.sh" "$tmp/packages" "$tmp/site" "$url"
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$tmp/site" >/dev/null 2>&1 &
server=$!
for i in $(seq 1 20); do curl -sf -o /dev/null "$url/apt/signalith.asc" && break; sleep 0.5; done

"$here/install-from-repos.sh" "$url" "$want"
echo "Signalith installs from the signed apt and dnf repositories."
