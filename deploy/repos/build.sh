#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Builds Signalith's signed apt and dnf package repositories from .deb and
# .rpm packages.
#
#   deploy/repos/build.sh PKGDIR OUTDIR URL
#
# PKGDIR holds the packages, OUTDIR gets apt/ and rpm/, and URL is where
# OUTDIR will be served (https://signalith.io for the published repos). The
# signing key is the secret key in gpg's keyring (GNUPGHOME); set
# SIGNALITH_GPG_PASSPHRASE when it has a passphrase. Needs gpg,
# apt-ftparchive (apt-utils), createrepo_c and rpmsign.
#
# apt checks the signed Release file; dnf checks the signed repository
# metadata and each package's own signature, so .rpm packages that are not
# signed yet (releases made before the key existed) are signed here. The
# Website workflow passes only packages that .github/scripts/repo-packages.sh
# checked against their release's build provenance.
set -eu
pkgs=${1:?usage: build.sh PKGDIR OUTDIR URL}
out=${2:?usage: build.sh PKGDIR OUTDIR URL}
url=${3:?usage: build.sh PKGDIR OUTDIR URL}
url=${url%/}
pkgs=$(cd "$pkgs" && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

key=$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')
[ -n "$key" ] || { echo "no secret key in the gpg keyring"; exit 1; }
printf '%s' "${SIGNALITH_GPG_PASSPHRASE:-}" > "$work/passphrase"
sign() {
  gpg --batch --yes --pinentry-mode loopback --passphrase-file "$work/passphrase" --local-user "$key" "$@"
}

# apt: https://signalith.io/apt stable main
apt=$out/apt
mkdir -p "$apt/pool/main"
cp "$pkgs"/*.deb "$apt/pool/main/"
for arch in amd64 arm64; do
  dir=$apt/dists/stable/main/binary-$arch
  mkdir -p "$dir"
  (cd "$apt" && apt-ftparchive --arch "$arch" packages pool/main) > "$dir/Packages"
  gzip -9nk "$dir/Packages"
done
# Valid-Until: apt refuses a copy of the repository older than 14 days, so
# whoever could serve an old, signed copy cannot hold clients on an old
# release for longer than that. The Website workflow rebuilds and signs the
# repositories twice a week (and after each release), so even two failed
# runs in a row leave several days to fix it; the Package repositories workflow
# (install-from-repos.sh) fails once a rebuild is overdue, before apt would.
# Do not make this shorter than twice the rebuild interval.
# apt-ftparchive does not write the field itself, so it goes in after Date.
built=$(date -u +%s)
valid_until=$(LC_ALL=C date -u -d "@$((built + 14 * 86400))" '+%a, %d %b %Y %H:%M:%S UTC')
(cd "$apt/dists/stable" && apt-ftparchive \
  -o APT::FTPArchive::Release::Origin=Signalith \
  -o APT::FTPArchive::Release::Label=Signalith \
  -o APT::FTPArchive::Release::Suite=stable \
  -o APT::FTPArchive::Release::Codename=stable \
  -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
  -o APT::FTPArchive::Release::Components=main \
  -o APT::FTPArchive::Release::Description="Signalith packages" \
  release . > "$work/Release")
awk -v v="$valid_until" '{ print } /^Date: / { print "Valid-Until: " v }' "$work/Release" > "$work/Release.valid"
[ "$(grep -c '^Valid-Until: ' "$work/Release.valid")" = 1 ] || { echo "the Release file has no single Valid-Until line"; exit 1; }
mv "$work/Release.valid" "$apt/dists/stable/Release"
sign --clearsign -o "$apt/dists/stable/InRelease" "$apt/dists/stable/Release"
sign --armor --detach-sign -o "$apt/dists/stable/Release.gpg" "$apt/dists/stable/Release"
gpg --batch --armor --export "$key" > "$apt/signalith.asc"

# dnf, yum and zypper: https://signalith.io/rpm
rpm=$out/rpm
mkdir -p "$rpm/packages"
cp "$pkgs"/*.rpm "$rpm/packages/"
cp "$apt/signalith.asc" "$rpm/signalith.asc"
for f in "$rpm"/packages/*.rpm; do
  if [ "$(rpm -qp --nosignature --qf '%{RSAHEADER:pgpsig}' "$f" 2>/dev/null)" = "(none)" ]; then
    rpmsign --define "_gpg_name $key" \
      --define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file $work/passphrase" \
      --addsign "$f" >/dev/null
  fi
done
# dnf, yum and zypper have nothing like apt's Valid-Until: they accept any
# repomd.xml with a good signature, however old. The signed repomd.xml
# carries the build time as its revision, so its age can be checked
# (install-from-repos.sh does), and metadata_expire makes dnf and yum fetch
# it again after 6 hours instead of dnf's 48, so a client is never more than
# that behind what signalith.io serves. Neither stops a replay of an old,
# signed copy by whoever controls what the client downloads; the Security
# page's Package repository check (internal/security/repo.go) reads the
# revision of the copy the server's dnf, yum or zypper last accepted and
# says when it is more than 14 days old, as apt would (SH-26).
createrepo_c --quiet --revision "$built" "$rpm"
sign --armor --detach-sign -o "$rpm/repodata/repomd.xml.asc" "$rpm/repodata/repomd.xml"
cat > "$rpm/signalith.repo" <<REPO
[signalith]
name=Signalith
baseurl=$url/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$url/rpm/signalith.asc
metadata_expire=6h
REPO

# A page for each folder, which a browser or search engine opening
# https://signalith.io/apt/ would otherwise get as 403 Forbidden. It points to
# the install steps and asks search engines not to list it.
page() {
  cat > "$1/index.html" <<PAGE
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, follow">
<title>Signalith $2 repository</title>
</head>
<body>
<h1>Signalith $2 repository</h1>
<p>This folder is the signed $2 repository for <a href="$url/">Signalith</a>. To use it, follow
<a href="$url/docs/install-packages/">Install from packages</a>.</p>
</body>
</html>
PAGE
}
page "$apt" apt
page "$rpm" "dnf, yum and zypper"

echo "Built the apt and rpm repositories in $out, signed with $key."
