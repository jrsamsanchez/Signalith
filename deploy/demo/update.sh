#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Updates a Signalith public demo (docs/demo.md) to the newest build of
# main, but only to an image whose Sigstore signature says this project's
# "Image (main)" workflow built it from the main branch. The demo then runs
# that image by its digest, so what runs is exactly what was checked. When
# the check fails, the demo keeps running the image it has and this script
# exits with an error, which `systemctl status signalith-demo-update` shows.
#
# The new commits of main are checked first too: the demo moves to them
# only when GitHub signed each one (main changes only through pull requests merged on
# GitHub, which signs each one with its web-flow key), so the compose files
# the demo runs come from main and nowhere else.
#
# The daily signalith-demo-update timer (deploy/demo/cloud-init.yaml) runs
# it from /opt/Signalith. It needs cosign (cloud-init installs a pinned copy
# as /usr/local/bin/cosign) and gpg.
set -eu

repo=ghcr.io/jrsamsanchez/signalith
identity=https://github.com/jrsamsanchez/Signalith/.github/workflows/image-main.yml@refs/heads/main
issuer=https://token.actions.githubusercontent.com
compose="docker compose -f deploy/docker/docker-compose.yml -f deploy/demo/docker-compose.demo.yml"
# GitHub's commit signing key (https://github.com/web-flow.gpg), kept in a
# keyring of its own. The check below needs its fingerprint to end in this.
webflow_key=B5690EEEBB952194
gnupghome=/var/lib/signalith-demo/gnupg

# Everything runs from a function, so the shell has read the whole script
# before the merge below can replace this file.
main() {
  cd "$(dirname "$0")/../.."
  if [ ! -s "$gnupghome/pubring.kbx" ]; then
    mkdir -p "$gnupghome" && chmod 700 "$gnupghome"
    curl -fsSL https://github.com/web-flow.gpg | GNUPGHOME=$gnupghome gpg --batch --quiet --import
  fi
  git fetch --quiet origin main
  # Every new commit, not only the newest: a commit GitHub signed can sit
  # on top of one pushed without it.
  bad=$(GNUPGHOME=$gnupghome git log --format='%H %G? %GF' HEAD..FETCH_HEAD |
    while read -r commit status fpr; do
      # G or U: a good signature (U only says the key is not marked trusted,
      # which a keyring holding nothing but this key does not need).
      case "$status:$fpr" in
        [GU]:*"$webflow_key") ;;
        *) echo "$commit ($status)" ;;
      esac
    done)
  if [ -n "$bad" ]; then
    echo "Commits of main not signed by GitHub: $bad; the demo was not changed." >&2
    exit 1
  fi
  git merge --quiet --ff-only FETCH_HEAD

  docker pull --quiet "$repo:main" >/dev/null
  digest=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$repo:main" |
    sed -n "s|^$repo@\(sha256:[0-9a-f]\{64\}\)\$|\1|p" | head -n 1)
  if [ -z "$digest" ]; then
    echo "Could not find the digest of $repo:main; the demo was not changed." >&2
    exit 1
  fi

  if ! cosign verify --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" \
    "$repo@$digest" >/dev/null; then
    echo "$repo@$digest is not signed by the main branch's image workflow; the demo was not changed." >&2
    exit 1
  fi

  # Compose reads SIGNALITH_VERSION for the image tag; "main@sha256:..." pins
  # the digest just checked, and takes precedence over deploy/docker/.env.
  export SIGNALITH_VERSION="main@$digest"
  $compose up -d
  echo "The demo runs $repo@$digest."
}
main "$@"
