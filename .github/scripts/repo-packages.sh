#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Downloads the .deb and .rpm packages of the newest Signalith releases (up
# to three, newest first, drafts and pre-releases left out) into OUTDIR, for
# the apt and dnf repositories, which deploy/repos/build.sh then signs. So
# that it signs only what the Release workflow built, each package must
# carry that release's build provenance: an attestation made by
# release.yml at the release's own tag, from the commit the tag names. The tag must also point at a
# commit on main, and its Release run must have passed (that run first
# checks the commit's CI on main passed), so a tag pushed on any other
# commit is never signed into the repositories. Anything that fails a check stops the run.
# Needs the GitHub CLI and GH_TOKEN (with attestations: read, actions: read).
#   repo-packages.sh OUTDIR
set -eu
out=${1:?usage: repo-packages.sh OUTDIR}
mkdir -p "$out"
tags=$(gh api "repos/$GITHUB_REPOSITORY/releases?per_page=50" \
  --jq '[.[] | select(.draft | not) | select(.prerelease | not) | select(.tag_name | test("^v[0-9]"))] | .[:3] | .[].tag_name')
for tag in $tags; do
  case "$tag" in
    *[!A-Za-z0-9.-]*) echo "unexpected release tag: $tag" >&2; exit 1 ;;
  esac
  sha=$(gh api "repos/$GITHUB_REPOSITORY/commits/$tag" --jq .sha)
  status=$(gh api "repos/$GITHUB_REPOSITORY/compare/main...$sha" --jq .status)
  case "$status" in
    identical|behind) ;;
    *) echo "$tag ($sha) is not on main (compare: $status); not signing it." >&2; exit 1 ;;
  esac
  # The tag's Release run passed, so its first job found the commit's CI run
  # on main green (release.yml, ci-green).
  ok=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs?head_sha=$sha&event=push&status=success&per_page=100" \
    --jq "[.workflow_runs[] | select(.name == \"Release\" and .head_branch == \"$tag\")] | length")
  if [ "$ok" -lt 1 ]; then
    echo "$tag ($sha) has no passing Release run, which checks CI on main; not signing it." >&2
    exit 1
  fi
  dir=$(mktemp -d)
  gh release download "$tag" --repo "$GITHUB_REPOSITORY" --dir "$dir" --pattern '*.deb' --pattern '*.rpm'
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    # The provenance must name the commit checked above and the tag, not
    # only the workflow: a run of release.yml from another commit under the
    # same tag name could otherwise have made it (PLAT-01).
    gh attestation verify "$f" --repo "$GITHUB_REPOSITORY" \
      --cert-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/release.yml@refs/tags/$tag" \
      --cert-oidc-issuer https://token.actions.githubusercontent.com \
      --source-digest "$sha" --source-ref "refs/tags/$tag" >/dev/null ||
      { echo "$(basename "$f") from $tag has no build provenance from its release; not signing it." >&2; exit 1; }
    mv "$f" "$out/"
  done
  rm -rf "$dir"
done
ls "$out"
