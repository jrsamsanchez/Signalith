#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Upgrades a Docker quick start from an older release to this code, as the
# docs say to: in one Git checkout, start the release, then check out the
# new code and run `docker compose up -d` again. It checks that the new
# version runs on the same volumes and that the admin password from before
# still signs in.
#   test-docker-upgrade.sh CHECKOUT OLD_TAG NEW_IMAGE NEW_VERSION
# CHECKOUT is a full clone of the repository, at the new code; NEW_IMAGE is
# this code's image, already loaded into Docker.
set -eu
repo=$(cd "$1" && pwd); old=$2; image=$3; want=$4
new=$(git -C "$repo" rev-parse HEAD)
tmp=$(mktemp -d)
# The project name comes from the folder, deploy/docker, in every version;
# naming it keeps the volumes the same across both runs.
export COMPOSE_PROJECT_NAME=signalith-upgrade
compose() { docker compose -f "$repo/deploy/docker/docker-compose.yml" -f "$tmp/images.json" "$@"; }

# Points every service that runs Signalith's image (or, in the oldest
# quick starts, builds it) at $1, pulled with policy $2.
use_image() {
  echo '{}' > "$tmp/images.json"
  docker compose -f "$repo/deploy/docker/docker-compose.yml" config --format json > "$tmp/config.json"
  jq --arg image "$1" --arg pull "$2" '{services: (.services | with_entries(
      select((.value.build != null) or ((.value.image // "") | test("(^|/)signalith(:|@|$)")))
      | .value = {image: $image, pull_policy: $pull}))}' "$tmp/config.json" > "$tmp/images.json"
  echo "Runs $1 in: $(jq -r '.services | keys | join(", ")' "$tmp/images.json")"
}

# The web page answers on port 9000, or 8080 before 0.3, over HTTPS, or
# plain HTTP in the oldest quick starts.
base=''
up() {
  for i in $(seq 1 90); do
    for b in https://localhost:9000 https://localhost:8080 http://localhost:9000 http://localhost:8080; do
      curl -skf -o /dev/null "$b/livez" && { base=$b; return 0; }
    done
    sleep 3
  done
  echo "Signalith does not answer on port 9000 or 8080"; compose ps -a; compose logs --no-color --tail 80; exit 1
}
# The built-in admin: signalithadmin from 0.3.1, admin before.
admin=''
signin() {
  for name in ${admin:-signalithadmin admin}; do
    # The password goes through the environment and stdin, never argv.
    if P="$1" jq -n --arg u "$name" '{username: $u, password: env.P}' |
      curl -skf -o /dev/null -H 'Content-Type: application/json' -d @- "$base/api/login"; then
      admin=$name
      return 0
    fi
  done
  return 22
}

echo "== Start $old"
git -C "$repo" checkout -q "$old"
use_image "ghcr.io/jrsamsanchez/signalith:${old#v}" always
compose up -d --quiet-pull
up
password=$(compose exec -T signalith signalith initial-password)
signin "$password" || { echo "the first admin password from $old does not sign in"; exit 1; }
echo "Signed in to $old at $base as $admin."
docker volume ls -q --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME" | sort > "$tmp/volumes-before"

echo "== Upgrade to $want"
# As in the docs: put aside anything the old version changed, then update.
git -C "$repo" -c user.name=upgrade-test -c user.email=upgrade-test@localhost stash -q
git -C "$repo" checkout -q "$new"
use_image "$image" never
compose up -d --remove-orphans
base=''
up
case "$base" in https://*) ;; *) echo "the upgraded quick start serves plain HTTP"; exit 1 ;; esac
got=$(compose exec -T signalith signalith version)
echo "$got" | grep -qF "$want" || { echo "signalith version says $got, want $want"; exit 1; }
# The built-in admin keeps its name, except from 0.1.0: it kept no shared
# settings to hold the name admin, so the quick start's config names it
# signalithadmin from then on (docs/docker.md says so).
[ "$old" != v0.1.0 ] || admin=signalithadmin
signin "$password" || { echo "the admin password from $old no longer signs in as $admin"; compose logs --no-color --tail 80 signalith; exit 1; }
echo "Signed in to $want as $admin with the password from $old."
# OpenSearch's data and Signalith's own are the volumes the old version
# wrote, not new empty ones.
for pair in opensearch:/usr/share/opensearch/data signalith:/var/lib/signalith; do
  service=${pair%%:*}; dest=${pair#*:}
  v=$(docker inspect -f "{{range .Mounts}}{{if eq .Destination \"$dest\"}}{{.Name}}{{end}}{{end}}" "$(compose ps -q "$service")")
  grep -qx "$v" "$tmp/volumes-before" || { echo "$service keeps $dest in '$v', not a volume from $old"; exit 1; }
  echo "$service keeps $dest in $v, from $old"
done
ready=no
for i in $(seq 1 60); do
  curl -skf -o /dev/null "$base/readyz" && { ready=yes; break; }
  sleep 3
done
[ "$ready" = yes ] || { echo "the upgraded Signalith is not ready"; compose logs --no-color --tail 80; exit 1; }
compose down
echo "The Docker quick start upgrades from $old, keeps its data and serves HTTPS."
