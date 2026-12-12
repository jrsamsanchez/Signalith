#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Wipe-and-restore test of the Docker quick start, with the commands of
# docs/backup.md: puts data in, backs it up, deletes every container and
# volume, restores and checks that everything came back
# (restore-check.py). Run from the Signalith folder, on a computer with no
# quick start running, with COMPOSE set to the compose command:
#   test-restore-docker.sh volumes    copy the volumes (Signalith stopped)
#   test-restore-docker.sh running    snapshot.sh and signalith backup (Signalith running)
# Needs docker, python3 and curl.
set -eu
method=$1
COMPOSE=${COMPOSE:-docker compose -f deploy/docker/docker-compose.yml}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
backup=$PWD/signalith-backup
trap 'rm -rf "$work" "$backup" signalith-backup.zip signalith-backup.master-key.zip opensearch-snapshots' EXIT
WEB=https://localhost:9000
AGENTS=https://localhost:7779
# The quick start's volumes, named after the folder the compose file is in.
VOLUMES="opensearch-data opensearch-certs opensearch-snapshots opensearch-ca opensearch-crl signalith-data signalith-secrets"

ready() {
  i=0
  until curl -skf "$WEB/readyz" 2>/dev/null | grep -q '"ready":true'; do
    i=$((i + 1))
    [ $i -lt 200 ] || { echo "Signalith is not ready"; $COMPOSE logs --tail 100 signalith opensearch; exit 1; }
    sleep 3
  done
}

echo "== A new quick start, with data in it"
# Nothing left from an earlier run.
$COMPOSE down -v >/dev/null 2>&1 || true
$COMPOSE up -d
ready
$COMPOSE cp signalith:/var/lib/signalith/tls/ca.pem "$work/ca.pem"
FIRST_PASSWORD=$($COMPOSE exec -T signalith signalith initial-password | tail -n 1) \
  python3 "$here/restore-check.py" seed "$WEB" "$AGENTS" "$work/ca.pem" "$work/state.json"
$COMPOSE exec -T signalith sha256sum /var/lib/signalith/keys/master.key > "$work/master-key.sum"

echo "== Back up ($method)"
mkdir -p "$backup"
case $method in
volumes)
  $COMPOSE stop
  for v in $VOLUMES; do
    docker run --rm -v "docker_$v:/volume:ro" -v "$backup:/backup" busybox tar czf "/backup/$v.tar.gz" -C /volume .
  done
  ;;
running)
  # Events that arrive meanwhile must not matter: the snapshot is taken
  # while Signalith runs.
  $COMPOSE exec -T opensearch sh snapshot.sh create
  $COMPOSE exec -T signalith signalith backup -o /var/lib/signalith/signalith-backup.zip
  $COMPOSE cp signalith:/var/lib/signalith/signalith-backup.zip .
  $COMPOSE cp signalith:/var/lib/signalith/signalith-backup.master-key.zip .
  $COMPOSE exec -T signalith rm /var/lib/signalith/signalith-backup.zip /var/lib/signalith/signalith-backup.master-key.zip
  $COMPOSE cp opensearch:/usr/share/opensearch/snapshots ./opensearch-snapshots
  ;;
*) echo "usage: test-restore-docker.sh volumes|running"; exit 2 ;;
esac

echo "== Wipe: every container and volume"
$COMPOSE down -v
if docker volume ls -q | grep -q '^docker_'; then echo "volumes are left"; docker volume ls; exit 1; fi

echo "== Restore"
case $method in
volumes)
  $COMPOSE up --no-start
  for v in $VOLUMES; do
    docker run --rm -v "docker_$v:/volume" -v "$backup:/backup:ro" busybox tar xzf "/backup/$v.tar.gz" -C /volume
  done
  $COMPOSE up -d
  ;;
running)
  # A new quick start first, as on a new computer.
  $COMPOSE up -d
  ready
  $COMPOSE stop signalith
  docker run --rm -v docker_opensearch-snapshots:/volume -v "${PWD}/opensearch-snapshots:/backup:ro" busybox sh -c "cp -r /backup/. /volume/ && chown -R 1000:1000 /volume"
  $COMPOSE exec -T opensearch sh snapshot.sh list | tee "$work/list.txt"
  name=$(awk 'NR > 1 && $2 == "SUCCESS" { n = $1 } END { print n }' "$work/list.txt")
  [ -n "$name" ] || { echo "no snapshot listed"; exit 1; }
  $COMPOSE exec -T opensearch sh snapshot.sh restore "$name"
  $COMPOSE run --rm --no-deps --user 0 --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "${PWD}:/backup" \
    signalith restore -yes -master-key /backup/signalith-backup.master-key.zip /backup/signalith-backup.zip
  $COMPOSE up -d
  ready
  $COMPOSE exec -T signalith signalith cluster accept-restore -yes
  ;;
esac
ready

echo "== Everything is back"
$COMPOSE exec -T signalith sha256sum /var/lib/signalith/keys/master.key | diff "$work/master-key.sum" - ||
  { echo "the master key is not the one backed up"; exit 1; }
# Restored onto a new quick start, the built-in admin takes the new
# install's first password (docs/backup.md); copied volumes keep it.
kept=1; [ "$method" = running ] && kept=0
BUILTIN_PASSWORD_KEPT=$kept python3 "$here/restore-check.py" verify "$WEB" "$AGENTS" "$work/ca.pem" "$work/state.json"
$COMPOSE exec -T signalith signalith audit verify
$COMPOSE down -v
echo "The Docker quick start comes back from a backup ($method)."
