#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# Adds OpenVAS (Greenbone Community Edition) to a Signalith server
# installed from the Linux packages, already connected, in one step:
#
#   sudo sh /usr/share/signalith/openvas/setup.sh
#
# (from a checkout of the code: sudo sh deploy/linux/openvas-setup.sh).
# It runs the same Greenbone containers as the Docker quick start's
# OpenVAS add-on (deploy/docker/openvas/greenbone.yml), so it needs Docker
# with Compose 2.20 or newer. It:
#
#   - starts Greenbone as the Compose project signalith-openvas, which
#     starts again by itself after a reboot,
#   - has it make a gvmd login for Signalith (role User) with a password
#     gvmd generates, in a file only the signalith user can read,
#   - gives gvmd's socket and that file to Signalith with a systemd
#     drop-in (signalith.service.d/openvas.conf), and restarts Signalith.
#
# It records the exact image (digest) of each Greenbone tag it runs in
# /var/lib/signalith-openvas/images.lock. Run it again with -update to
# move to Greenbone's newest images: without -update, a run that finds
# different images lists them and stops before starting any, so new
# images never replace the ones you checked without you asking. To take
# OpenVAS away again:
#
#   sudo sh /usr/share/signalith/openvas/setup.sh -remove
#
# which stops the containers and removes the drop-in, but keeps the feed
# and the login in Docker's volumes and /var/lib/signalith-openvas.
set -eu

state=/var/lib/signalith-openvas
dropin=/etc/systemd/system/signalith.service.d/openvas.conf
project=signalith-openvas

die() { echo "openvas-setup: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run it as root (sudo sh $0)"

here=$(cd "$(dirname "$0")" && pwd)
if [ -f "$here/greenbone.yml" ]; then
  files=$here
elif [ -f "$here/../docker/openvas/greenbone.yml" ]; then
  files=$(cd "$here/../docker/openvas" && pwd)
else
  die "cannot find greenbone.yml next to this script or in ../docker/openvas"
fi

command -v docker >/dev/null 2>&1 ||
  die "Docker is not installed. Install Docker Engine with its Compose plugin (https://docs.docker.com/engine/install/), then run this again."
docker compose version >/dev/null 2>&1 ||
  die "Docker's Compose plugin is missing. Install docker-compose-plugin, then run this again."

compose() {
  GVMD_SOCKET_DIR="$state/gvmd" SIGNALITH_OPENVAS_LOGIN_DIR="$state/login" \
    SIGNALITH_OPENVAS_OWNER="$owner" \
    docker compose -p "$project" -f "$files/greenbone.yml" "$@"
}

user=$(systemctl show -p User --value signalith 2>/dev/null || true)
[ -n "$user" ] || user=signalith
id "$user" >/dev/null 2>&1 || die "there is no user $user; install Signalith's package first"
owner="$(id -u "$user"):$(id -g "$user")"

if [ "${1:-}" = "-remove" ]; then
  compose down
  rm -f "$dropin"
  systemctl daemon-reload
  systemctl try-restart signalith
  echo "OpenVAS is stopped and Signalith no longer uses it."
  echo "Its feed is kept in Docker's volumes and its login in $state/login/password."
  echo "To delete them too: docker volume rm \$(docker volume ls -q --filter label=com.docker.compose.project=$project)"
  echo "and then: rm -r $state"
  exit 0
fi
update=false
if [ "${1:-}" = "-update" ]; then
  update=true
  shift
fi
[ $# -eq 0 ] || die "usage: $0 [-update | -remove]"

# Only root and Signalith's group may look inside; gvmd (uid 1001 in its
# container) writes its socket and lock files in gvmd/.
install -d -m 0750 -o root -g "$(id -g "$user")" "$state"
install -d -m 0755 -o 1001 -g 1001 "$state/gvmd"
install -d -m 0750 -o root -g "$(id -g "$user")" "$state/login"

echo "Downloading Greenbone's images (several GB; if it stops on one image for more than about 10 minutes, press Ctrl+C and run this again: it continues)."
compose pull --quiet

# The exact image of each tag, as pulled now, against the ones recorded
# when Greenbone was last started here (PLAT-03).
lock=$state/images.lock
now=$(compose config --images | sort -u | while read -r img; do
  printf '%s %s\n' "$img" "$(docker image inspect --format '{{index .RepoDigests 0}}' "$img" 2>/dev/null || echo unknown)"
done)
if [ -s "$lock" ] && [ "$now" != "$(cat "$lock")" ]; then
  echo "Greenbone's images changed since they were last started here (< before, > now):"
  printf '%s\n' "$now" | diff "$lock" - | grep '^[<>]' || true
  if [ "$update" != true ]; then
    # Point the tags back at the recorded images, so a later
    # "compose up" does not start the new ones unchecked.
    while read -r img digest; do
      [ "$digest" = unknown ] || docker tag "$digest" "$img" 2>/dev/null ||
        echo "Could not point $img back at $digest; do not start Greenbone by hand before running this again." >&2
    done <"$lock"
    die "nothing was changed. To move to these images, run: sudo sh $0 -update"
  fi
fi
printf '%s\n' "$now" >"$lock.new"
chmod 0644 "$lock.new"
mv -f "$lock.new" "$lock"
echo "Starting Greenbone and making Signalith's login."
compose up -d

[ -s "$state/login/password" ] || die "Signalith's OpenVAS password file was not made; see: docker compose -p $project logs openvas-login"

mkdir -p "$(dirname "$dropin")"
cat >"$dropin.new" <<UNIT
# Written by Signalith's openvas-setup.sh: OpenVAS for Signalith.
[Service]
Environment=SIGNALITH_OPENVAS_ADDRESS=$state/gvmd/gvmd.sock
Environment=SIGNALITH_OPENVAS_USERNAME=signalith
Environment=SIGNALITH_OPENVAS_PASSWORD_FILE=$state/login/password
UNIT
chmod 0644 "$dropin.new"
mv -f "$dropin.new" "$dropin"
systemctl daemon-reload
systemctl restart signalith

echo
echo "OpenVAS is set up. It loads its tests for about 40 minutes the first time;"
echo "Settings > Scanners says when it is ready. Then edit a network on the"
echo "Vulnerabilities page and turn on \"Also scan with OpenVAS\"."
