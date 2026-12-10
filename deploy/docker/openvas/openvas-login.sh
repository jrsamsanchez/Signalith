#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0

# Makes the gvmd login Signalith uses for OpenVAS, for the openvas-login
# service of the Docker quick start's OpenVAS add-on
# (docker-compose.openvas.yml). It runs on every "up", before gvmd, as
# root in gvmd's own image, and:
#
#   - makes gvmd's feed owner, admin, with a random password that is not
#     kept (gvmd needs an owner for the scan configurations its feed
#     brings; nothing signs in as it),
#   - makes the user signalith with the role User, not Admin, with a
#     random password gvmd makes itself, and
#   - writes that password to /run/signalith-openvas/password, readable
#     only by Signalith's user (65532 in Docker; SIGNALITH_OPENVAS_OWNER,
#     uid:gid, for a server installed from the Linux packages), the file
#     SIGNALITH_OPENVAS_PASSWORD_FILE names.
#
# No password is ever on a command line: gvmd --create-user given no
# password makes one and prints it, and only this script reads it.
# Once both the user and the file exist it changes nothing. If either is
# missing (a volume was removed) it makes the user again with a new
# password.
set -eu

reader=${SIGNALITH_OPENVAS_OWNER:-65532:65532}
if ! printf '%s\n' "$reader" | grep -qx '[0-9]\{1,10\}:[0-9]\{1,10\}'; then
  echo "SIGNALITH_OPENVAS_OWNER must be uid:gid in numbers, not $reader" >&2
  exit 1
fi
out=/run/signalith-openvas
file=$out/password
name=signalith

as_gvmd() {
  if command -v gosu >/dev/null 2>&1; then
    gosu gvmd "$@"
  else
    setpriv --reuid=gvmd --regid=gvmd --init-groups "$@"
  fi
}

echo "Waiting for gvmd's database"
i=0
until [ -f /var/lib/postgresql/started ] && as_gvmd psql -U gvmd -d gvmd -c "SELECT 1" >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -ge 600 ]; then
    echo "gvmd's database did not answer within 10 minutes; see: docker compose logs pg-gvm" >&2
    exit 1
  fi
  sleep 1
done
as_gvmd gvmd --migrate || true

has_user() { as_gvmd gvmd --get-users | grep -qx "$1"; }

if ! has_user admin; then
  as_gvmd gvmd --create-user=admin >/dev/null
  echo "Made gvmd's feed owner, admin (its password is not kept)"
fi
owner=$(as_gvmd gvmd --get-users --verbose | awk '$1 == "admin" { print $2 }')
# The feed import owner, and on newer gvmd the agent owner, as gvmd's own
# start script sets them.
as_gvmd gvmd --modify-setting 78eceaec-3385-11ea-b237-28d24461215b --value "$owner"
as_gvmd gvmd --modify-setting 1ee1f106-8b2e-461c-b426-7f5d76001b29 --value "$owner" >/dev/null 2>&1 || true

if [ -s "$file" ] && has_user "$name"; then
  echo "Signalith's OpenVAS login is set up already"
  exit 0
fi
if has_user "$name"; then
  # The password file is gone: start the user again. Signalith removes
  # its OpenVAS targets and tasks after each scan, so it owns nothing
  # worth keeping, and admin inherits whatever is left.
  as_gvmd gvmd --delete-user="$name" --inheritor=admin
fi
made=$(as_gvmd gvmd --create-user="$name" --role=User)
pw=$(printf '%s\n' "$made" | sed -n "s/^User created with password '\(.*\)'\.\$/\1/p")
if [ -z "$pw" ]; then
  echo "gvmd did not say the new user's password; see: docker compose logs openvas-login" >&2
  exit 1
fi
umask 077
mkdir -p "$out"
printf '%s' "$pw" >"$file.new"
# chmod before chown: once the file is Signalith's, root without
# CAP_FOWNER may no longer change its mode.
chmod 400 "$file.new"
chown "$reader" "$file.new"
mv -f "$file.new" "$file"
echo "Made Signalith's OpenVAS login, signalith, and its password file"
