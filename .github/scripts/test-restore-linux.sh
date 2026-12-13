#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Wipe-and-restore test of a Linux install (the .deb, with the OpenSearch
# signalith opensearch install sets up), with the commands of
# docs/backup.md: puts data in, takes a snapshot and a signalith backup,
# removes Signalith, OpenSearch, their folders and OpenSearch's account,
# installs both again as on a new computer, restores, and checks that
# everything came back (restore-check.py). On a CI runner with systemd:
#   test-restore-linux.sh signalith_VERSION_amd64.deb
set -eu
deb=$(realpath "$1")
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
WEB=https://localhost:9000
AGENTS=https://localhost:7779

logs() {
  sudo journalctl -u signalith --no-pager | tail -60
  sudo journalctl -u signalith-opensearch --no-pager | tail -30
}
ready() {
  i=0
  until curl -skf "$WEB/readyz" 2>/dev/null | grep -q '"ready":true'; do
    i=$((i + 1))
    [ $i -lt 120 ] || { echo "Signalith is not ready"; logs; exit 1; }
    sleep 3
  done
}
install() {
  sudo apt-get install -y -qq "$deb" > /dev/null
  # GitHub's runners leave /opt writable by everyone, which
  # signalith opensearch install rightly refuses.
  if [ -n "$(find /opt -maxdepth 0 -perm -o+w)" ]; then sudo chmod go-w /opt; fi
  sudo signalith opensearch install ${1:+-zip "$1"}
  ready
}

echo "== A new install, with data in it"
install
sudo cp /var/lib/signalith/tls/ca.pem "$work/ca.pem"
sudo chmod 644 "$work/ca.pem"
FIRST_PASSWORD=$(sudo signalith initial-password) \
  python3 "$here/restore-check.py" seed "$WEB" "$AGENTS" "$work/ca.pem" "$work/state.json"
sudo sha256sum /var/lib/signalith/keys/master.key > "$work/master-key.sum"
# The OpenSearch release, kept to install again without downloading it.
sudo find /var/lib/signalith-opensearch/download -maxdepth 1 -name 'opensearch-*' -exec cp {} "$work/" \;
zip=$(find "$work" -maxdepth 1 -name 'opensearch-*' | head -n 1)

echo "== Back up, while Signalith runs"
sudo signalith opensearch snapshot create
sudo signalith backup -o "$work/signalith-backup.zip"
sudo test -f "$work/signalith-backup.master-key.zip"
# Copied off the computer, as docs/backup.md says.
sudo cp -a /var/lib/signalith-opensearch/snapshots "$work/snapshots"

echo "== Wipe: Signalith, OpenSearch, their folders and OpenSearch's account"
sudo signalith opensearch remove
sudo apt-get purge -y -qq signalith > /dev/null
sudo rm -rf /etc/signalith /var/lib/signalith /var/lib/signalith-opensearch /opt/signalith-opensearch
sudo userdel signalith-opensearch 2>/dev/null || true
if systemctl is-active --quiet signalith || systemctl is-active --quiet signalith-opensearch; then echo "a service still runs"; exit 1; fi

echo "== A new install, then restore"
install "$zip"
sudo systemctl stop signalith
# As docs/backup.md says: as root, without the old owners.
sudo cp -r "$work/snapshots/." /var/lib/signalith-opensearch/snapshots/
sudo signalith opensearch snapshot list | tee "$work/list.txt"
name=$(awk '$2 == "SUCCESS" { n = $1 } END { print n }' "$work/list.txt")
[ -n "$name" ] || { echo "no snapshot listed"; exit 1; }
sudo signalith opensearch snapshot restore "$name"
sudo signalith restore -yes -master-key "$work/signalith-backup.master-key.zip" "$work/signalith-backup.zip"
sudo systemctl start signalith
ready
sudo signalith cluster accept-restore -yes

echo "== Everything is back"
sudo sha256sum /var/lib/signalith/keys/master.key | diff "$work/master-key.sum" - ||
  { echo "the master key is not the one backed up"; exit 1; }
python3 "$here/restore-check.py" verify "$WEB" "$AGENTS" "$work/ca.pem" "$work/state.json" || { logs; exit 1; }
sudo signalith audit verify
sudo rm -rf "$work"
echo "A Linux install comes back from a backup."
