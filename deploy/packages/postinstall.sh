#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# After the files are in place. A first install writes a starter config
# (HTTPS on, a generated admin password kept for "signalith
# initial-password", syslog over TLS on 6514; plain syslog on 514 stays off
# until Add data > Syslog turns it on) and starts the service.
# With a config already there (an upgrade, or installing again after a
# removal), passwords an older version kept as plain text are encrypted
# and the service is restarted if it was running, or started again if the
# removal had stopped it.
set -e
config=/etc/signalith/signalith.yaml
# Left by postremove.sh when the package was removed.
removed=/var/lib/signalith/.package-removed

systemd=no
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemd=yes
  systemctl daemon-reload || true
fi

# The same folders the unit gives the service, for commands run here.
export SIGNALITH_STATE_DIR=/var/lib/signalith
export SIGNALITH_DETECTIONS_DIR=/var/lib/signalith/detections
export SIGNALITH_LOOKUPS_DIR=/var/lib/signalith/lookups
export SIGNALITH_DASHBOARDS_DIR=/var/lib/signalith/dashboards
export SIGNALITH_ARCHIVE_DIR=/var/lib/signalith/archive

if [ ! -e "$config" ]; then
  install -d -m 0750 -o root -g signalith /etc/signalith
  install -d -m 0750 -o signalith -g signalith /var/lib/signalith
  rm -f "$removed"
  /usr/bin/signalith init -c "$config" -save-password > /dev/null
  # The service reads its config and may change only what is in
  # /var/lib/signalith; the first password stays root's.
  chown -R signalith:signalith /var/lib/signalith
  chown root:signalith "$config"
  chmod 0640 "$config"
  chown root:root /etc/signalith/initial-admin-password
  chmod 0600 /etc/signalith/initial-admin-password
  started="Signalith is installed. Start it with: sudo systemctl enable --now signalith"
  if [ "$systemd" = yes ]; then
    systemctl enable signalith >/dev/null 2>&1 || true
    if systemctl start signalith; then
      started="Signalith is installed and its service is running."
    fi
  fi
  printf '\n%s\n' "$started"
  cat <<'MSG'

  Sign in:   https://<this server>:9000 as signalithadmin
  Password:  sudo signalith initial-password
  Agents:    send to port 7779 (Add data sets them up). Open 9000 and 7779
             in this server's firewall for other machines.
  OpenSearch: set it up on this server, secured, with:
               sudo signalith opensearch install
             Or use one you run: Settings > OpenSearch > Address, then secure
             it: https://signalith.io/docs/opensearch-security/

The browser warns about the certificate until you trust Signalith's own CA:
https://signalith.io/docs/https/
Back up the master key in /var/lib/signalith/keys: https://signalith.io/docs/encryption/

MSG
else
  /usr/bin/signalith secrets encrypt -c "$config" || echo "Some passwords or keys could not be encrypted; check with: sudo signalith secrets status" >&2
  # The server asks for a new admin password at the first sign-in with the
  # one Signalith made, which only root can read: while it is still the one
  # in use, its hash is noted in the state folder for the server.
  /usr/bin/signalith initial-password -c "$config" -note >/dev/null 2>&1 || true
  if [ -e "$removed" ]; then
    # Installed again after being removed: the removal stopped and
    # disabled the service, so it is turned back on with the kept config.
    rm -f "$removed"
    if [ "$systemd" = yes ]; then
      systemctl enable signalith >/dev/null 2>&1 || true
      systemctl start signalith || true
    fi
  elif [ "$systemd" = yes ]; then
    systemctl try-restart signalith || true
  fi
  # A newer OpenSearch than the one "signalith opensearch install" put here.
  if [ -e /var/lib/signalith-opensearch/installed.json ]; then
    /usr/bin/signalith opensearch status 2>/dev/null | grep "upgrade to it" | sed 's/signalith opensearch install/sudo signalith opensearch install/' || true
    # Installed by an older version: its settings have no snapshots folder.
    if ! grep -qs '^path\.repo:' /var/lib/signalith-opensearch/config/opensearch.yml; then
      echo "OpenSearch has no snapshots folder yet. To take snapshots with signalith opensearch snapshot, run once (it restarts OpenSearch): sudo signalith opensearch install"
    fi
  fi
fi
exit 0
