#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# The config (/etc/signalith) and the state folder with the master key,
# certificates and settings (/var/lib/signalith) are kept, so reinstalling
# picks up where it left off, even on purge, which prints the commands to
# delete them. Delete them by hand to remove everything; events stay in
# OpenSearch.
set -e
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
case "$1" in
  remove|purge|0)
    # Tells postinstall.sh, if the package is installed again, to start
    # the service the removal stopped.
    # The service account owns /var/lib/signalith, so a link planted there
    # must not redirect this root write (SH-23): the marker is made as a
    # new file (mktemp never follows links) and renamed into place, which
    # replaces a link instead of writing through it.
    state=/var/lib/signalith
    if [ -d "$state" ] && [ ! -L "$state" ]; then
      if t=$(mktemp "$state/.package-removed.XXXXXX" 2>/dev/null); then
        mv -fT "$t" "$state/.package-removed" 2>/dev/null || rm -f "$t"
      fi
    fi
    echo "Signalith was removed. Its config (/etc/signalith) and data (/var/lib/signalith) were kept." ;;
esac
if [ "$1" = purge ]; then
  # Purge keeps them too (they hold the master key), so say how to delete
  # them: on a server being retired, the key and the first admin password
  # must not be left behind.
  echo "To delete them as well (the master key, the settings and the first admin password; there is no undo):"
  echo "  sudo rm -rf /etc/signalith"
  echo "  sudo rm -rf /var/lib/signalith"
fi
exit 0
