#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0

# Starts gvmd for the Docker quick start's OpenVAS add-on, in place of the
# image's start-gvmd: the same steps, without making an admin user with
# the password "admin". openvas-login.sh has made the users already.
set -eu

until [ -f /var/lib/postgresql/started ] && psql -U gvmd -d gvmd -c "SELECT 1" >/dev/null 2>&1; do
  echo "Waiting for gvmd's database"
  sleep 1
done
gvmd --migrate || true
echo "Starting gvmd"
exec gvmd -f --listen-mode=666
