#!/bin/bash
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Sets up the public test lab on its one server. Terraform puts this script
# on the server, and testlab-setup.service runs it once after the first
# boot, writing to /var/log/testlab-setup.log.
#
# Each step leaves a mark in /root/testlab/done when it finishes, so
# running "sudo testlab-setup" again carries on from the step that failed.
#
# What it sets up (README.md):
#   1. the data volume, for OpenSearch's data and its snapshots;
#   2. Signalith from its signed apt repository, as any Linux install;
#   3. OpenSearch from its apt repository on 127.0.0.1, with certificates
#      of its own CA and no passwords;
#   4. Signalith pointed at it, on 127.0.0.1 behind Caddy;
#   5. Caddy: HTTPS for the public name, the only way in;
#   6. an audit log of the programs this server runs, kept on the server
#      only: in Signalith, testers would see the admin's commands;
#   7. sample data and a small live feed of recorded attack events;
#   8. nightly snapshots and backups, outbound limits, automatic updates.
set -Eeuo pipefail
# A failed command inside $(...) stops the setup too.
shopt -s inherit_errexit
# Services read what this writes (apt as _apt, Caddy, OpenSearch, the
# feed): secrets get their own modes below instead.
umask 022
export HOME=/root
export DEBIAN_FRONTEND=noninteractive

LAB=/root/testlab
DONE=$LAB/done
mkdir -p "$DONE"
chmod 700 "$LAB"

DOMAIN=$(jq -r .domain "$LAB/settings.json")
EMAIL=$(jq -r '.admin_email // ""' "$LAB/settings.json")
OPENSEARCH_VERSION=3.9.0
DATA=/srv/data
CA=/var/lib/signalith/tls/ca.pem

say() { printf '%s  %s\n' "$(date -u +%H:%M:%S)" "$*"; }
# Failures go to standard error, which the log keeps even where a step's
# output is thrown away.
fail() {
  say "FAILED: $*" >&2
  say "Fix the cause, then run: sudo testlab-setup" >&2
  exit 1
}
trap 'say "FAILED at line $LINENO. Run sudo testlab-setup again to carry on." >&2' ERR

step() {
  local name=$1
  shift
  if [ -e "$DONE/$name" ]; then
    say "  done before: $name"
    return
  fi
  say "Starting: $name"
  "$@"
  touch "$DONE/$name"
  say "Done: $name"
}

retry() {
  local tries=$1
  shift
  local i
  for ((i = 1; i <= tries; i++)); do
    if "$@"; then return 0; fi
    sleep 10
  done
  return 1
}

# The full fingerprint of each repository signing key this lab adds. A key
# downloaded from its publisher is used only when it is this one.
# Signalith's release key, as in SECURITY.md and docs/install-packages.md.
KEY_FPR_SIGNALITH=58F0AF4F674A5391431C1D5F580CB7679DAF957A
# OpenSearch 3.x (publickeys/opensearch-release.pgp), as OpenSearch's
# install documentation (Debian, RPM) gives it.
KEY_FPR_OPENSEARCH=A8B2D9E04CD51FEF6AA2DB53BA81D99981191457
# Caddy's Cloudsmith repository (gpg.key): the "Caddy Web Server" key, whose
# subkey ABA1F9B8875A6661 signs the repository.
KEY_FPR_CADDY=65760C51EDEA2017CEA2CA15155B6D79CA56EA34

# pinned_key downloads the signing key at $1, checks that it holds one key,
# whose fingerprint is $2, and writes only that key to $3 for apt's
# signed-by (armoured when $3 ends in .asc).
pinned_key() {
  local url=$1 want=$2 out=$3 tmp got
  local -a armor=()
  case $out in *.asc) armor=(--armor) ;; esac
  tmp=$(mktemp -d)
  if ! curl -fsSL --proto '=https' -o "$tmp/key" "$url"; then
    rm -rf "$tmp"
    fail "could not download the signing key $url"
  fi
  got=$(GNUPGHOME=$tmp gpg --batch --show-keys --with-colons "$tmp/key" 2>/dev/null |
    awk -F: '$1 == "pub" { p = 1; next } $1 == "fpr" && p { print $10; p = 0 }' || true)
  if [ "$got" != "$want" ]; then
    rm -rf "$tmp"
    fail "the signing key at $url is not the pinned one ($want), so its repository was not added (got: ${got:-no key})"
  fi
  GNUPGHOME=$tmp gpg --batch --quiet --import "$tmp/key" 2>/dev/null
  GNUPGHOME=$tmp gpg --batch --export "${armor[@]}" "$want" >"$tmp/out"
  install -D -m 644 "$tmp/out" "$out"
  rm -rf "$tmp"
}

# sg runs signalith as the account its service runs as, with the
# service's folders.
sg() {
  sudo -u signalith env SIGNALITH_STATE_DIR=/var/lib/signalith \
    SIGNALITH_DETECTIONS_DIR=/var/lib/signalith/detections \
    SIGNALITH_LOOKUPS_DIR=/var/lib/signalith/lookups \
    SIGNALITH_DASHBOARDS_DIR=/var/lib/signalith/dashboards \
    SIGNALITH_ARCHIVE_DIR=/var/lib/signalith/archive \
    signalith "$@"
}

# ---- 1. the data volume ----

volume() {
  local vol
  vol=$(ls /dev/disk/by-id/scsi-0HC_Volume_* 2>/dev/null | head -n 1 || true)
  [ -n "$vol" ] || fail "no Hetzner volume attached"
  mkdir -p "$DATA"
  grep -q " $DATA " /etc/fstab || echo "$vol $DATA ext4 discard,nofail,defaults 0 0" >>/etc/fstab
  mountpoint -q "$DATA" || mount "$DATA"
}

# ---- 2. Signalith ----

signalith_package() {
  pinned_key https://signalith.io/apt/signalith.asc "$KEY_FPR_SIGNALITH" /etc/apt/keyrings/signalith.asc
  echo "deb [signed-by=/etc/apt/keyrings/signalith.asc] https://signalith.io/apt stable main" >/etc/apt/sources.list.d/signalith.list
  apt-get update -q
  apt-get install -y -q signalith
  say "  $(signalith version 2>/dev/null | head -n 1)"
}

# ---- 3. OpenSearch ----

opensearch_setup() {
  # Made once: a run again keeps the CA that OpenSearch already trusts.
  [ -d "$LAB/pki" ] || signalith opensearch-certs -out "$LAB/pki" -node localhost -san localhost -san 127.0.0.1 >/dev/null
  local series="${OPENSEARCH_VERSION%%.*}.x"
  pinned_key https://artifacts.opensearch.org/publickeys/opensearch-release.pgp "$KEY_FPR_OPENSEARCH" /usr/share/keyrings/opensearch-keyring
  echo "deb [signed-by=/usr/share/keyrings/opensearch-keyring] https://artifacts.opensearch.org/releases/bundle/opensearch/$series/apt stable main" >"/etc/apt/sources.list.d/opensearch-$series.list"
  apt-get update -q
  if ! dpkg -s opensearch >/dev/null 2>&1; then
    # No demo security settings: this lab's own are put in place below. The
    # package still asks for a demo admin password, which is never used.
    DISABLE_INSTALL_DEMO_CONFIG=true OPENSEARCH_INITIAL_ADMIN_PASSWORD="Lab-$(openssl rand -hex 16)" \
      apt-get install -y -q "opensearch=$OPENSEARCH_VERSION"
  fi
  # Upgraded on purpose with Signalith, never by unattended-upgrades.
  apt-mark hold opensearch >/dev/null
  systemctl stop opensearch 2>/dev/null || true
  # Closed to the server's other accounts, as the package keeps its own.
  install -d -m 0750 -o opensearch -g opensearch "$DATA/opensearch" "$DATA/snapshots"
  # The package's demo certificates stop the security plugin from starting.
  rm -f /etc/opensearch/*.pem
  rm -rf /etc/opensearch/certs
  cp -r "$LAB/pki/opensearch/certs" /etc/opensearch/certs
  chown -R opensearch:opensearch /etc/opensearch/certs
  chmod 700 /etc/opensearch/certs
  chmod 600 /etc/opensearch/certs/*
  install -d -o opensearch -g opensearch /etc/opensearch/opensearch-security
  install -m 600 -o opensearch -g opensearch "$LAB"/pki/opensearch/opensearch-security/*.yml /etc/opensearch/opensearch-security/
  cat >/etc/opensearch/opensearch.yml <<YML
cluster.name: signalith-testlab
node.name: localhost
path.data: $DATA/opensearch
path.logs: /var/log/opensearch
path.repo: ["$DATA/snapshots"]
network.host: 127.0.0.1
discovery.type: single-node

YML
  cat "$LAB/pki/opensearch/add-to-opensearch.yml" >>/etc/opensearch/opensearch.yml
  # A third of the memory for the heap: Signalith and Caddy share the rest.
  local heap
  heap=$(awk '/MemTotal/ { print int($2 / 1024 / 3) }' /proc/meminfo)
  mkdir -p /etc/opensearch/jvm.options.d
  printf -- '-Xms%sm\n-Xmx%sm\n' "$heap" "$heap" >/etc/opensearch/jvm.options.d/testlab-heap.options
  sysctl -q -w vm.max_map_count=262144
  echo vm.max_map_count=262144 >/etc/sysctl.d/90-opensearch.conf
  systemctl enable -q opensearch
  systemctl restart opensearch
  retry 60 os_admin /_cluster/health >/dev/null || fail "OpenSearch did not start. See: journalctl -u opensearch -n 50"
  # The admin certificate stays with root, for snapshots, in one place
  # only. The CA's key is not needed once the certificates are made, and
  # Hetzner's server backups would otherwise keep it.
  install -d -m 700 "$LAB/os-admin"
  if [ -e "$LAB/pki/opensearch/certs/admin-key.pem" ]; then
    cp "$LAB/pki/opensearch/certs/root-ca.pem" "$LAB/pki/opensearch/certs/admin.pem" "$LAB/pki/opensearch/certs/admin-key.pem" "$LAB/os-admin/"
  fi
  rm -f /etc/opensearch/certs/admin.pem /etc/opensearch/certs/admin-key.pem \
    "$LAB/pki/opensearch/certs/admin-key.pem" "$LAB/pki/ca/root-ca-key.pem"
  os_admin /_snapshot/testlab -X PUT -H 'Content-Type: application/json' \
    -d "{\"type\": \"fs\", \"settings\": {\"location\": \"$DATA/snapshots\"}}" >/dev/null
}

os_admin() {
  local path=$1
  shift
  local c=$LAB/os-admin
  [ -e "$c/admin.pem" ] || c=$LAB/pki/opensearch/certs
  curl -fsS --cacert "$c/root-ca.pem" --cert "$c/admin.pem" --key "$c/admin-key.pem" "$@" "https://localhost:9200$path"
}

# ---- 4. Signalith's settings ----

readyz() { curl -fsS --cacert "$CA" -o /dev/null https://localhost:9000/readyz; }

signalith_config() {
  systemctl stop signalith
  install -m 400 -o signalith -g signalith "$LAB"/pki/signalith/opensearch-*.pem /etc/signalith/
  python3 - /etc/signalith/signalith.yaml "https://$DOMAIN" "$DOMAIN" <<'EOF'
import sys, yaml
path, public, domain = sys.argv[1:]
with open(path) as f:
    c = yaml.safe_load(f)
s = c.setdefault("server", {})
# Only Caddy, on this server, reaches Signalith.
s["listen"] = "127.0.0.1:9000"
s["agent_listen"] = "127.0.0.1:7779"
# Syslog over TLS (the package's default) on loopback too: nothing sends
# syslog to the lab from outside.
sl = c.get("syslog") or {}
for k in ("tls", "udp", "tcp"):
    if sl.get(k):
        sl[k] = "127.0.0.1:" + str(sl[k]).rsplit(":", 1)[-1]
if sl:
    c["syslog"] = sl
s["public_url"] = public
s["trusted_proxies"] = ["127.0.0.1", "::1"]
s["client_header"] = "x-forwarded-for"
tls = s.setdefault("tls", {})
tls["names"] = sorted(set(tls.get("names") or []) | {domain, "localhost"})
tls["ca_scope"] = "strict"
o = c.setdefault("opensearch", {})
o["url"] = "https://localhost:9200"
o["ca_file"] = "/etc/signalith/opensearch-ca.pem"
o["cert_file"] = "/etc/signalith/opensearch-client.pem"
o["key_file"] = "/etc/signalith/opensearch-client-key.pem"
o.pop("username", None)
o.pop("password", None)
# Testers' data is kept 30 days.
c.setdefault("retention", {})["days"] = 30
with open(path, "w") as f:
    f.write("# Written by the test lab setup (deploy/testlab/testlab-setup.sh).\n")
    yaml.safe_dump(c, f, sort_keys=False, default_flow_style=False)
EOF
  # The first start made a certificate before the lab's names were set.
  rm -rf /var/lib/signalith/tls
  systemctl start signalith
  retry 60 readyz || fail "Signalith did not get ready. See: journalctl -u signalith -n 50"
  sg validate >/dev/null || fail "signalith validate found a problem (run it to see)."
}

# ---- 5. Caddy ----

caddy_setup() {
  pinned_key https://dl.cloudsmith.io/public/caddy/stable/gpg.key "$KEY_FPR_CADDY" /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/caddy-stable-archive-keyring.gpg] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" >/etc/apt/sources.list.d/caddy-stable.list
  apt-get update -q
  apt-get install -y -q caddy
  install -m 644 "$CA" /etc/caddy/signalith-ca.pem
  install -d -m 755 /usr/share/testlab
  cat >/usr/share/testlab/about.html <<'EOF'
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>About this lab</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:40em;margin:2em auto;padding:0 1em}</style>
<h1>About the Signalith test lab</h1>
<p>The events here are recorded and simulated attacks (for example Atomic Red Team on a test domain), not a real network, so investigations may end in "Unsure".</p>
<p>This is a shared test system for trying Signalith. By signing in you agree that:</p>
<ul>
<li>Everything you write or upload here can be seen and changed by the other testers.</li>
<li>You add no real customer, production or employer data, and no secrets.</li>
<li>Other testers may connect their own AI tools, so anything you write here can be sent to their AI provider.</li>
<li>The lab's AI assistant may be on: what you ask it, and the events it reads to answer, go to the lab owner's AI provider.</li>
<li>Data may be reset at any time, and accounts end on the date you were given.</li>
<li>You report security issues privately, as <a href="https://github.com/jrsamsanchez/Signalith/blob/main/SECURITY.md">SECURITY.md</a> describes.</li>
</ul>
<p><a href="/">Sign in</a></p>
</html>
EOF
  chmod 644 /usr/share/testlab/about.html
  install -d -o caddy -g caddy /var/log/caddy
  # No admin API: anything on this server could otherwise rewrite the
  # Caddyfile's rules through localhost:2019. Changes need a restart.
  local email=""
  [ -z "$EMAIL" ] || email="email $EMAIL"
  cat >/etc/caddy/Caddyfile <<EOF
{
	admin off
	$email
}

$DOMAIN {
	log {
		output file /var/log/caddy/access.log {
			roll_size 50MiB
			roll_keep 10
		}
		format json
	}
	encode zstd gzip

	# Agents, senders and joining servers use tokens rather than a
	# sign-in: the test lab takes no data from outside. Single sign-on
	# is off on the lab, so its start and callback paths are closed too.
	# internal/api's TestLabClosesEveryTokenRoute checks this list
	# against the routes that work without signing in.
	@closed path /api/ingest* /api/otlp/* /v1 /v1/* /services/collector* /api/osquery/* /api/sensor/* /api/agent/* /api/cluster/join* /api/syslog/* /api/scim/* /api/chat/* /metrics* /api/auth/oidc/* /api/auth/saml/*
	respond @closed 404

	# What testers agree to, readable without signing in.
	handle /about-this-lab {
		header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'"
		root * /usr/share/testlab
		rewrite * /about.html
		file_server
	}

	reverse_proxy https://127.0.0.1:9000 {
		# The client's own address, never one it sent.
		header_up X-Forwarded-For {remote_host}
		# The lab's own name, which Signalith's origin check and passkeys
		# compare against, rather than 127.0.0.1:9000.
		header_up Host {host}
		transport http {
			tls_trust_pool file /etc/caddy/signalith-ca.pem
			tls_server_name localhost
		}
	}
}
EOF
  # As caddy: validating opens the log file, which the service must own.
  chown -R caddy:caddy /var/log/caddy
  runuser -u caddy -- caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
  systemctl enable -q caddy
  systemctl restart caddy
}

# ---- 6. this server's own audit log ----

# The programs this server runs are audited, but the log stays here: the
# lab's Signalith is shared with testers, who must not see the admin's
# sign-ins and commands.
own_audit() {
  apt-get install -y -q auditd >/dev/null
  echo '-a always,exit -F arch=b64 -S execve -k exec' >/etc/audit/rules.d/testlab.rules
  augenrules --load >/dev/null 2>&1 || true
  systemctl enable -q --now auditd
}

# ---- 7. data for testers ----

sample_data() {
  sg sample-data load
  # A fresh week every Monday, so the sample never looks stale.
  cat >/etc/systemd/system/testlab-sample.service <<'EOF'
[Unit]
Description=Signalith test lab: load the sample week again

[Service]
Type=oneshot
User=signalith
Environment=SIGNALITH_STATE_DIR=/var/lib/signalith SIGNALITH_LOOKUPS_DIR=/var/lib/signalith/lookups SIGNALITH_DETECTIONS_DIR=/var/lib/signalith/detections SIGNALITH_DASHBOARDS_DIR=/var/lib/signalith/dashboards SIGNALITH_ARCHIVE_DIR=/var/lib/signalith/archive
ExecStart=/usr/bin/signalith sample-data remove
ExecStart=/usr/bin/signalith sample-data load
EOF
  cat >/etc/systemd/system/testlab-sample.timer <<'EOF'
[Unit]
Description=Signalith test lab: a fresh sample week every Monday

[Timer]
OnCalendar=Mon 05:00 UTC
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable -q --now testlab-sample.timer
}

# A trickle of the real recorded Windows and Sysmon events of the detection
# packs, sent as recorded, so detections fire through the day. The load
# generator is built from the source of the installed release.
live_feed() {
  local ver gov arch
  ver=$(dpkg-query -W -f '${Version}' signalith | cut -d- -f1)
  rm -rf "$LAB/src"
  git clone -q --depth 1 --branch "v$ver" https://github.com/jrsamsanchez/Signalith.git "$LAB/src"
  gov=$(awk '$1 == "go" { print $2 }' "$LAB/src/go.mod")
  arch=$(dpkg --print-architecture)
  if ! /usr/local/go/bin/go version 2>/dev/null | grep -q "go$gov "; then
    # Unpacked only if its SHA-256 is the one go.dev publishes.
    local file="go$gov.linux-$arch.tar.gz" want
    want=$(curl -fsSL 'https://go.dev/dl/?mode=json&include=all' | jq -r --arg f "$file" '.[].files[] | select(.filename == $f) | .sha256')
    [ -n "$want" ] || fail "go.dev lists no checksum for $file"
    curl -fsSL -o "$LAB/$file" "https://go.dev/dl/$file"
    echo "$want  $LAB/$file" | sha256sum -c --quiet - || fail "$file does not match its published checksum"
    rm -rf /usr/local/go
    tar -C /usr/local -xzf "$LAB/$file"
    rm -f "$LAB/$file"
  fi
  (cd "$LAB/src" && CGO_ENABLED=0 /usr/local/go/bin/go build -trimpath -o /usr/local/bin/signalith-loadgen ./cmd/signalith-loadgen)
  rm -rf /usr/local/go "$LAB/src" /root/go /root/.cache/go-build
  # The folder is readable by the feed; its token is root's, handed over
  # by LoadCredential.
  install -d -m 755 /etc/signalith-feed
  install -m 600 /dev/null /etc/signalith-feed/token.txt
  # A run again replaces the feed's token: the old one stops working.
  local old
  for old in $(sg tokens list -json | jq -r '.tokens[] | select(.name | startswith("Test lab live feed")) | .id'); do
    sg tokens revoke -yes "$old" >/dev/null
  done
  sg tokens create -purpose windows "Test lab live feed $(date +%m%d-%H%M%S)" >/etc/signalith-feed/token.txt
  install -m 644 "$CA" /etc/signalith-feed/ca.pem
  # One recorded event every ten seconds, sent as recorded: enough for the
  # detections to keep finding things, few enough to read.
  cat >/etc/signalith-feed/feed.yaml <<'EOF'
name: testlab-feed
description: The test lab's live feed of recorded Windows and Sysmon events.
targets: [https://localhost:9000]
agent_targets: [https://localhost:7779]
ca_file: /etc/signalith-feed/ca.pem
credentials:
  token_file: /run/credentials/testlab-feed.service/token
phases:
  - {name: feed, for: 87600h, agents: {n: 2, rate: 0.1, replay: {attack_share: 1}}}
EOF
  chmod 644 /etc/signalith-feed/ca.pem /etc/signalith-feed/feed.yaml
  cat >/etc/systemd/system/testlab-feed.service <<'EOF'
[Unit]
Description=Signalith test lab: live feed of recorded Windows events
After=signalith.service

[Service]
DynamicUser=yes
LoadCredential=token:/etc/signalith-feed/token.txt
ExecStart=/usr/local/bin/signalith-loadgen run -q -f /etc/signalith-feed/feed.yaml
Restart=always
RestartSec=60
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
# It sends only to Signalith on this server.
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable -q testlab-feed
  # Restarted, not just started: a feed already running would keep the
  # token revoked above.
  systemctl restart testlab-feed
}

# ---- 8. backups, outbound limits, updates ----

backups() {
  install -d -m 700 "$DATA/backups"
  cat >/usr/local/sbin/testlab-backup <<EOF
#!/bin/sh
# Nightly: an OpenSearch snapshot (14 kept) and Signalith's own files.
set -eu
c=$LAB/os-admin
os() { curl -fsS --cacert "\$c/root-ca.pem" --cert "\$c/admin.pem" --key "\$c/admin-key.pem" "\$@"; }
os -X PUT "https://localhost:9200/_snapshot/testlab/nightly-\$(date -u +%Y%m%d-%H%M%S)?wait_for_completion=true" >/dev/null
for s in \$(os https://localhost:9200/_snapshot/testlab/_all | jq -r '.snapshots[].snapshot' | sort | head -n -14); do
  os -X DELETE "https://localhost:9200/_snapshot/testlab/\$s" >/dev/null
done
SIGNALITH_STATE_DIR=/var/lib/signalith SIGNALITH_LOOKUPS_DIR=/var/lib/signalith/lookups SIGNALITH_DETECTIONS_DIR=/var/lib/signalith/detections \\
  SIGNALITH_DASHBOARDS_DIR=/var/lib/signalith/dashboards SIGNALITH_ARCHIVE_DIR=/var/lib/signalith/archive \\
  signalith backup -c /etc/signalith/signalith.yaml -o "$DATA/backups/signalith-\$(date -u +%Y%m%d).zip" >/dev/null
find "$DATA/backups" -name 'signalith-*' -mtime +14 -delete
EOF
  chmod 700 /usr/local/sbin/testlab-backup
  cat >/etc/systemd/system/testlab-backup.service <<'EOF'
[Unit]
Description=Signalith test lab: nightly snapshot and backup
OnSuccess=testlab-backup-copy.service
OnFailure=testlab-backup-failed.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/testlab-backup
EOF
  cat >/etc/systemd/system/testlab-backup.timer <<'EOF'
[Unit]
Description=Signalith test lab: nightly snapshot and backup

[Timer]
OnCalendar=*-*-* 03:30 UTC
Persistent=true

[Install]
WantedBy=timers.target
EOF
  # Hetzner's server backups cover the root disk, not the data volume: keep
  # a week of Signalith backups there, with the master keys in a folder of
  # their own.
  cat >/usr/local/sbin/testlab-backup-copy <<EOF
#!/bin/sh
set -eu
copy() { # newest file matching \$1 into \$2, keeping \$3
  f=\$(ls -1t $DATA/backups/\$1 2>/dev/null | head -n 1)
  [ -n "\$f" ] || return 0
  install -d -m 700 "\$2"
  if cp "\$f" "\$2/.tmp" && cmp -s "\$f" "\$2/.tmp"; then
    mv "\$2/.tmp" "\$2/\$(basename "\$f")"
  else
    rm -f "\$2/.tmp"; echo "copy of \$f failed" >&2; exit 1
  fi
  ls -1t "\$2"/*.zip | tail -n +\$((\$3 + 1)) | xargs -r rm -f
}
copy 'signalith-[0-9]*[0-9].zip' /var/backups/testlab 7
copy '*.master-key.zip' /var/backups/testlab-keys 3
rm -f /etc/motd.d/testlab-backup
EOF
  chmod 700 /usr/local/sbin/testlab-backup-copy
  cat >/etc/systemd/system/testlab-backup-copy.service <<'EOF'
[Unit]
Description=Signalith test lab: copy the nightly backup to the root disk

[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/local/sbin/testlab-backup-copy
EOF
  # The lab sends no mail: a failed backup is said at the next SSH sign-in
  # until a backup works again.
  install -d -m 755 /etc/motd.d
  cat >/etc/systemd/system/testlab-backup-failed.service <<'EOF'
[Unit]
Description=Signalith test lab: say that the nightly backup failed

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo "The test lab backup failed at $(date -u). See: journalctl -u testlab-backup" >/etc/motd.d/testlab-backup'
EOF
  systemctl daemon-reload
  systemctl enable -q --now testlab-backup.timer
}

# In: only SSH and the web, so a service that listens on more than
# loopback by mistake is still closed (Hetzner's firewall also limits SSH
# to the admin's address). Out: nothing on this server needs the cloud's
# metadata service after the first boot, and no service may reach it. OpenSearch talks to this server
# only. Signalith may reach the internet over HTTPS only (feeds, content,
# vulnerability data), never a private or link-local address. The lab sends
# no mail.
outbound() {
  cat >/etc/nftables.conf <<'EOF'
#!/usr/sbin/nft -f
flush ruleset
table inet testlab {
	chain input {
		type filter hook input priority 0; policy drop;
		iif lo accept
		ct state established,related accept
		ct state invalid drop
		meta l4proto { icmp, ipv6-icmp } accept
		udp dport 68 accept
		udp dport 546 accept
		# At most 6 new SSH connections a minute from one IPv4 address or
		# one IPv6 /64. SSH stays open to all: the cloud firewall picks who
		# reaches it, and keys alone sign in.
		tcp dport 22 ct state new meter ssh4 { ip saddr limit rate over 6/minute } drop
		tcp dport 22 ct state new meter ssh6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over 6/minute } drop
		tcp dport { 22, 80, 443 } accept
	}
	chain output {
		type filter hook output priority 0; policy accept;
		ip daddr 169.254.169.254 drop
		# Caddy's admin API is off; nothing but root reaches its port.
		oif lo tcp dport 2019 meta skuid != 0 drop
		oif lo accept
		meta skuid "opensearch" drop
		meta skuid "signalith" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 } drop
		meta skuid "signalith" ip6 daddr { fc00::/7, fe80::/10 } drop
		meta skuid "signalith" tcp dport 443 accept
		meta skuid "signalith" drop
	}
}
EOF
  nft -c -f /etc/nftables.conf
  # cloud-init has done its work and would wait for the metadata service
  # on every boot.
  touch /etc/cloud/cloud-init.disabled
  systemctl enable -q nftables
  systemctl restart nftables
}

updates() {
  cat >/etc/apt/apt.conf.d/52testlab-upgrades <<'EOF'
// Security updates every night; Signalith from its own repository too, so
// the lab runs each release soon after it is published.
Unattended-Upgrade::Origins-Pattern {
	"origin=${distro_id},archive=${distro_codename}-security";
	"site=signalith.io";
	"site=dl.cloudsmith.io,component=main";
};
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:30";
EOF
  echo 'APT::Periodic::Update-Package-Lists "1"; APT::Periodic::Unattended-Upgrade "1";' >/etc/apt/apt.conf.d/20auto-upgrades
}

step volume volume
step signalith signalith_package
step opensearch opensearch_setup
step signalith-config signalith_config
step caddy caddy_setup
step own-audit own_audit
step sample-data sample_data
step live-feed live_feed
step backups backups
step outbound outbound
step updates updates
say "Test lab ready. The built-in admin's first password: sudo cat /etc/signalith/initial-admin-password"
