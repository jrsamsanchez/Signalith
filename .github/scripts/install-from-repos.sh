#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Installs Signalith from the apt and dnf repositories at URL in Ubuntu,
# Debian, Rocky Linux and Fedora containers, with every signature checked,
# and checks the installed version.
#   install-from-repos.sh URL VERSION
set -eu
url=${1%/}; want=$2

# Fresh enough: deploy/repos/build.sh gives apt 14 days (Valid-Until) and
# the Website workflow rebuilds twice a week (at most 4 days apart), so
# fewer than 9 days left, or an rpm repository more than 5 days old, means
# a rebuild was missed. The Package repositories workflow runs this daily,
# so it fails over a week before apt would refuse the repository.
now=$(date -u +%s)
until=$(curl -fsSL "$url/apt/dists/stable/InRelease" | sed -n 's/^Valid-Until: //p')
[ -n "$until" ] || { echo "the apt repository's InRelease has no Valid-Until"; exit 1; }
left=$(( ($(date -u -d "$until" +%s) - now) / 86400 ))
echo "apt repository valid until $until ($left days left)"
[ "$left" -ge 9 ] || { echo "the apt repository expires in $left days: rebuild it (Website workflow)"; exit 1; }
rev=$(curl -fsSL "$url/rpm/repodata/repomd.xml" | sed -n 's:.*<revision>\([0-9]*\)</revision>.*:\1:p')
[ -n "$rev" ] || { echo "the rpm repository's repomd.xml has no revision"; exit 1; }
age=$(( (now - rev) / 86400 ))
echo "rpm repository built $age days ago"
[ "$age" -le 5 ] || { echo "the rpm repository is $age days old: rebuild it (Website workflow)"; exit 1; }

# The commands docs/install-packages.md gives, with the test address.
for image in ubuntu:24.04 debian:12; do
  echo "== apt on $image"
  docker run --rm --network host "$image" sh -euc "
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates > /dev/null
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL -o /etc/apt/keyrings/signalith.asc $url/apt/signalith.asc
    echo 'deb [signed-by=/etc/apt/keyrings/signalith.asc] $url/apt stable main' > /etc/apt/sources.list.d/signalith.list
    apt-get update 2>&1 | tee /tmp/update.txt
    if grep -E '^(W|E):' /tmp/update.txt | grep -qF '$url'; then echo 'apt warned about the repository'; exit 1; fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y signalith
    signalith version | grep -F '$want'
  "
done
for image in rockylinux:9 fedora:42; do
  echo "== dnf on $image"
  docker run --rm --network host "$image" sh -euc "
    curl -fsSL -o /etc/yum.repos.d/signalith.repo $url/rpm/signalith.repo
    grep -qx 'gpgcheck=1' /etc/yum.repos.d/signalith.repo
    grep -qx 'repo_gpgcheck=1' /etc/yum.repos.d/signalith.repo
    grep -qx 'metadata_expire=6h' /etc/yum.repos.d/signalith.repo
    dnf install -y --disablerepo='*' --enablerepo=signalith signalith
    signalith version | grep -F '$want'
  "
done
