#!/bin/bash
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# Boots deploy/learnsvc/cloud-init.yaml in a throwaway VM and runs checks.sh
# in it (see README.md). Needs Linux with KVM, qemu-system-x86, qemu-utils,
# cloud-image-utils, gpgv and ubuntu-cloudimage-keyring.
#   run.sh <version> <ok|wrongkey>
set -euo pipefail
version=$1
mode=$2
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

# The Ubuntu 24.04 cloud image, checked against Ubuntu's signed list.
base=https://cloud-images.ubuntu.com/noble/current
img=noble-server-cloudimg-amd64.img
curl -fsSL --retry 3 -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.gpg" -O "$base/$img"
gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SHA256SUMS.gpg SHA256SUMS
grep " \*$img\$" SHA256SUMS | sha256sum -c -
qemu-img resize -q "$img" 20G

python3 "$here/prepare.py" "$version" "$mode" > user-data
printf 'instance-id: learnsvc-vmtest\nlocal-hostname: learn-vmtest\n' > meta-data
cloud-localds seed.img user-data meta-data

# No inbound network at all; outbound through QEMU's own NAT. The serial
# line is the only way anything comes out.
timeout 45m qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 4096 \
  -display none -serial file:serial.log -monitor none \
  -drive file="$img",if=virtio,format=qcow2 \
  -drive file=seed.img,if=virtio,format=raw \
  -nic user,model=virtio-net-pci,restrict=off || echo "run.sh: the VM did not power off by itself (exit $?)"

echo "::group::Serial console"
# Control characters from the boot screen are dropped.
tr -cd '\11\12\15\40-\176' < serial.log
echo "::endgroup::"
grep -a 'VMTEST' serial.log || true
if grep -aq 'setup code (works until' serial.log; then
  echo "run.sh: the setup code was written to the serial line"
  exit 1
fi
want="VMTEST RESULT: PASSED"
if [ "$mode" = wrongkey ]; then want="VMTEST RESULT: PASSED wrongkey"; fi
if ! tr -d '\r' < serial.log | grep -ax "$want" >/dev/null || grep -aq 'VMTEST FAIL' serial.log; then
  echo "run.sh: the VM test did not pass"
  exit 1
fi
echo "run.sh: passed ($mode)"
