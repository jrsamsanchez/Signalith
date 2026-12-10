#!/bin/bash
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# Runs inside the test VM (see README.md), as root: once at the end of the
# first boot, then once after a reboot. It checks what an owner would
# otherwise check by hand on the server's console, and reports on the
# serial line, which the runner records. It never prints the setup code.
set -u
mode=$1    # boot1, boot2, wrongkey or emulate-update
exec >/dev/ttyS0 2>&1
bad=0
ok() { echo "VMTEST ok: $1"; }
fail() { echo "VMTEST FAIL: $1"; bad=1; }
check() { # check "what" command...
  local what=$1; shift
  if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi
}
refuse() { # refuse "what" command...: the command must fail
  local what=$1; shift
  if "$@" >/dev/null 2>&1; then fail "$what"; else ok "$what"; fi
}
finish() {
  if [ "$bad" -eq 0 ]; then echo "VMTEST RESULT: $1"; else echo "VMTEST RESULT: FAILED in $mode"; fi
  sync
  systemctl poweroff
  exit 0
}
mark='setup code (works until'
issue=/run/issue.d/learnsvc-setup.issue
# agetty prints the login screen's text only to a terminal, so it gets one.
code_is_shown() { grep -q "$mark" "$issue" 2>/dev/null && script -qec 'agetty --show-issue' /dev/null 2>/dev/null | grep -q "$mark"; }
# The firewall: the rules are loaded now and will be at every boot.
firewall_on() { nft list ruleset | grep -q 'hook input priority .*policy drop' && nft list ruleset | grep -q 'hook output priority .*policy drop' && systemctl is-enabled -q nftables.service; }
no_sshd() { local r=0; pgrep -x 'sshd|sshd-session' >/dev/null || r=$?; [ "$r" -eq 1 ]; }
root_locked() { [ "$(passwd -S root | awk '{print $2}')" = L ]; }
listeners_ok() {
  # Nothing may listen on 22 or 80, and anything that is not on loopback
  # must be port 443.
  local out
  out=$(ss -Hltn) || return 1
  echo "$out" | awk '{print "VMTEST listener: " $4}'
  echo "$out" | awk '{a=$4; p=a; sub(/.*:/,"",p); h=a; sub(/:[^:]*$/,"",h);
    lo = (h ~ /^127\./ || h == "[::1]" || h ~ /%lo$/);
    if (p == 22 || p == 80 || (!lo && p != 443)) bad=1 } END { exit bad }'
}

rb=/var/lib/learnsvc-rollback
# save_like_update: what the helper saves before it swaps the binary: the
# database, the binary, and last the "pending" mark. The service is stopped.
save_like_update() {
  install -d -m 0700 "$rb" &&
  cp /var/lib/learnsvc/learn.db "$rb/learn.db" && chmod 600 "$rb/learn.db" &&
  cp /usr/local/bin/learnsvc "$rb/learnsvc" &&
  printf 'v0.0.1 v0.0.2\n' > "$rb/pending" && chmod 600 "$rb/pending"
}
if [ "$mode" = emulate-update ]; then
  # Runs as learnsvc-helper.service (a test drop-in replaces its command):
  # the steps an update takes around the new binary's start. Starting the
  # service pulls in the recover step, which must leave a running update
  # alone and must not wait on the service.
  exec >>/run/learnsvc-vmtest-emulate.log 2>&1
  systemctl stop learnsvc.service || exit 1
  save_like_update || exit 1
  timeout 90 systemctl start learnsvc.service || { echo "start did not finish"; exit 1; }
  test -e "$rb/pending" || { echo "recover rolled back a running update"; exit 1; }
  rm -f "$rb/pending" "$rb/learn.db" "$rb/learnsvc"
  echo "emulated update finished"
  exit 0
fi
# update_start_finishes: the helper's own "systemctl start" during an
# update finishes, and the update is left to the helper.
update_start_finishes() {
  local d=/run/systemd/system/learnsvc-helper.service.d r
  mkdir -p "$d"
  printf '[Service]\nExecStart=\nExecStart=/usr/local/sbin/learnsvc-vmtest emulate-update\n' > "$d/vmtest.conf"
  systemctl daemon-reload
  timeout 150 systemctl start learnsvc-helper.service; r=$?
  rm -rf "$d"; systemctl daemon-reload
  sed 's/^/VMTEST emulate: /' /run/learnsvc-vmtest-emulate.log 2>/dev/null
  [ "$r" -eq 0 ] && systemctl is-active -q learnsvc.service
}
# crash_is_rolled_back: an update left pending with no helper running (it
# crashed) is undone at the next start of the service, which then runs.
crash_is_rolled_back() {
  systemctl stop learnsvc.service && save_like_update || return 1
  timeout 90 systemctl start learnsvc.service || return 1
  ! test -e "$rb/pending" && systemctl is-active -q learnsvc.service &&
    grep -q 'v0.0.2 was interrupted and was rolled back to v0.0.1' /var/lib/learnsvc/helper-note
}

if [ "$mode" = wrongkey ]; then
  # First boot was given a wrong signing key for Caddy: it must stop,
  # say so on the login screen and leave nothing running.
  check "the login screen says where setup failed" grep -q 'SETUP FAILED at step' /etc/issue.d/learnsvc-failed.issue
  refuse "no setup code next to the failure" grep -q "$mark" "$issue"
  for u in learnsvc.service caddy.service learnsvc-setup-code.timer learnsvc-check.timer learnsvc-relock.timer learnsvc-helper.path; do
    refuse "$u is not running" systemctl is-active "$u"
  done
  refuse "the service was not built" test -e /usr/local/bin/learnsvc
  check "root is locked" root_locked
# The daily root check (learnsvc-check.service) warns the owner when root is
# unlocked after setup; its sandbox must be able to read the lock state.
check "the daily check's sandbox can read root's lock state" systemd-run --quiet --wait --pipe \
  -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes \
  -p ProtectKernelModules=yes -p ProtectKernelLogs=yes -p ProtectControlGroups=yes \
  sh -c '[ "$(passwd -S root | cut -d" " -f2)" = L ]'
  check "no SSH server process" no_sshd
  finish "PASSED wrongkey"
fi

if [ "$mode" = boot2 ]; then
  # Give the boot time to settle and the setup-code timer (1 minute after
  # boot) time to run.
  for i in $(seq 60); do
    if systemctl is-active -q learnsvc.service && code_is_shown; then break; fi
    sleep 5
  done
  check "the first-boot script ran once only" test "$(grep -c 'learnsvc first boot finished' /var/log/cloud-init-output.log)" = 1
  refuse "the setup code is a new one after the reboot" cmp -s /var/lib/learnsvc/setup-code /var/lib/learnsvc-vmtest/code-at-boot1
fi

refuse "no failure notice on the login screen" test -e /etc/issue.d/learnsvc-failed.issue
check "first boot finished" grep -q 'learnsvc first boot finished' /var/log/cloud-init-output.log
check "the firewall drops by default, in and out, and is enabled" firewall_on
for u in learnsvc.service caddy.service learnsvc-setup-code.timer learnsvc-check.timer learnsvc-relock.timer learnsvc-helper.path; do
  check "$u is active" systemctl is-active "$u"
done
failed=$(systemctl --failed --no-legend --plain | awk '{print $1}' | tr '\n' ' ')
if [ -z "$failed" ]; then ok "no failed units"; else fail "failed units: $failed"; fi

# The sandbox: the service runs, as its own user, with no privileges, and
# was not killed by its system call filter.
pid=$(systemctl show -p MainPID --value learnsvc.service)
check "the service runs as learnsvc" test "$(stat -c %U "/proc/$pid")" = learnsvc
check "the service cannot gain privileges" grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$pid/status"
check "the service has a system call filter" grep -q '^Seccomp:[[:space:]]*2$' "/proc/$pid/status"
check "the service holds no capabilities" grep -q '^CapEff:[[:space:]]*0000000000000000$' "/proc/$pid/status"
refuse "the service was never killed by the filter or a credential error" sh -c "journalctl -u learnsvc.service --no-pager | grep -Eq 'SIGSYS|status=31|credential'"
check "the service answers on loopback" sh -c "curl -fsS -m 10 http://127.0.0.1:8475/v1/up | grep -q '\"up\":true'"
check "the service says a setup code waits" sh -c "curl -fsS -m 10 http://127.0.0.1:8475/v1/up | grep -q '\"setup_code\":true'"
echo "VMTEST note: $(systemd-analyze security learnsvc.service --no-pager 2>/dev/null | tail -1)"

check "listeners: 443 only from outside, nothing on 22 or 80" listeners_ok
check "root is locked" root_locked
# The daily root check (learnsvc-check.service) warns the owner when root is
# unlocked after setup; its sandbox must be able to read the lock state.
check "the daily check's sandbox can read root's lock state" systemd-run --quiet --wait --pipe \
  -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes \
  -p ProtectKernelModules=yes -p ProtectKernelLogs=yes -p ProtectControlGroups=yes \
  sh -c '[ "$(passwd -S root | cut -d" " -f2)" = L ]'
check "no SSH server process" no_sshd
refuse "the SSH server cannot be started" systemctl start ssh.service
check "the serial login is masked" test "$(systemctl is-enabled serial-getty@ttyS0.service 2>/dev/null)" = masked
refuse "no serial login is running" systemctl is-active serial-getty@ttyS0.service
check "the setup code is on the login screen" code_is_shown
check "the setup code file is root's alone" test "$(stat -c '%U %a' "$issue")" = "root 600"

# Egress: the server itself may fetch updates; the service user may not
# open anything but the mail port.
check "root can reach the web (control for the next two)" curl -fsS -m 20 -o /dev/null https://example.com
refuse "the service user cannot reach the web" runuser -u learnsvc -- curl -fsS -m 8 -o /dev/null https://example.com
refuse "the service user cannot reach the metadata address" runuser -u learnsvc -- curl -fsS -m 8 -o /dev/null http://169.254.169.254/
check "the service user can reach the mail port" runuser -u learnsvc -- bash -c 'exec 3<>/dev/tcp/smtp.gmail.com/587'

check "package lists update" apt-get -o APT::Update::Error-Mode=any update
check "automatic updates would run" unattended-upgrade --dry-run
refuse "no address in the service or web server logs" sh -c "journalctl -u learnsvc.service -u caddy.service --no-pager | grep -q '@'"

if [ "$mode" = boot1 ]; then
  if [ "$bad" -ne 0 ]; then finish "unused"; fi
  # Keep the stored code (a hash) to compare after the reboot, and come
  # back as a service: cloud-init does not run this again.
  mkdir -p -m 0700 /var/lib/learnsvc-vmtest
  cp /var/lib/learnsvc/setup-code /var/lib/learnsvc-vmtest/code-at-boot1
  systemctl enable learnsvc-vmtest.service
  echo "VMTEST boot1 passed, rebooting"
  sync
  systemctl reboot
  exit 0
fi
# Updates: the start steps an owner-page update takes (the service itself
# was built from this commit, so its recover step is the one under test).
check "an update's own start of the service finishes" update_start_finishes
check "an abandoned update is rolled back at the next start" crash_is_rolled_back
# The service was just started: give it a moment to listen.
check "the service answers after the update checks" sh -c "for i in \$(seq 30); do curl -fsS -m 5 http://127.0.0.1:8475/v1/up | grep -q '\"up\":true' && exit 0; sleep 2; done; exit 1"
echo "VMTEST note: learnsvc $(systemctl is-active learnsvc.service) after the update checks"
journalctl -u learnsvc.service -u learnsvc-recover.service --no-pager -n 15 -o cat | grep -v '@' | sed 's/^/VMTEST log: /'
finish "PASSED"
