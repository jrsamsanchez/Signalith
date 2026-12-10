# VM test of the course sign-up server

`run.sh` boots `../cloud-init.yaml` in a throwaway QEMU VM from the Ubuntu 24.04 cloud image, the same way a new server boots it, and runs `checks.sh` inside. It replaces the checks an owner would otherwise type on the server's console.

    deploy/learnsvc/vmtest/run.sh <version> ok        # first boot, checks, reboot, checks again
    deploy/learnsvc/vmtest/run.sh <version> wrongkey  # first boot must stop and say so

`<version>` is what the server builds: a release tag, or the Go pseudo-version of a pushed commit (`go list -m github.com/jrsamsanchez/signalith@<commit>`).

What it proves:

- First boot finishes; the service and the web server run; no unit failed.
- The service runs sandboxed as its own user, with no capabilities and a system call filter, and was never killed by it.
- Only port 443 listens to the outside; nothing listens on 22 or 80; no SSH server process; root is locked; the serial login is masked and not running.
- The setup code is on the login screen, and never on the serial line.
- The service user can reach the mail port and nothing else; the server itself can fetch updates.
- After a reboot everything is back, the first-boot script did not run again, and a new setup code is shown.
- Updates: the start of the new version during an owner-page update finishes (the recover step leaves a running update to the helper instead of waiting on the service), and an update abandoned by a crashed helper is rolled back at the next start.
- With a wrong signing key for Caddy, first boot stops, the login screen says where, and nothing is left running.

What it cannot prove: anything that needs the real name and address (the Let's Encrypt certificate, mail delivery), passkeys, and Hetzner's "Reset root password". `prepare.py` lists the few lines it changes for the test.
