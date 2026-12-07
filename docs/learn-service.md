---
description: How the Signalith Fundamentals sign-up server works, how it is built, and what its owner does when something goes wrong.
---

# Course sign-up service

`learn.signalith.io` runs the sign-up for the free
[Signalith Fundamentals](https://signalith.io/learn/) course: a learner types an
email address, confirms it from a mail, and gets a signed course pass. It is a small
Go program, `learnsvc` (`cmd/learnsvc`, `internal/learnsvc`), on one server. What it
keeps about learners is on the [Privacy](privacy.md#signalith-fundamentals) page.

This page is for the person who runs it. Nothing on it needs a terminal except the
two rescue steps at the end, which use the server's own console in the Hetzner
Console.

## How it is built

- **One server, no logins over the network.** The server has no SSH server and a
  locked root account. Its firewall lets in HTTPS only. The program runs as its own
  user in a systemd sandbox and may connect out only to DNS and the mail port.
- **Keys.** Four data keys are made on first boot and stored only as systemd
  encrypted credentials: one encrypts addresses (AES-256-GCM), two key the hashes for
  lookups and one-time links, one signs course passes (Ed25519). None is in the
  database, a log or a backup's plain text.
- **Links.** Confirmation, delete and pause links are random, one-time, and kept only
  as hashes. They sit after `#` in the link, so they never reach a web server log.
- **Abuse limits.** Each sign-up needs a small proof-of-work from the browser. One
  address gets at most one mail an hour and three a day, and nothing after three
  unconfirmed mails; limits per mail domain and per network, and a daily total,
  stop floods. Limits that say something about an address are silent, so the
  form never tells anyone whether an address is signed up.
- **The owner.** The owner page opens only with a passkey. Two are required, one of
  them a hardware security key; the hardware key is also needed to add or remove a
  passkey, change the mail password, make a new backup key or install an update.
  Every sign-in and every change mails the owner at once. Those mails carry a link
  that can only **pause** new sign-ups, never do anything else.
- **Pausing itself.** Each Monday the owner gets an "I'm here" mail. If nobody presses
  it for 21 days, new sign-ups pause themselves until the owner signs in.
- **Backups.** Each night the program writes an encrypted backup of the database and
  the data keys, to a backup key whose private half exists only as the owner's
  recovery code. The server keeps the last seven and mails one to the owner each
  Sunday and after any deletion. The server cannot open its own backups.
- **Updates.** The owner page offers an update when a newer Signalith release exists.
  Pressing it (with the hardware key) asks a small root helper to build that release
  from source through the Go module proxy, checked against the Go checksum database,
  and install it. If the new version does not answer within a minute, the helper
  puts the previous version and database back. Either way the owner gets a mail.
  Ubuntu's security updates install themselves each night. Note what this means: a
  release tag on the Signalith repository, plus the owner's tap on Install, runs
  that release's code as root on the server. Guard the GitHub account accordingly.
- **Events.** Every owner-visible event is kept in a hash-chained log, so a gap or an
  edit shows.

## Building the server

1. In the Hetzner Console, create a server: Ubuntu 24.04, the smallest shared-CPU
   type with 4 GB of memory, no SSH key, backups and snapshots **off** (the
   program's own encrypted backups replace them).
2. Paste [`deploy/learnsvc/cloud-init.yaml`](https://github.com/jrsamsanchez/Signalith/blob/main/deploy/learnsvc/cloud-init.yaml)
   into **Cloud config**.
3. Point `learn.signalith.io`'s A record at the server's address.
4. After about ten minutes, open the server's **Console**. The login screen shows a
   setup code (press Enter if the screen is blank).
5. On `https://learn.signalith.io/setup/`, type the code, then follow the page: your
   own email address, the mail account's app password, two passkeys (one the
   hardware key), and the backup key. The backup key's recovery code is shown
   once: write it down on paper and keep it away from the phone.
6. Press **Finish**. The setup page closes for good, and the course sign-up opens.

The setup page shows the SHA-256 of the cloud config the server was built from.
It must match `sha256sum deploy/learnsvc/cloud-init.yaml` for the release you used.

## Runbook

**A mail says something happened that you did not do.** Press the pause link in that
mail. New sign-ups stop at once. Then sign in on the owner page with your hardware
key and look at the event log.

**You lost your phone.** Sign in with the hardware key on another device, remove the
phone's passkey, and add a new one.

**You lost every passkey.** In the Hetzner Console, use **Reset root password** for
the server, open its **Console**, log in as root, and run `learnsvc setup reset`
(type `RESET`). This removes the passkeys and puts a new setup code on the login
screen, and locks root's password again; you are mailed about it. Log out, then
register two passkeys on the setup page and press Finish. Losing only the hardware
key is handled the same way: it can never be removed or replaced from the owner page.

**The server is gone.** Build a new one as above. Restore works only on a server
that has never finished setup. On its setup page, choose
**Restore**, pick the newest backup mail's attachment, and type the recovery code.
The server restarts with the old list and keys; register two passkeys and make a new
backup key, since the old ones are not restored. A deletion from the last day
before the loss may come back with the backup.

**The server may have been broken into.** Pause sign-ups with the link in any alert,
then delete the server in the Hetzner Console. Build a new one and do **not** restore
a backup: a backup carries the same data keys, which an intruder may have copied.
Learners sign up again on the new server. (Restoring onto fresh keys is not built
yet.)

**Restore drill.** Twice a year, the owner page reminds you to check that the
recovery code still opens the newest backup. Build a throwaway server, restore onto
it, check the counts, and delete the server.
