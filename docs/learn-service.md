---
description: How the Signalith Fundamentals sign-up server works, how it is built, and what its owner does when something goes wrong.
---

# Course sign-up service

`learn.signalith.io` runs the sign-up for the free
Signalith Fundamentals course (signalith.io/learn): a learner types an
email address, confirms it from a mail, and gets a signed course pass; later it runs
the course's final exam and mails the completion badge. It is a small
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
  address gets at most one mail of a kind (sign-up, final link) an hour and three
  mails a day, and nothing after three
  unconfirmed mails; limits per mail domain and per network, and a daily total,
  stop floods. Each network, and each mail domain from one network, gets a share
  of 60 mails a day (enough for a class behind one address), a mail domain as a
  whole 150, and the last part of the daily total is kept for networks new that day
  and for final-exam links. The proof-of-work grows as the day's mails fill. The
  owner gets a mail naming the source when one uses its share. Limits that say
  something about an address are silent, so the form never tells anyone whether an
  address is signed up.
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
- **Updates.** Once a day a small root helper looks at the repository's latest
  published release. It offers it on the owner page only if the release's commit is
  on `main`, passed CI, and changed `learnsvc` since the running version, and only if
the Go module proxy's copy of that version is the same commit. Pressing
  **Install** (with the hardware key) builds exactly that release from source through
  the Go module proxy, checked against the Go checksum database. Before the new
  version starts, the helper copies the database and the old program to a root-only
  folder; while the new version is checked, the service refuses every change. If the
  new version does not answer as itself and pass a self-test within a minute, or the
  server restarts in the middle, the old version and database come back. Either way
  the owner gets a mail.
  A release is offered only after the owner approved it on GitHub as well: for
  each release tag, the **Learn server release** workflow checks that the Go module
  proxy holds the tagged commit, then waits in the `learn-release` environment,
  whose only reviewer is the owner. The server reads that approval from GitHub and
  checks it was given by the owner's account, for that tag and commit. Until then
  the owner page and the digest say that the release waits for approval.
  **Check for updates now** on the owner page (any passkey, at most six times a
  day) runs the same check at once instead of waiting for the daily one; it only
  looks, and installing still needs **Install** and the hardware key.
  **What this means, in plain words:** the owner's GitHub account can put code on
  this server that runs as root. That includes any token or app that acts as the
  account: a classic personal access token with the `repo` scope, a fine-grained
  token allowed to write deployments here, or an app authorized to act for it. A
  push to the repository or a workflow cannot approve, but those can. Approving
  means "I made this release". Never approve a request you did not expect, and
  never rename the account or the repository while a server runs (updates would
  stop).
- **Operating system.** Ubuntu's security updates install themselves each night, and
  the server restarts at 04:40 UTC when one needs it. Caddy updates from Caddy's own
  signed package repository, which therefore is trusted with the server too. The
  daily digest warns when the last successful package update is over three days old,
  and a failed update or helper job mails the owner.
- **Events.** Every owner-visible event is kept in a hash-chained log, so a gap or an
  edit shows.

## The final exam and the badge

The same server runs the course's practical final and mails its completion badge.
Both are **off** until the owner turns them on: on the owner page, **Open the
final** and **Start issuing badges** (each needs the hardware key, and mails the
owner). **Close the final** and **Stop issuing badges** turn them off again with
any passkey; pausing sign-ups also stops new attempts and badges. An attempt that
is already open is never cut off: while the final is closed or paused, a link
request mails a link only to an address with an open attempt (every address hears
the same reply), and that attempt can be resumed and finished. The course site
shows "Final exam: coming soon" until the badge key is in the site's keys file.

- **Getting in.** On `https://learn.signalith.io/final/` a learner types the address
  they confirmed when they started the course, with the same proof-of-work and the
  same limits as the start page. Only a confirmed address that is not on the
  never-mail list gets a one-time link (30 minutes); every other address hears the
  same "check your inbox". The link opens an 8-hour session tied to that address.
  There are no learner accounts.
- **An attempt.** Starting makes a new scenario from a random seed and keeps its plan,
  encrypted, on the server; the page gets the briefing and the 10 questions, never
  the answers. The learner downloads the attempt's file (at most 5 times), loads it
  into their own Signalith with an agent token exactly as in the module 2 lab, and
  presses **I've loaded it**, which starts a 4-hour clock (an attempt never loaded
  ends 24 hours after it started). One restart with a new scenario is allowed.
  Answers are submitted once and the page hears only **pass** or **fail**. After a
  fail the address waits 24 hours, after a second 72 hours, then 7 days; an attempt
  that runs out of time counts as a fail. Starts are also limited per network.
  **Delete my data** does not end a running cool-down: the server keeps, under the
  address's lookup hash (like the never-mail list), only when it ends and how many
  fails led to it, and sweeps that row when it ends. An attempt still open when its
  address is deleted counts as a fail.
- **The scenario's seed.** Each attempt row holds a random ref; the scenario's seed
  is an HMAC of it under the token key, so the database alone never gives a seed,
  and the seed itself is kept only inside the encrypted plan. The ref and the plan
  are wiped when the attempt ends. The generator is ChaCha8 (plan format 2).
- **The badge.** After a pass the learner types a name. It must follow the name rules
  (letters, spaces and `. ' -`, Latin plus at most one other script, no digits, links
  or invisible characters, and no word that claims to speak for the project or a
  vendor). The server signs a badge (a JWS, EdDSA) and mails it to the address, as a
  link to `https://signalith.io/learn/badge/` and as the attached `badge.jws`. A pass
  gets one badge. The name is never stored: only the SHA-256 of the signed payload is
  kept, on the issued list, which is not linked to the address. A badge mail is tried
  for about two weeks; if it is dropped (refused for good, the address deleted, or out
  of tries), the badge moves to the revoked list (the published issued list only
  grows), the pass may ask for a badge again from the final page, and the owner gets
  an alert.
- **A lost badge.** The pass keeps its badge's random id and issue time, sealed with
  the data key on the attempt (so they go when the address does), and never the
  name. A learner who lost the mail asks for a final link, and the final page offers
  **Mail my badge again**: the name typed there, with the kept id and time, rebuilds
  the payload, and only if it hashes to a badge on the issued list that is not
  revoked is that same badge signed and mailed again. Another name gets nothing, and
  nothing new is listed. Asks are limited to 5 a day per pass, wrong names included.
  Names are easy to guess, so someone holding both the database and its data key
  can test name guesses for an address against the issued list.
  A badge signed before the current key cannot be mailed again from the page (the
  badge page accepts a badge only inside its key's window); nor can a badge from
  before this feature, or a revoked one.
- **Checking a badge.** The badge page asks
  `https://learn.signalith.io/v1/lists/check?h=<hash>`, which answers `issued`,
  `revoked`, `unknown` (not issued by us) or `unavailable` (the page says it could not
  check). It is the only route another site (signalith.io) may read. A hash the list
  does not hold is `unknown` only while the issued list is known to be complete;
  otherwise it is `unavailable`. The rule: the list is marked complete once, when
  the first badge key is made on a database that never had a badge key or a badge
  and was never restored, unless the owner ticked "An earlier server issued badges"
  before starting badges (a server rebuilt without a restore cannot tell itself from
  the first one). A restore marks it incomplete for good, since badges issued after
  the backup are not in it; making a new key on the same database (rotation) does
  not change it. The owner page shows whether it is complete. The owner page revokes
  a badge by its hash, with the hardware key; a revoke cannot be undone. When the
  server cannot answer, the page reads the copies the website publishes (below).
- **The badge key.** An Ed25519 key in its own file, `/var/lib/learnsvc/badge.key`
  (mode 0600), made by the service when badges are first turned on. It is **never in a
  backup** and never leaves the server. When it is made, the owner gets a mail with its
  `kid` and fingerprint; `https://learn.signalith.io/v1/badge-key` and the owner page
  show its public half, to copy into `tools/learn/badge-keys.json` after checking it
  against that mail. If the server is lost, the new server makes a new key: add it to
  the keys file and mark the old one retired. Badges the old key signed still check
  against the issued list, which is in the backups. The service opens the key without
  following links and refuses anything but a plain file of mode 0600; it syncs the
  folder after making the key. **To rotate the key**, delete the file
  (`/var/lib/learnsvc/badge.key`) and restart the service: a new key is made when a
  badge is next needed (or badges are next turned on), and its kid and fingerprint
  are mailed to you. Add it to the keys file and mark the old one retired.
- **Alerts.** The daily digest counts attempts started, passed and failed and badges
  issued, and warns (and mails at once) if more badges stand (issued and not revoked)
  than attempts ever passed.

What the badge shows is limited, and the final page says so: it is a completion
badge, not a certification; it shows that an attempt tied to a verified address
passed, not who took it; the exam's events are on the learner's machine.

Deliberate differences from the design (for the security review):

- D1. No Signalith change: the exam file is a JSONL file loaded through `/api/ingest`
  like the module 2 lab; questions are answered from events, never from finding ids.
- D2. The final is reached by typing a confirmed address and following a mailed
  one-time link, not with a learner token.
- D3. The badge is issued from the attempt's session after a pass and goes only by
  mail; the mail is the confirmation.
- D4. The badge key is a file of the service itself, not a separate signing process;
  the issued list is what a badge is trusted by.
- D5. The badge page checks the live list route first and the static lists the
  Website workflow pulls (below) when it cannot answer. The workflow writes the
  lists into the site it deploys instead of committing them, so it needs no write
  access to the repository.
- D6. Everything is off until the owner turns it on.

## The published badge lists

The badge page asks the server first. When the server cannot answer (it is down, or
its list is not known to be complete), it reads two files the website publishes:
`https://signalith.io/learn/issued.json` and `/learn/revoked.json`, each
`{"updated":<unix time>,"hashes":[...]}` with sorted lowercase SHA-256 hashes. A
badge revoked in either source is revoked. If either file does not load, or the
badge is dated after the files were made, the page says "Signature valid, could not
check".

The files are **pulled**, so the server holds no GitHub credential. The Website
workflow (`.github/workflows/pages.yml`) runs every six hours, on every push to the
site and after each release; before it uploads the site, its build job (read-only,
no secrets) runs `.github/scripts/learn-lists.py`, which:

- does nothing while `tools/learn/badge-keys.json` lists no key;
- reads `GET https://learn.signalith.io/v1/lists` (both lists and whether the issued
  list is complete; 30 requests an hour per network, served while paused) over https
  with a timeout, a size cap and no redirects;
- reads the copies signalith.io serves now, and checks everything strictly: sorted,
  unique, lowercase 64-hex hashes, at most 50,000; revoked a subset of issued; the
  issued and revoked lists only grow; and at most 5 new badges an hour and 20 a day
  since the published copy was made. While the server says its list is not complete
  (after a restore), hashes that only the published copy holds are kept;
- writes both files into the site. With no published copy yet, it publishes only
  from a complete list (the first publication).

**When it fails, the website is not deployed** (not even a docs change), the
**Website** run goes red, and CI alerts opens an issue, which GitHub mails to you.
Read the failed run's "Publish the badge lists" step:

- *the server answered something that is not a valid list*: check
  `https://learn.signalith.io/v1/up` and the owner page. Until it is fixed no site
  change deploys.

If the server simply does not answer (down, or an error page), the run does not
fail: it publishes the lists already on signalith.io again, unchanged and with their
own date, and logs a warning. Badges newer than that date then show "could not
check" on the badge page until the server is back. The Learn server watch tells you
the server is down. If the published lists are more than two days old, or nothing is
published yet, an unreachable server fails the run, so CI alerts mails you. To deploy an
urgent site fix meanwhile, run the Website workflow by hand with **allow growth**
ticked: it publishes the old lists with their old date.
- *hashes left the issued or revoked list*: a complete server lost badges it once
  listed. Do not work around it: pause the service and treat it as a break-in (below).
- *more new badges than expected*: check the owner page's counts against the passes,
  and the mails about badges. If the badges are real, run the Website workflow by hand
  (Actions, Website, Run workflow) with **allow growth** ticked; the ceiling then only
  warns. If they are not, pause and follow the break-in runbook.
- *nothing is published yet and the list is not complete*: the first publication must
  come from a server whose list is complete; see the owner page.

## Building the server

Once, before the first server, on github.com in a phone browser (the GitHub app
does not show these pages):

1. **Settings → Environments → New environment**, name `learn-release`. Tick
   **Required reviewers** and add yourself; leave **Prevent self-review** off (you
   are the only reviewer and you push the tags); untick **Allow administrators to
   bypass configured protection rules**; under **Deployment branches and tags**
   choose **Selected branches and tags** and add the tag rule `v*`. Save.
2. **Settings → Branches** (or **Rules → Rulesets**) for `main`: require a pull
   request, require the `ci-passed` check, block force pushes, and allow no bypass.
   Otherwise anyone with write access can put a commit into your next release.
3. **Settings → Rules → Rulesets → New tag ruleset** for `v*`: block updates and
   deletions, so a release tag can never be moved.
4. Your account's **Settings → Developer settings → Personal access tokens**
   (both kinds) and **Settings → Applications** (authorized OAuth and GitHub apps):
   delete every token and app you do not use, and any that may act on this
   repository with the `repo` scope or deployment rights. Each of them could approve
   a learn server update as you.

If the environment is made after a release was tagged, that release's run passed
without asking anyone: open its **Learn server release** run, press **Re-run all
jobs**, and approve.

The outside watch (`.github/workflows/learn-watch.yml`) is scheduled every 15
minutes, but GitHub starts scheduled jobs when it has room: in this repository that
has meant hours late, and in practice about one run a day. Count on the daily digest
as the dependable signal, and on the watch as a second one.

The first release that can build the server is the one after 0.4.5.

1. In the Hetzner Console, make a **new project** just for this server. Do not
   create an API token in it, and do not attach it to any other server's network.
2. In that project, under **Primary IPs**, create an IPv4 and an IPv6 address in the
   location you will use (Germany). Point `learn.signalith.io`'s A record at the IPv4
   and its AAAA record at the IPv6, and wait until the names resolve. Caddy fetches
   the certificate as soon as the server is up, so the names must be right first.
3. Create the server with those two addresses: Ubuntu 24.04, the smallest shared-CPU
   type with 4 GB of memory, no SSH key, backups and snapshots **off** (the
   program's own encrypted backups replace them).
4. Open the release's page on GitHub and its file
   `deploy/learnsvc/cloud-init.yaml` **at that release's tag** (not on `main`), and
   paste it whole into **Cloud config**. The release notes give the file's SHA-256.
5. After about fifteen minutes, open the server's **Console**. The login screen shows
   a setup code (press Enter if the screen is blank). If it says **SETUP FAILED at
   step N** instead, nothing was started: delete the server and build a new one.
   From outside, `https://learn.signalith.io/v1/up` shows `"setup_code":true` once
   a code is waiting there.
6. On `https://learn.signalith.io/setup/`, type the code, then follow the page: your
   own email address, the mail account's app password, two passkeys (one the
   hardware key), and the backup key. The backup key's recovery code is shown
   once: write it down on paper and keep it away from the phone.
7. Press **Finish**. The setup page closes for good, and the course sign-up opens.

The setup page shows the SHA-256 of the cloud config the server was built from.
It must match the one in the release notes of the release you used.

## Mail copies at Google

Google keeps a copy of every mail the server sends in the Sent folder of
`learn@signalith.io`, and the backup mails collect in the owner's own mailbox.
The privacy notice promises that both are deleted within 35 days. The server cannot
do that (the mail account has IMAP and POP switched off on purpose), and Gmail's own
auto-deletion setting applies to every mailbox of the organization at once, so do not
use it for this. Two small scripts at Google do it instead: each moves old mail to
Trash, and Gmail empties Trash 30 days later.

The scripts must be in place by **2027-01-05**, four weeks after the first learner
signed up. Until they are, empty the Sent folder and the Trash of
`learn@signalith.io` by hand before that date and every two weeks after.

Rules for both scripts, because each can read the mailbox it runs in:

- The script belongs to the mailbox it cleans. Do not share the project with anyone,
  and do not deploy it as a web app or an API.
- It runs from a time trigger only.
- It uses `GmailApp` only to search and to move threads to Trash. Do not switch on
  the advanced Gmail service, and do not approve any permission beyond the one
  Google asks for on the first run (manage that mailbox's mail). If Google later
  asks the script for another permission, something changed it: refuse.
- Removing the trigger breaks the privacy promise. Google mails the script's owner
  when a run fails; treat that mail like a server warning.

**In the mail account.** Signed in as `learn@signalith.io`, on
[script.google.com](https://script.google.com) make a new project, replace its code
with this, and save:

```js
// Moves to Trash everything in this mailbox that is older than three days.
// Gmail empties Trash 30 days later.
function cleanCourseMail() {
  for (let i = 0; i < 20; i++) {
    const threads = GmailApp.search('older_than:3d', 0, 100);
    if (threads.length === 0) break;
    GmailApp.moveThreadsToTrash(threads);
  }
}
```

Then **Triggers → Add trigger**: function `cleanCourseMail`, time-driven, day timer,
any hour.

Learners may write to that address, and their mail is removed after three days too:
in that mailbox's Gmail settings, forward incoming mail to your own address so you
see it.

**In your own mailbox.** The same steps, signed in as yourself, so that only old
backup mails go:

```js
// Moves to Trash the course server's backup mails that are older than four days.
function cleanCourseBackups() {
  for (let i = 0; i < 20; i++) {
    const threads = GmailApp.search('from:learn@signalith.io has:attachment older_than:4d', 0, 100);
    if (threads.length === 0) break;
    GmailApp.moveThreadsToTrash(threads);
  }
}
```

Only the newest backup mail is ever needed for a restore. A backup mail that was
moved to Trash can still be taken out of Trash for 30 days.

## Runbook

**GitHub opened a "Red on main: Learn server watch" issue, or the daily digest did
not arrive.** A GitHub workflow checks the server from outside when GitHub runs its
schedule (set to every 15 minutes, in practice often hours apart) and opens that
issue once when the server does not answer or its mail is stuck; it closes the issue
when the server is fine again. GitHub turns that schedule off after 60 days without
activity in the repository (and mails you). A missing digest (it comes at 13:00 UTC)
is the other sign, and the one to rely on. Open `https://learn.signalith.io/v1/up`: no answer means the server is down
(restart it in the Hetzner Console); `"mail_ok":false` means mail is stuck (check the
mail account's app password on the owner page).

**A mail says something happened that you did not do.** Press the pause link in that
mail. New sign-ups stop at once. Then sign in on the owner page with your hardware
key and look at the event log.

**You lost your phone.** Sign in with the hardware key on another device, **add** a
new passkey first, and only then remove the phone's. The owner page never lets the
passkeys drop below two.

**You lost every passkey.** In the Hetzner Console, use **Reset root password** for
the server, open its **Console**, log in as root, and run `learnsvc setup reset`
(type `RESET`). This removes the passkeys and puts a new setup code on the login
screen, and locks root's password again; you are mailed about it. (If you stop
before that, root is locked again by itself an hour after the last console logout.) Log out, then
register two passkeys on the setup page and press Finish. Losing only the hardware
key is handled the same way: it can never be removed or replaced from the owner page.

**The server is gone.** Build a new one as above. Restore works only on a server
that has never finished setup. On its setup page, choose
**Restore**, pick the newest backup mail's attachment, and type the recovery code.
The server restarts with the old list and keys; register two passkeys and make a new
backup key, since the old ones are not restored. A deletion from the last day
before the loss may come back with the backup.

**A mail says badges were issued that nobody passed, or a badge key you did not
expect.** Pause with the link in that mail (it also stops new badges), and treat it as
a break-in below. In `tools/learn/badge-keys.json`, mark the server's badge key
`compromised` with `not_after` set to the last time you trust. The issued list lives
on the server, in its backups and in the published copy on signalith.io, which keeps
every hash it ever listed; but a server rebuilt without a restore starts with an empty
list. On such a server, tick
**An earlier server issued badges** on the owner page before you first start issuing
badges, so earlier badges show as "could not check" on the badge page rather than
"not issued by us".

**The server may have been broken into.** Pause sign-ups with the link in any alert,
then delete the server in the Hetzner Console. Build a new one and do **not** restore
a backup: a backup carries the same data keys, which an intruder may have copied.
Learners sign up again on the new server. (Restoring onto fresh keys is not built
yet.)

**Restore drill.** Twice a year, the owner page reminds you to check that the
recovery code still opens the newest backup. Build a throwaway server, restore onto
it, check the counts, and delete the server.
