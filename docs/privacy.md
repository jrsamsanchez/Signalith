---
description: What signalith.io, these docs and the Signalith Fundamentals course keep about you, and what they send elsewhere.
---

# Privacy on this website

This page is about the website at signalith.io, these docs and the
[Signalith Fundamentals](#signalith-fundamentals) course sign-up. Signalith itself, the
program you install, sends nothing to the project: no telemetry, no account and no
call home (see [Where your data goes](data-residency.md)).

## Visit counts

The website and the docs count visits with [GoatCounter](https://www.goatcounter.com),
an open-source counter:

- The counter sets no cookies and stores nothing in your browser.
- It records the page, the referring site, the screen size, the browser, and the
  country worked out from your address. Your address itself is not stored: GoatCounter
  uses it only briefly, to tell a new visit from a repeated one.
- The counting script is a pinned copy served from signalith.io, checked with a
  hash in the page, and it sends its counts to `signalith.goatcounter.com`.
- A browser that sends **Do Not Track** or **Global Privacy Control** is not counted:
  the script does not send anything.

## Course progress

The [Signalith Fundamentals](https://signalith.io/learn/) course pages remember which
lab steps you ticked, which answers you got right and which knowledge checks you passed,
so you can pick up where you left off. That record is kept in your browser's local
storage under the name `signalith.learn.v1` and is never sent anywhere: answers are
checked in the page itself. Choose **Reset my progress** on the course page, or clear
this site's data in your browser, to remove it.

## GitHub

The docs show the repository's stars and forks at the top of each page. To get them,
your browser asks GitHub's API (`api.github.com`) once and keeps the answer for the
session, so GitHub sees that request like any other visit to GitHub. Links to GitHub,
the releases and the live demo go to those sites, under their own privacy policies.

## No other third parties

The pages load no fonts, scripts, styles or images from anywhere else, and show no ads.

## Signalith Fundamentals

The free course asks for an email address at `learn.signalith.io`. This section is
everything that happens to it. The course is a personal open-source project run by
Samuel Sanchez Jr.; write to `learn@signalith.io` with any question about your data.

**What is kept.** Your address, encrypted on the course server with a key only that
server holds, and a keyed hash of it to find it again. Beside it: when you confirmed
it, whether you asked for mail about course changes, which version of this notice you
agreed to, and when you last used it. Nothing else: no name, no password, no profile.

**What it is used for.** To confirm the address is yours, to send the mails you ask
for (the confirmation link and the delete links), and, only if you ticked the box,
an occasional mail about changes to the course. Every mail has a link to delete your
data. Nothing is sold, shared or used for advertising, and mails carry no tracking
pixels and no tracked links.

**Your network.** To stop one place from signing up thousands of addresses, the
server keeps a keyed hash of your network (your address with its last part cut off)
for up to a week. It never stores your full IP address, and the web server keeps
no access log. When one network or one mail domain uses its share of a day's mails, the
owner gets a mail naming that network (with its last part cut off) and mail
domain, to tell a class from misuse; the server's own log does not name them.

**In your browser.** After you confirm, your browser keeps a signed course pass so
the lessons open without asking again. It holds only when it was issued and when
it ends, not your address. No cookies are set for learners.

**The final exam and badge** (once they open). For each attempt the server keeps
when it started and ended, its result, how many cool-down days apply, and the
scenario it gave you, encrypted and wiped when the attempt ends. Attempts that did
not pass are deleted after 90 days; all of them go when your address is deleted.
If a cool-down is still running when you delete your data, the server keeps, under
the same keyed hash of your address as the never-mail list, only when that cool-down
ends and how many attempts led to it, so deleting cannot skip it; that row is
deleted when the cool-down ends. An attempt still open when you delete your data
counts as not passed.
The name you type for a badge goes into the badge and the mail that carries it, and
is not kept: the server keeps only a hash of the signed badge, on a list of issued
badges that is not linked to your address, so it can answer whether a badge is
real. So that a lost badge can be mailed again, your passed attempt also keeps the
badge's random id and the time it was issued, encrypted; with the name you type
again they rebuild the same badge, and they are deleted with your address. The badge check page at `signalith.io/learn/badge/` sends
that hash, never the badge or the name, to `learn.signalith.io`.

**How long.** An address that is never confirmed is deleted after a day. A confirmed
one is kept until you delete it, or deleted on its own after a year without use.
**Delete my data** on any course page, or the link in any course mail, removes it at
once. If you choose **Never email me again**, only the keyed hash is kept, so the
address cannot be signed up again; the address itself is gone.

**Backups.** The server makes an encrypted backup every night and keeps the last
seven. A copy goes to the owner's mailbox each week and after any deletion, and
those copies are deleted within 35 days. Backups open only with a recovery code kept
offline. If the server ever has to be rebuilt from a backup, a deletion made in the
last day before the failure could come back. If you deleted your data then, you
can delete again or write to `learn@signalith.io`.

**Who handles it.** The course server runs at Hetzner Online in Germany. Mail is sent
through Google Workspace for `signalith.io`, so Google carries each mail to your
mailbox and keeps a copy of it, with your address, in the mailbox that sent it.
Those copies are deleted within 35 days. Apart from Google, which carries our
mail, nobody else receives your address. The owner page shows counts, not
addresses.

**Your rights.** You can see, correct or delete what is kept about you, and withdraw
your consent, at any time: use **Delete my data**, or write to `learn@signalith.io`.
You can also complain to your data protection authority.
