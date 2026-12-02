---
description: What signalith.io and these docs count about visitors, and what they send elsewhere.
---

# Privacy on this website

This page is about the website at signalith.io and these docs. Signalith itself, the
program you install, sends nothing to the project: no telemetry, no account and no
call home (see [Where your data goes](data-residency.md)).

## Visit counts

The website and the docs count visits with [GoatCounter](https://www.goatcounter.com),
an open-source counter:

- It sets no cookies and stores nothing in your browser.
- It records the page, the referring site, the screen size, the browser, and the
  country worked out from your address. Your address itself is not stored: GoatCounter
  uses it only briefly, to tell a new visit from a repeated one.
- The counting script is a pinned copy served from signalith.io, checked with a
  hash in the page, and it sends its counts to `signalith.goatcounter.com`.
- A browser that sends **Do Not Track** or **Global Privacy Control** is not counted:
  the script does not send anything.

## GitHub

The docs show the repository's stars and forks at the top of each page. To get them,
your browser asks GitHub's API (`api.github.com`) once and keeps the answer for the
session, so GitHub sees that request like any other visit to GitHub. Links to GitHub,
the releases and the live demo go to those sites, under their own privacy policies.

## No other third parties

The pages load no fonts, scripts, styles or images from anywhere else, and show no ads.
