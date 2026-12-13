---
description: The December 2026 AI-assisted security reviews of Signalith: of 0.4.9 and its public test lab, fixed in 0.5.0, and of the finished 1.0 code, fixed in 1.0.0.
---

# Security review, December 2026

On 12 December 2026 we tested the Signalith public test lab, lab.signalith.io, running
Signalith 0.4.9, and reviewed the 0.4.9 source code. The goal was to find what an outside
attacker, or a signed-in user with too little access, could do. This page explains how we
tested, what we found, and what [0.5.0](https://github.com/jrsamsanchez/Signalith/releases/tag/v0.5.0)
changed.

**What this is and isn't.** This was an AI-assisted review run by the Signalith maintainer
on a lab the maintainer owns. It was not an independent audit. Claude Mythos 5.2 read the
code and checked every fix; it did not write the fixes, which were written by other Claude
models, the same way as the rest of Signalith. Every finding was checked against the code
and, where it was safe, against the running lab. No third party has reviewed or endorsed
these results. See [Built with AI](built-with-ai.md) for how Signalith is made and
reviewed.

## Scope

- Live testing: lab.signalith.io only. We sent no traffic to any other server.
- Code review: the Signalith source at release 0.4.9, which is the code the lab ran.
- What we covered: sign-in, two-step sign-in, sessions and cookies, roles and tenants
  across every API route, data intake, search, detections, the web interface (headers,
  cross-site requests), the AI features, the course sign-up server, the release and
  package pipeline, TLS and the reverse proxy, and open network ports.
- What we didn't cover live: single sign-on, SCIM and chat integrations (all turned off
  on the lab), Windows and macOS installs, and the course sign-up server. These were
  covered in code only.

## Method

1. **Without signing in.** We checked TLS versions and ciphers, the certificate, security
   headers, and open ports. We sent one request with no credentials to each of the 359 API
   route patterns, plus a few path and header tricks.
2. **As test users.** We used two test accounts the maintainer created, one Viewer and one
   Analyst. Both went through first sign-in, a password change and two-step setup. Then we
   sent requests to every route as each role to see whether any route answered a role it
   shouldn't.
3. **Code review.** Four AI reviewers using Claude Mythos 5.2 read the 0.4.9 source by
   area. For each finding they wrote a test that showed it on a local test server, and one
   small, safe request that would confirm it on the lab, which we then ran.
4. **Fix checks.** Mythos read each fix and tried to get around it, up to three rounds per
   fix. Gaps it found in early versions of the fixes were closed before they were merged.

Rules we followed: no load or flooding tests on the lab, at most one small request to
confirm each resource-use finding, and no changes to other users' accounts or data. The
lab is shared with outside testers, so we used only the two test accounts.

## Summary

- We found no way to sign in without valid credentials, skip two-step sign-in, gain a
  higher role, or reach another tenant's data as a tenant user.
- TLS, security headers, session cookies and cross-site request protection all held up.
- Every route refused anyone who wasn't signed in. A Viewer couldn't reach any Analyst or
  Admin route, and an Analyst couldn't reach any Admin route. We didn't send 16 Admin
  requests that would act on the whole lab if a check failed, such as restarts and key
  rotation; we checked those in code.
- The main problem area was resource use: several ways for a request to make the server
  hold far more memory or CPU than its limits allow, and one way to keep a detection from
  seeing an event. One of them needed no account. All are fixed in 0.5.0.
- Two of the problems that need no sign-in couldn't be reached on the lab, because the
  lab's reverse proxy blocks those paths. Other installs may not block them, so they were
  fixed in the product.

## Findings

| ID | Severity | Area | Lab exposed? | Status |
|---|---|---|---|---|
| DATA-01 | High | Data intake | No: blocked by the reverse proxy | Fixed in 0.5.0; still blocked on the lab, so covered by tests only |
| DATA-02 | High | Detections | Possible in principle; lab traffic was below the limit | Fixed in 0.5.0; covered by tests, not retested live |
| DATA-03 | High | Search | Yes, to signed-in users | Fixed in 0.5.0; covered by tests, no regression in the lab retest |
| DATA-04 | High | Dashboards and notebooks | Yes, to signed-in users | Fixed in 0.5.0; retested on the lab |
| DATA-05 | High | Search | Partly: needs large stored events, and none were present | Fixed in 0.5.0; covered by tests, not provable live with a small request |
| DATA-06 | Medium | Search | Yes, to signed-in users | Fixed in 0.5.0; retested on the lab |
| AUTH-01 | Medium | Audit log | No: blocked by the reverse proxy | Fixed in 0.5.0; still blocked on the lab, so covered by tests only |
| AUTH-02 | Medium | Tenants | No: the lab has a single tenant | Fixed in 0.5.0 (behaviour change); retested on the lab |
| AUTH-03 | Medium | Audit log | Needs shell access to the server | Fixed in 0.5.0 |
| PLAT-01 | Medium | Releases | Applies to automatic updates | Fixed in 0.5.0; repository settings below |
| WEB-01 | Medium | Course sign-up server | Not part of the lab | Fixed in 0.5.0 |
| Lows and Info | Low/Info | Various | Mixed | See [Lower findings](#lower-findings) |

### Retest on 1.0.0

On 13 December 2026 the lab was upgraded to 1.0.0 and the same requests were sent again,
with the same test accounts and limits. A finding marked "retested on the lab" was refused
live on 1.0.0 where 0.4.9 had allowed it. The others could not be shown live with a small,
safe request, or the lab's proxy still blocks their path, so they rest on the regression
tests that came with each fix; the retest found no regression in them. AUTH-03, PLAT-01 and
WEB-01, and the lower findings fixed in 0.5.0, were not retested live. A Viewer and an
Analyst got the same answer from every route as on 0.4.9: no route above their role
answered, and every route still refused anyone not signed in. Two Low items were still open on
1.0.0, LAB-01 and WEB-02 below; both are fixed for the next release.

### High

**DATA-01: an intake path did expensive work before checking the sender.** The osquery
result routes (`/api/osquery/log` and `/api/osquery/distributed/write`) read and decoded a
request body of up to 16 MB before checking the osquery node key inside it. Anyone who
could reach the web or agent port, with no account, could send small compressed requests
that each made the server hold hundreds of megabytes, and run it out of memory with a few
at once. In 0.5.0 the node key is read and checked first; the rest of the body is decoded
only for a known host, with limits on log lines, answers, rows and columns.

**DATA-02: some detections looked at only the newest 100 matching events.** Detections
that act on single events (24 of the 60 built-in rules) read one page of the newest 100
matches per run. When more matched, older events were skipped and the run looked normal.
Anyone able to send events, such as a holder of an agent token or a syslog sender in the
allowed range, could send a burst of matching events from one source to hide another
source's event, and it also happened with no attacker when a rule matched more than 100
events in its window. In 0.5.0 a run reads on past the first page (up to 20 more searches),
the per-run finding cap takes hosts in turn, and a run that still leaves matches unread is
marked **Partial** with the counts, which reaches the rule's health, the audit log and the
"Detections miss data" alert.

**DATA-03: some search results got past the result-size limit.** The 128 MB result limit
counted raw bytes row by row, so a single row with many copies of a large value, or with
characters that JSON writes as six bytes, passed the limit and was then built in memory
in one piece. Any signed-in user (and a demo visitor on a server in demo mode) could make
one search hold more than a gigabyte. In 0.5.0 results are measured as the JSON they are
written as, escapes included, without building it first: 128 MB per result and 16 MB per
row.

**DATA-04: column names were outside every result limit.** Dashboard panels and notebook
results could drop rows to stay within their limits, but not their column names, which had
no length limit. A search that named many long columns made a panel, dashboard or notebook
return and hold many times its stated limit. A viewer could do this with a panel preview,
or by opening a dashboard or notebook an analyst had saved. In 0.5.0 field and column
names are at most 1,024 bytes and panel and notebook limits count columns too.

**DATA-05: searches could read stored data with no limit on its size.** A search read the
whole stored events OpenSearch returned, with no limit on the size of that answer, and an
agent token could store events of up to 1 MB. With a few hundred such events stored, an
ordinary search, or a scheduled detection with no user involved, held gigabytes. In 0.5.0
every OpenSearch answer a search reads draws from a budget of 128 MB per request and a
server-wide budget (512 MB, or an eighth of the server's memory), taken as bytes are read,
with a quarter kept for detections and at most half of the rest for one user. An event search whose answer is too large reads fewer,
newer events and is marked truncated. Intake now cuts any text value over 64 KB, keeping its
start and end with a note giving the original size, and cuts long values to
8 KB, or 2 KB if that is still not enough, when an event's values pass 256 KB together.

### Medium

**DATA-06: some query processing slowed down much faster than the query grew.** Printing
and rewriting a parsed query took time that grew with the square of its size, on routes
(explain and parse) that had no search rate limit. A signed-in user could keep a CPU busy
for most of a minute with one request, and any number could run at once. In 0.5.0 query
text is at most 128 KB, 1,000 commands, 10,000 search terms and 100 levels of
`NOT`/`AND`/`OR`, printing is linear, and explain, parse and build have a rate limit.

**AUTH-01: an unauthenticated path could add records to the audit log.** Refused cluster
join requests, which need no sign-in, were each written to the audit log with no limit, so
anyone who could reach a cluster server's web port could grow the audit log as fast as they
could send requests. In 0.5.0 they share the budget that failed sign-ins already have.

**AUTH-02: provider analysts could switch into any tenant.** Analysts without a tenant (the
provider's own staff) could enter every tenant, as the docs described, and viewers and API
tokens could list every tenant. That was more access than many setups want. In 0.5.0 an
analyst switches tenants only after a provider admin grants it ("Let work in all tenants"
on the Users page, audited); the grant is cleared on any role change. Admins keep
switching. Others see only the default tenant.

**AUTH-03: some admin command-line actions weren't recorded.** Commands such as
`signalith backup` (which can include the keys), `restore`, `secrets decrypt`,
`settings reset` and `query` wrote no audit record. They need a shell on the server, but the
audit log is meant to show what was done. In 0.5.0 each leaves an audit line when it starts
and another with the result.

**PLAT-01: package signing wasn't tied tightly enough to the release commit.** The build of
the apt and dnf repositories checked that each package came from the release workflow, but
not from which commit. Someone able to push tags and edit release files in the repository
could have had packages of their own signed into the repositories. In 0.5.0 the check also
requires the release commit and tag. The release guide now also asks for a required
reviewer on the release environment and a rule that only the maintainer may create release
tags; those repository settings are not yet in place.

**WEB-01: a sign-up limit on the course website could be used up.** The course sign-up
server's daily mail budgets were shared by everyone, so one network staying inside its own
request limit could use them up, and sign-ups and final-exam links then failed silently. In
0.5.0 each network, IPv6 /48 and mail domain gets a share of each budget, part of the
budget is kept for final-exam links, and the proof of work grows as the day's mail fills.
This server is separate from Signalith itself.

### Lower findings

| ID | Severity | Summary | Status |
|---|---|---|---|
| AUTH-04 | Low | Adding users and resetting passwords weren't under the server-wide password-hash limit, and tenants had no user limit | Fixed in 0.5.0 (shared hash slots, 1,000 users a tenant) |
| AUTH-05 | Info | Passkey sign-in skipped the temporary-password expiry and tenant-off checks | Fixed in 0.5.0 |
| DATA-07 | Low | A few routes that run searches had no rate limit | Fixed in 0.5.0 |
| DATA-08 | Low | An agent computer key could add a suffix to its own host name without the mismatch mark | Not changed; the mark stays informational |
| DATA-09 | Info | No volume limit per agent token | Not changed; the new intake value limits reduce its effect |
| WEB-02 | Low | The release can be worked out from a build header sent before sign-in | Fixed after 1.0.0 (the header is now different on each install); ships in the next release |
| WEB-03 | Low | A course badge name could read like a title or claim | Fixed in 0.5.0 |
| WEB-04 | Info | Webhook and threat-feed addresses weren't checked after name lookup behind an outbound proxy | Fixed in 0.5.0 |
| WEB-05 | Info | The course owner page's passkey check named the action, not its target | Fixed in 0.5.0 |
| PLAT-02 | Low | `signalith content install` run as root could write through links the service account planted | Fixed in 0.5.0 |
| PLAT-03 | Low | The optional OpenVAS add-on moved to new images on every run | Fixed in 0.5.0 (images recorded; a change needs `-update`) |
| PLAT-09 | Info | The quick start's OpenSearch container kept its default capabilities | Fixed in 0.5.0 |
| LAB-01 | Low | On the lab, the AI assistant's answers name its model to a Viewer | Fixed after 1.0.0 (only analysts and admins see the model); ships in the next release |
| LAB-02 | Low | Lab SSH relied on the cloud firewall alone | Fixed on the lab and still in force after the 1.0.0 upgrade; the lab set-up scripts match |

## What held up

- **TLS:** TLS 1.0 and 1.1 are refused. TLS 1.2 offers only modern AEAD ciphers. TLS 1.3
  uses a hybrid post-quantum key exchange. The certificate is valid for the lab's name only.
- **Headers:** strict Content Security Policy with Trusted Types, framing blocked, no MIME
  sniffing, no referrer sent, and HSTS.
- **Sign-in:**
    - Two-step sign-in is required for every user.
    - Passwords must be at least 15 characters, and common passwords are refused.
    - Reusing the current password is refused, including look-alike versions of it.
    - A wrong username gets the same answer as a wrong password.
    - A used two-step code can't be used again.
- **Sessions:** the session cookie is host-only, Secure, HttpOnly and SameSite=Strict, and
  signing out ends the session on the server.
- **Cross-site requests:** sign-in, sign-out and every change request from another site
  are refused.
- **Server set-up:** we also checked the lab's settings directly, read-only. Signalith, the
  database, syslog and the agent port listen only on the machine itself. The host firewall
  drops everything except SSH and the web ports. The reverse proxy replaces any client
  address a visitor sends, so sign-in limits and the audit log record the real address. The
  service can't reach the cloud metadata address or private networks. The lab's AI
  assistant is turned on deliberately, so testers can try it.
- **Network:** only the web ports (80 and 443) and SSH answered. Data intake, syslog, the
  database and internal ports weren't reachable.
- **Earlier findings:** the High finding from the November 2026 review is fixed for normal
  results. So are the sign-in Mediums: two-step sign-in by default, a limit on failed
  attempts per account, and the password rules.

## Final review of the 1.0 code

Before 1.0.0, the maintainer ran one more AI-assisted review, on 13 December 2026, of the
finished 1.0 code: sign-in and permissions, data intake and search, backup and restore,
upgrades, the web app, the course sign-up server, and the build and release pipeline.
Claude Mythos 5.2 reviewed the code and checked the fixes; it did not write them. It is
not an independent audit.

It found nothing critical, and every fix above still holds. Its findings, leaving out notes:

| ID | Severity | Area | Status |
| --- | --- | --- | --- |
| FIN-DATA-01, FIN-PLAT-01 | High | `signalith opensearch snapshot create` and `restore` stopped waiting after 30 seconds (new in 1.0, never released) | Fixed in 1.0.0 |
| FIN-WEB-01 | Medium | On phones the tab bar covered the Settings save buttons | Fixed in 1.0.0 |
| FIN-PLAT-02 | Medium | The release environment has no required reviewer and release tags have no protection rule | Open: repository settings for the maintainer to add |
| FIN-AUTH-01, FIN-PLAT-03 | Low | Some `signalith opensearch` commands left no audit line | Fixed in 1.0.0 |
| FIN-DATA-02 to FIN-DATA-05 | Low | Backup and restore edge cases (OpenSearch address, snapshots folder on Linux updates, links in the state folder, files kept outside it) | Fixed in 1.0.0 |
| FIN-WEB-02, FIN-WEB-03, FIN-AUTH-02 | Low | Keyboard focus behind a side panel; docs that still described the old menu and left out two upgrade notes | Fixed in 1.0.0 |
| FIN-DATA-06 | Info | A `strptime` format read two-digit fields wrongly when one number followed another | Fixed in 1.0.0 |

See the [1.0.0 release notes](https://github.com/jrsamsanchez/Signalith/releases/tag/v1.0.0).

## Limits

- We tested from a single network location.
- We ran no load tests or fuzzing against the lab.
- Because the lab is shared, we didn't plant test events or create shared objects. The web
  interface's protection against stored cross-site scripting was checked in code, not live.
- A detection run that would need more than its search budget to read every match is marked
  Partial rather than reading on without end.
- The review was AI-assisted and isn't a guarantee that no other problems exist. Report
  security issues as described in
  [SECURITY.md](https://github.com/jrsamsanchez/Signalith/blob/main/SECURITY.md).
