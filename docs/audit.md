# Audit

Signalith logs every change an admin or the server makes as an **audit line**: sign-ins
and failed sign-ins, users and roles, settings, agent tokens, response actions and playbooks, retention policies and
what retention deleted, archived or restored, triage of findings, investigation cases,
detections and their exceptions, and threat intel (see [Triage, cases, detections and
threat intel](#triage-cases-detections-and-threat-intel)). It also logs every [search](#searches) someone runs. On a server of its own these lines are in
the server's log, marked `audit=true`.

When servers share one OpenSearch as a cluster (see
[Audit and archives across servers](servers.md#audit-and-archives-across-servers)), each
server also writes its audit lines to OpenSearch, and the **Audit** tab of **Settings**
(admins only) searches the lines of every server in one place.

To be told about the audit lines that matter most, such as the built-in admin signing in,
lockouts, user and settings changes or lost audit records, turn on
[audit alerts](notifications.md#audit-alerts) on the Notifications page.

## The Audit page

Filter by time range, server, user, words, and named actions (data retention, shared
settings, searches, findings, cases, detections, threat intel, lost audit records, audit
checkpoints); the newest lines come first, and **Show older** pages back. Each line
shows when it happened, on which server, who did it, what it did and to what, and from
which address. The **Audit** buttons on the Users and Settings pages open the page searching
for their kind of change. **Check integrity** checks that no line in the time range (of the
server picked, if one is) was changed or removed; see [Tamper evidence](#tamper-evidence).

## Searches

Events hold personal data such as user names and addresses, so reading them is audited
like changing a setting. Each search run from the Search page, the API, an API token or
the MCP server, each dashboard run, each panel preview, each notebook search, each search
added to an investigation, each look at a field's top values and each storyline built
(`search.storyline`, naming its anchor, the users, systems and addresses it started from
and how many searches it ran) writes a line with:

- who ran it (`by`), their tenant, how they signed in (`method`: session, basic or token,
  and `token_id`) and from which address (`client`);
- the query text (up to 2,000 characters), its time range (`earliest`, `latest`) and the
  indices it read (`index`);
- how it ended (`outcome` ok or failed, with the error), how many events matched and how
  long it took.

A dashboard run is one line naming the dashboard, since its queries are saved with it.
Searches Signalith runs on its own (scheduled detections, summaries, the Compliance page)
are not logged as a person's search. Pick **Searches** under actions on the Audit page to
see only these lines.

The query text can itself hold personal data or a secret someone typed, such as a user
name or a password they searched for, so these lines are kept like every other audit line:
only the provider's admins see them (tenant admins do not), they are chained and signed,
and the **Audit records** retention policy decides how long they are kept.

## Triage, cases, detections and threat intel

Who closed a finding, stopped a detection from alerting or added an indicator is
written as an audit line, with the old and new values where there are any, so it is
chained and signed like every other line and not only kept in the finding's or case's own
history. Pick **Findings**, **Cases**, **Detections** or **Threat intel** under actions on
the Audit page to see only these lines (or `action=finding.` and so on in the API). Each
action and what its line holds:

| Action | When | Holds |
| --- | --- | --- |
| `finding.create` | A finding raised by hand | the finding (`target`), its `title`, `severity` and `query` (up to 500 characters) |
| `finding.update` | A finding's status, owner, severity or disposition changed, or a comment was added | the finding (`target`), its detection, `changes` (such as `status: new -> closed`), `commented` |
| `finding.bulk_update` | Several findings changed at once | one line for the request: the `update`, how many were `updated` and `failed`, and the first 50 `findings` |
| `finding.suppress` | **Don't alert on this again** from a finding | the detection (`target`), the `scope` when the exception is for many detections, the exception, the `finding`, its `match`, `until` and `comment`; the finding's own change is a `finding.update` line |
| `detection.exception_add`, `detection.exception_remove` | An exception added to or removed from a detection | the detection (`target`), the exception, its `match` and `until`; on removal also who added it (`added_by`) |
| `detection.scoped_exception_add`, `detection.scoped_exception_remove` | An [exception for many detections](detections.md#exceptions-for-many-detections) added or removed | its `scope` (`all`, `pack:<name>` or `tag:<tag>`), the exception, its `match` and `until`; when added its `comment`, on removal who added it (`added_by`) |
| `detection.create`, `detection.save`, `detection.delete`, `detection.enable` | A detection created, saved, deleted (or its override removed), or turned on or off | the detection (`target`), whether it is `enabled`; for several at once, the `count` and the first 50 |
| `detection.export` | Detections exported with **Export my detections** | how many (`count`) and whether their `exceptions` were kept |
| `case.create`, `case.update` | An investigation case created or changed | the case (`target`); its title, severity, owner and linked findings when created; `changes` (status, owner, severity, title; for the description and resolution only that they were edited) and `commented` when changed |
| `case.close_findings` | A case closed with its findings | the case, the `status` and `disposition` set, how many were `closed` and `failed`, and the first 50 |
| `case.finding_add`, `case.finding_remove` | Findings linked to or taken out of a case | the case and the findings |
| `case.entry_add`, `case.entry_remove` | A note, search or event added to or removed from a case's timeline | the case, the `entry` and its `kind`; on removal also who added it and when (`added_by`, `added`) and its text or query (up to 500 characters each) |
| `case.ticket_open` | A ticket opened for a case in a ticketing system (or queued for the server that opens them) | the case (`target`), the `connection`, its `system`, the `ticket` key, and whether it was `queued` |
| `case.entity_add` | An entity added to a case | the case and the `entity` |
| `case.task_add`, `case.task_update`, `case.task_remove` | Tasks added to a case, a task changed (title, owner, ticked off or reopened) or removed | the case (`target`), the `task` and its `title`; `changes` with old and new values and who ticked it off (`done_by`) when changed; its `owner` and whether it was `done` when removed |
| `dashboard.create`, `dashboard.save`, `dashboard.delete`, `dashboard.panel_add` | A custom dashboard created, saved, deleted, or a panel added to it from Search. Custom dashboards are the team's: any analyst may change or delete one, and these lines say who did | the dashboard (`target`), its `title` and number of `panels`; for a panel added, the panel's title (`panel`) |
| `case.template_save` | An admin saved the case templates | how many `templates` |
| `case.file_attach`, `case.file_download`, `case.file_remove` | A file attached to a case, downloaded or removed | the case (`target`), the `file`, its `name`, `size` and `sha256`; on download whether it was `intact` |
| `case.report_export`, `case.report_verify`, `case.report_key_revoke` | A case report exported, a report file checked, or a report key revoked | the case (`target`), the `format`, the report's `sha256` and `key`; for a check its `status` or error; for a revoked key the key (`target`) and the `reason` |
| `playbook.change`, `playbook.approve`, `playbook.reject` | Playbooks saved, or a playbook step approved or rejected (on the Approvals page or from chat) | how many `playbooks` and how many are `on`; for a decision the run (`target`), the `playbook`, the `finding` and `what` the step does. A decision from chat has `chat:<system>` as its address |
| `respond.change`, `respond.test` | Response actions saved, or one tested | the `actions`; for a test the action (`target`), its `kind`, whether a request was `sent` and whether it was `ok` |
| `compliance.export` | A compliance evidence report exported | the framework (`target`), the `format` and when the report was `generated` |
| `intel.indicator_add`, `intel.indicator_delete` | An indicator added by hand or deleted | the value (`target`), its `type`, `source`, `weight`, `expires`, `tags` and `indicator` ID |
| `intel.indicator_upload` | Indicators uploaded from a file | how many, how many of each type, and the first 20 values |
| `intel.feed_add`, `intel.feed_change`, `intel.feed_delete` | A feed added (on the page or from the catalog), changed or deleted | the `feed`, its `url`, `kind`, `collection`, `format`, `type`, `interval`, `max_age`, `weight` and `enabled`; a change also lists its `changes` with old and new values; a deletion how many indicators went with it |
| `lookups.replace` | The asset or identity list replaced with an uploaded file (they set asset priority and risk) | the list (`target`: `assets` or `identities`) and how many `entries` it now has |
| `intel.feed_test`, `intel.feed_refresh` | A feed tested, or downloaded now by hand | the feed or its `url`, and how many indicators it found |

A feed's `url` is logged without its user name, password and query string, which can hold
an API key, and a feed's password and headers are only said to have changed, never logged.

## How the lines are kept

- Lines are written to monthly indices, `<prefix>_audit-YYYY.MM`.
- A server never waits for OpenSearch to log. Lines wait in a spool on disk
  (`audit-spool` in the server's state folder, at most 50 MB, oldest dropped first)
  and are written every few seconds; while OpenSearch is away they wait there.
- Commands run on a server that change what it does (`signalith cluster`, `signalith tokens`,
  `signalith passwd`) print their audit line and also leave it in `audit-spool/inbox` of the
  server's state folder. So do commands that copy keys, change secrets or settings, or read
  events directly (`signalith backup`, `restore`, `secrets encrypt|set|rotate-master|decrypt`,
  `settings reset`, `report revoke-key`, `content install|remove|import-revocations`,
  `sample-data load|remove`, `archive decrypt|restore`, `query`, and `opensearch snapshot`,
  `opensearch audit-retention`, `opensearch snapshot-role` and `opensearch remove`): each leaves
  `command started: signalith <command>` when it reads its config, before it does anything
  with it, in the state folder of that config, and `command run: signalith <command>` with
  whether it worked. Both carry the same `run` id: a start with no result means the command
  was stopped or killed part way. The server logs each as one of its own audit lines within a few seconds,
  or when it next starts, marked `via=command line`, with who ran the command (`by`, the
  computer's user name) and when (`ran_at`).
- A line written twice (after a restart, or a retry) is stored once.
- Lines are added with an OpenSearch login of their own that may add them and nothing else
  (the `signalith_audit_writer` role): `CN=signalith-audit`, which the setup makes next to
  Signalith's own certificate, each server's `CN=signalith-audit-<name>` once the cluster
  keeps OpenSearch's CA, or one you give it (`opensearch.audit_cert_file`, or
  `opensearch.audit_username` and `opensearch.audit_password`). Signalith's own login
  (`signalith_server`) may read them, but not write, change or delete a line, nor delete,
  close, block or change the settings of an audit index (see [A login of their own for the
  audit records](opensearch-security.md#a-login-of-their-own-for-the-audit-records)). A
  server without an audit login cannot write them: they wait in its spool, and the Security
  page's [Who can change audit records](security.md#who-can-change-audit-records) check says
  so.
- When OpenSearch refuses the login a server writes with (401 or 403, such as a server of an
  earlier version after the security settings that take that right from its own login were
  loaded), the lines stay in the spool, in order, and are written once it may; they are not
  dropped or counted as lost.
- When the server cannot write its lines to OpenSearch for 15 minutes, whatever the cause
  (its login refused, a write block on the audit index, a full disk, no answer, or one after
  another), it writes an `audit.refused` line saying so, with the `cause` (`login`,
  `write_block`, `disk_full` or `unavailable`), the `reason` and `since` when, and the
  **Audit records lost or settings tampered with** alert goes out before the spool fills and
  drops the oldest lines. One line for each outage: it ends only when a write succeeds.
- They are kept 400 days by default. Signalith never deletes them: OpenSearch does, with
  its audit retention policy, a month's index 445 days after the month began (`keep_days`
  plus 45, so at least 14 days after its last day is `keep_days` old). The current month is
  never deleted. Change the days where the policy is made (see [Keeping audit
  records](opensearch-security.md#keeping-audit-records)), and set the **Audit records**
  keep days on the [Data retention](retention.md) page to the same, so each month is archived
  before it goes. Retention archives audit months by the shorter of the two, and never
  deletes them.

## Tamper evidence

Whoever can write to OpenSearch could change or delete audit lines there. With the roles in
`roles.yml`, Signalith's own login can't. What OpenSearch cannot prevent:

- The audit login can overwrite a line by its id: OpenSearch has no permission that only
  creates, and none that limits writes to some documents. Signalith itself only ever sends
  each line as a create of its own id, which OpenSearch refuses when that id is stored; the
  hash chain and signatures show a line written over by anyone else.
- Signalith's own login can change the templates audit indices are made from (template
  permissions are cluster-wide), for example to add a write block, an ingest pipeline, an
  old creation date (which the retention policy counts from) or no retention policy, or
  give one of its own indices an alias named like next month's audit index. Every five
  minutes each server compares what this month's and next month's audit index would get
  with Signalith's template, and compares the audit template's own index patterns,
  priority, component templates and data stream, and puts the template back on a
  difference; reports any other index template that matches audit index names at the audit
  template's priority (500) or above, or gives an alias named like an audit index (it does
  not delete them, as one may belong to other software sharing the OpenSearch); checks that this month's and next month's audit index
  names are not aliases; and checks the live audit index for blocks (OpenSearch's own
  `read_only_allow_delete` only while no disk is near its high watermark), a creation date
  before its month, and ISM settings that keep the retention policy off it. Each is an
  `audit.tamper` line, raised again every hour while it lasts. The audit login creates each month's index itself before it writes there, with the
  audit mappings, no blocks and no ingest pipeline named in the request, which win over any
  template. Just before, the server compares the templates once
  more and does not create the index while another template would still shape it (one set
  above the audit template could, for example, give it an old creation date so the
  retention policy deletes it at once); a name an alias holds fails too. Either way the
  lines stay in the spool rather than go to that index, and `audit.tamper` says why. If you keep
  templates of your own that match every index (`*`), give them a priority below 500, or
  Signalith reports them every hour. A check of these that keeps failing is logged and, after
  three failures in a row, written as an `audit.check_failed` line.
- An OpenSearch admin, or whoever controls the OpenSearch hosts, can do anything.

So each server also chains the lines it writes and signs each one, and a check shows a line
changed or removed since:

- Each line has a sequence number in its server's **chain** (`chain`, `seq`), the hash of the
  line before it (`prev`), and an HMAC-SHA256 of all its fields (`mac`) made with a key
  derived from the cluster key (`kid` names which cluster key). Only the cluster's servers
  hold the cluster key, sealed under their master key; it is never in OpenSearch.
- Where the chain is (the last sequence number and hash) is kept in `audit-spool/chain.json`,
  so a restart continues the chain. A server that lost its spool folder starts a new chain,
  its first line marked `chain_start`; the check counts that as a chain started, not as
  lines removed.
- When OpenSearch refuses a line for good, the server keeps it in `audit-spool/refused.ndjson`
  (up to 10 MB), already chained and signed, writes an `audit.refused` line and tries the kept
  lines again every minute. Before each try it takes any ingest pipeline off the audit index:
  Signalith never sets one there, and one that fails makes OpenSearch refuse every line; taking
  one off is logged as an `audit.tamper` line. A pipeline can also drop lines while OpenSearch
  answers that it stored them, so the server checks the current audit index for one every five
  minutes as well.
- A write block set on the audit index through the settings API (`index.blocks.write` or
  `index.blocks.read_only`) makes OpenSearch refuse every line, so the server looks for one
  as soon as its writes start failing, and every five minutes, takes it off and logs an
  `audit.tamper` line (`blocks`, `removed`). If its login may not change the audit index's
  settings (the `roles.yml` of this version takes that right away), the block stays until an
  OpenSearch admin removes it, and the `audit.tamper` line says so (`removed=false`), once.
  The `read_only_allow_delete` block OpenSearch sets itself when its disk is full is left
  alone: OpenSearch lifts it once there is room.
- The **Audit records lost or settings tampered with** alert goes out for `audit.refused`,
  `audit.tamper`, `audit.lost` and `audit.check_failed` lines even while OpenSearch cannot be
  read or refuses them: the server that wrote them hands them to the alerts directly. The
  server that runs the background jobs sends the alerts to channels. Every server, whether
  it sends or not, logs its own such lines and shows them on its own Health page from a loop
  that runs apart from the background jobs, so a sending server that stopped, or one that
  cannot write to OpenSearch (a full disk), does not keep them quiet.
- Its Health page copy is a delivery that Signalith's own login stores in OpenSearch, so that
  login could delete it, or store one of its ID first so it is never shown: detected, not
  prevented. Each server therefore also logs each one, a `WARN` line
  starting `signalith audit alert:`, to its own log (the journal for the packages), which
  does not depend on OpenSearch, and its Health page shows those it raised in the last day,
  the latest 50, even when their deliveries are gone, until the server restarts (that copy
  is kept in memory only; the log line stays). A failed read of the findings or of the deliveries
  (a closed or read-blocked index) does not stop this: the audit records are still read,
  and an alert whose earlier delivery cannot be looked up is logged and shown anyway. Send
  the alert to a channel too, and keep the service's log where Signalith's login can't
  reach it.
- When the spool is full and drops its oldest lines, or the kept refused lines pass 10 MB,
  the server writes an `audit.lost` line naming the sequence numbers lost, so the check tells
  that gap from a removal.
- After `signalith restore` puts a server's files back from a backup, the server notes where
  its chain was. Once it writes to OpenSearch again, it names the lines the restored OpenSearch
  snapshot lacks (those written between the snapshot and the backup) in a signed `audit.lost`
  line, so a restore does not read as lines removed.
- Every hour the server that runs the background jobs writes an `audit.checkpoint` line naming
  the latest line of every server. Removing the last lines of a server leaves no gap that a
  later line of its own would show; the checkpoint, chained and signed in its own server's
  lines, still names them.

The server that runs the background jobs also runs the check every hour after the
checkpoint, over the last 25 hours (the last 35 days when it starts running the jobs and once a
day after that). When it finds lines changed or removed, it checks again ten
minutes later (a gap seen once may be lines still on their way), and reports those still so
once, in an `audit.tamper` line, which the **Audit records lost or settings tampered with**
alert is about. A server that restarts, or takes the jobs over, may report a problem that is
still there once more. When the check cannot run twice in a row (the lines cannot be read, or the
check times out), it writes an `audit.check_failed` line
(`failures`, `since`, `reason`), which the same alert is about, once until a check runs again.

That alert is on unless an admin turns it off, and shows on the **Health** page even with no
notification channel; send it to a channel your security team watches (see
[Audit alerts](notifications.md#audit-alerts)). The Security page's
[Who hears of audit tampering](security.md#who-hears-of-audit-tampering) check says where it goes.

Check with **Check integrity** on this page, `GET /api/audit/verify`, or from the shell:

```
signalith audit verify [-c file] [-from 2026-10-01] [-to 2026-10-15] [-server name] [-json]
```

It reads the lines in the range in each chain's order and reports how many check out, and
those **changed** (the MAC does not match, or a checkpoint saw them otherwise), **signature
removed** (not signed with a key the server holds, though their server signed its lines before
them: a server that signs keeps signing, so the MAC was removed or replaced, or the line was
put in), **not linked** (the line before was changed, or one was put in), **removed** (missing from a
chain, and no signed `audit.lost` line names them), and **removed at the end** (a checkpoint saw
later lines of a server than there are). When it finds no line of the servers the cluster
settings say sign theirs in a month of the range after they started that retention keeps (the
current month, and every month whose last day is within the audit category's `keep_days` on
the server running the check), at least two hours of it, it also reports lines **removed at
the end** for that month: the audit indices, a month's index, or every line in them, were
deleted. It exits 2 when it finds any, and 3 when it finds none but this server holds no
cluster key, so it could check only the lines' links and not their signatures. Only signed `audit.lost` and
`audit.checkpoint` lines count, as anyone who can write to OpenSearch could write unsigned
ones; a gap where nothing is signed and only an unsigned `audit.lost` line names it is
counted as **unverifiable**. It also counts the lines dropped and recorded, the unsigned ones, those signed with a cluster key this server
does not hold, and the chains started. The command and the page check the lines with every
cluster key this server holds, so lines signed before a [key
rotation](servers.md#draining-and-removing-a-server) keep checking out as long as the old key's
file stays in `keys/` of the state folder, as it does after a rotation. One check reads at
most 500,000 lines on the page and 2,000,000 from the shell; pick a shorter range for more.

What it cannot show:

- Someone who holds the cluster key (an admin of a member server, or anyone who can read its
  state folder and master key) can write lines that check out. Keep those as safe as the
  master key; see [Encryption](encryption.md). A removed server keeps the cluster key it
  had, so rotate the key when you remove one (the default); lines signed with an old key
  after its rotation still check out.
- Lines removed at the end of a server's chain after the last checkpoint, such as in the last
  hour, show only once a later line of that server or a later checkpoint exists. Lines
  removed at the start of the oldest chain look like lines retention deleted.
- A line put in without a chain place and dated before its server first signed a line, or
  within a minute after, counts only as unsigned. When a server first signs its lines, it notes
  the time in the cluster's shared settings, which are signed with the cluster key, so a check
  of any range knows its later lines must be signed even if every line it reads was stripped.
  Lines of a server that never signed (an older version) are only counted as unsigned.
- Lines written before this version, imported lines (the founder's retention history), and
  lines a server wrote while it had no cluster key yet are chained (when written by a server
  of this version) but not signed: changing one shows only through the line after it.
- A server's lines still in its spool are not in OpenSearch yet; a check right after an
  outage can show a gap that closes once the server has written them. Check again before
  calling it a removal.
- Monthly indices made before this version keep the new fields in each line but do not map
  them; the check reads them all the same.

## API

All three routes need an admin.

| Method and path | Response |
| --- | --- |
| `GET /api/audit` | `{"enabled":true,"events":[...],"total":N,"next":"..."}`, newest first. Query parameters: `from` and `to` (RFC 3339 times), `server`, `user`, `action` (exact, or ending in `.` for every action it starts, such as `users.`), `q` (text in the message, user or target), `size` (1 to 500, 50 by default) and `after` (the `next` of the page before). On a server that does not share OpenSearch: `{"enabled":false,"note":...}` |
| `GET /api/audit/servers` | `{"servers":[...]}`: the servers with audit lines |
| `GET /api/audit/verify` | `{"enabled":true,"tampered":false,"report":{...}}`: the [integrity check](#tamper-evidence) of the lines from `from` to `to` (RFC 3339 times; all when left out), of `server` alone when set. The report has the counts `records`, `ok`, `edited`, `stripped`, `broken`, `missing`, `truncated`, `dropped`, `unverifiable`, `unsigned`, `unknown_key`, `restarts`, `continued` and `checkpoints`, `limited` when there were more lines than one check reads, `servers` (counts for each) and `problems` (the first 100, each with `kind`, `time`, `server`, `node_id`, `seq`, `id` and `detail`). One check runs at a time: another asked meanwhile gets 429 |

Each event has `@timestamp`, `server`, `node_id`, `user`, `action`, `target`,
`message`, `source_ip`, `level` and `fields` (the line's other attributes), and
`epoch`, `seq`, `chain`, `chain_start`, `prev`, `kid` and `mac` (its place in its server's
chain, and its signature).
