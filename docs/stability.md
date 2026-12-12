---
description: What keeps working from one Signalith 1.x release to the next (settings, API, query language, data and agents), what may change, and how a change is announced.
---

# Stability promise

From 1.0 on, upgrading Signalith within the same major version (1.0 to 1.1, 1.4 to 1.9)
should never break what you set up. This page says what that covers, what it does not,
and how a change that can't be avoided is announced.

Until 1.0 this page is the plan, not yet a promise. Releases before 1.0 already follow it
where they can, and every change that breaks something gets a **Before you upgrade** note
in its [release notes](https://github.com/jrsamsanchez/Signalith/releases).

## Version numbers

Versions are `MAJOR.MINOR.PATCH`, as in [Semantic Versioning](https://semver.org).

| Release | What it may do |
| --- | --- |
| Patch (1.2.0 to 1.2.1) | Fix bugs and security problems. Nothing is added or removed |
| Minor (1.2 to 1.3) | Add features, settings, API fields and query commands. Mark things as deprecated. Nothing covered below stops working |
| Major (1.x to 2.0) | Remove what was deprecated during 1.x, and make other breaking changes, each one listed under **Before you upgrade** |

## What keeps working

### Settings

- Every setting in `signalith.yaml` listed under [Configuration file](configuration.md),
  and every environment variable that sets one, keeps its name, its meaning and the
  values it accepts. A `signalith.yaml` that `signalith validate` accepts on 1.0 is
  still accepted on every 1.x release.
- A setting that is renamed keeps working under its old name until the next major
  version. Its value is read as the new one, and the log and the **Health** page say to
  change it.
- Settings saved on the [Settings page](settings.md) are carried over by every upgrade.
  So are users, roles, passkeys, API and agent tokens, detections, exceptions, cases,
  dashboards, lookups, saved searches and finding views.
- A new setting gets a default that leaves an upgraded install working as before. Where
  the safer default is different, a new install gets the safer one and an upgraded
  install keeps its old behavior, with a warning, as was done for
  [plain syslog](docker.md#upgrading-to-031-syslog-over-tls-only) and
  [HTTPS](https.md#upgrading-from-plain-http).

### API

The stable API is what a program can use with an [API token](ai-tools.md#api-tokens):
the read routes a Viewer or an Analyst may call, listed in
[Roles of every route](users.md#roles-of-every-route), with searches and query checks
(`POST /api/search`, `POST /api/explain`), and `POST /api/api-tokens`, which an admin uses
to make tokens. On those routes:

- Routes, request fields and response fields keep their names, types and meaning.
- New fields can be added to responses, so a client must ignore fields it does not know.
- A route or field that is going away is marked deprecated in the docs and the release
  notes, and keeps working until the next major version.
- Status codes and the `code` values of error answers keep their meaning.

The [MCP server](ai-tools.md) keeps its tools' names and arguments in the same way.

The ways data comes in are covered too, since every agent and device depends on them:
the [Signalith Agent](signalith-agent.md), [syslog](sending-data.md#syslog),
[OpenTelemetry](opentelemetry.md), [HEC](hec.md) and the
[agent port](sending-data.md#the-agent-port). Agents of an older 1.x version keep
sending to a newer server, and a server of a newer 1.x version keeps taking them.

### Query language

- Every command, function and search option on [Query language](query-language.md)
  keeps its syntax and meaning. A search, detection, dashboard or saved search that runs
  on 1.0 still runs on every 1.x release.
- Data model names (`datamodel=Authentication` and the others) and the field names of
  their events keep their meaning. New fields can be added.
- A result can change when a bug is fixed: when a search gave a wrong answer, for
  example rows that broke the documented rule, or a difference from SPL that
  [SPL compatibility](compatibility.md) did not list. Such fixes are listed in the
  release notes.

### Data

- Events, findings, cases and audit records written by a 1.x version stay readable by
  every later 1.x version. An upgrade never deletes them.
- The [supported upgrade paths](install-packages.md#supported-upgrade-paths) say which
  upgrades the project tests. Within 1.x, skipping minor releases is supported.
- [Backups](backup.md) made by a 1.x version can be restored on the same or a later 1.x
  version.

### Commands

The `signalith` commands documented here (such as `signalith validate`, `backup`,
`restore`, `query` and `cluster`) keep their names, flags and exit codes, so scripts that
call them keep working.

## Not covered

- **The web page's layout.** Pages, buttons and wording can move and change.
- **Routes only the web page uses.** Admin routes and the routes that change things are
  documented for reference and may change in a minor release. Changes to them are in the
  release notes.
- **Detection content.** SigmaHQ and security_content rules are updated from upstream:
  a rule can be renamed, tuned, replaced or retired. Your own detections and exceptions
  are kept.
- **Anything marked preview**, such as [several servers](servers.md) sharing one
  OpenSearch, until the docs say it is no longer a preview.
- **Signalith's own indices and stored files.** Their names and layout are internal; read
  data through the query language or the API.
- **Log messages.** Their wording can change. Use [audit records](audit.md) and
  [metrics](metrics.md) to watch Signalith from other tools.
- **Supported platforms.** An operating system or OpenSearch version is dropped when it
  is no longer supported upstream. [Supported platforms](platforms.md) lists them, and a
  drop is announced in the release notes of the release before.
- **Going back** to an older version, which
  [is not tested](install-packages.md#going-back-on-one-server).

## Security comes first

A security fix may break this promise when there is no safe way to keep something
working. Then the release:

- changes only what the fix needs, and in a patch release where it can;
- says what changed and what to do under **Before you upgrade**, and in the
  [security advisory](https://github.com/jrsamsanchez/Signalith/security/advisories);
- where it can, keeps the old behavior for upgraded installs behind a setting that is
  off for new installs, and shows it as a risk on the [Security](security.md) page until
  it is turned off.

For example, a weak cipher, an unsafe default or a way around sign-in can be removed in
any release.

## How a change is announced

1. A change to anything covered here is proposed in a GitHub issue first, as
   [GOVERNANCE.md](https://github.com/jrsamsanchez/Signalith/blob/main/GOVERNANCE.md)
   says for breaking changes.
2. The release that deprecates something says so in its notes, with what to use instead.
3. Where Signalith can see that you use it, the log and the **Health** page say so too.
4. It is removed no earlier than the next major version, and that release lists it under
   **Before you upgrade**.

If an upgrade within 1.x breaks something this page covers, that is a bug:
[open an issue](https://github.com/jrsamsanchez/Signalith/issues/new/choose).
