# Dashboards

The **Dashboards** tab has five built-in dashboards, **Security posture**,
**Malware**, **Network**, **Industrial network** and **Vulnerabilities**, and any custom dashboards you build. Pick one from the list at the top left, choose a time
range, and optionally turn on auto-refresh (every minute, 5 or 15 minutes; it pauses
while the browser tab is hidden).

## Click a number to see its events

Every number on a dashboard opens **Search** on the events behind it, in one click
or tap: a single value, a count in a table, a bar, a column (or one colour within
it), a point on a line chart, or a series in the legend. The search is the panel's
query up to its `stats`, `top` or `timechart`, plus that row's values (for example
`dest=web-01`) and the panel's time range; a column or a point narrows it to that
time bucket. Numbers you can click show a pointer and turn the accent colour on
hover. A row of a table of events (such as **Malware not removed**) opens that
event in Search: its values at its exact time.

A filter goes into the search itself when it can, so it runs in OpenSearch. When
the query makes or changes fields before it summarises them (`eval`, `rex`,
`dedup`, `head` and so on), the filter is added at the end as `| where`. Columns
that `eval` or a second `stats` made after the summary don't name event values, so
those only keep the time range. On **Security posture**, **Events ingested**, the
**Events by data model** columns, source types and ATT&CK tactics open Search (a
tactic opens its risk events); the findings numbers open the findings queue.

## Security posture

The built-in summary dashboard for analysts and managers. Every key number is compared with the previous period of the same
length, so "Last 24 hours" compares today with the 24 hours before.

| Panel | What it shows |
| --- | --- |
| Open findings | Findings not yet resolved or closed, with a count per urgency |
| New findings | Findings raised in the period |
| Findings closed | Findings moved to resolved or closed in the period |
| Mean time to triage | From a finding being raised to its first status change or owner assignment, for findings triaged in the period |
| Mean time to resolve | From a finding being raised to it being resolved or closed, for findings closed in the period |
| Events ingested | Events stored in the period, all data models except Risk |
| Findings over time by urgency | New findings per hour (or per 15 minutes, 6 hours or day, depending on the range) |
| Top detections firing | Findings plus risk events per detection; click one to open it |
| Noisiest detections | Detections whose findings closed in the period were judged false positive, with the share of closed findings; click one to see its findings |
| Top risk objects | Users and systems with the most risk; click one to open it on the Risk page |
| ATT&CK tactics seen | Findings and risk events per ATT&CK tactic, in matrix order |
| Detection health | Enabled detections, detections whose last run failed, detections behind schedule, enabled detections with no findings and no risk events in 30 days, and data sources that stopped sending. When missed runs were skipped (older than `detections.catch_up`) in the period or the last day, a line says when, for example "Signalith was not running detections from 02:10 to 09:40; 90 runs of 'Brute force' were skipped". Every server shows the same health |
| Events by data model, by source type | Event volume over time |

A data source is a host and source type pair. It counts as stopped when it sent
events in the last 7 days but nothing for `dashboards.stale_after` (default `2h`).
Raise the setting for hosts that send in bursts:

```yaml
dashboards:
  stale_after: 6h
```

The built-in detection **Data source stopped sending** (`data-source-stopped`)
raises a finding when a source that sent steadily goes quiet for that long, so
you hear about it without opening the dashboard. Steady means it sent something
in each six-hour block of the day before, so a workstation that is off at night
or a weekly scan never fires it. Signalith checks every 15 minutes, on the server
that runs the background jobs, and writes one `sourcetype=source:health` event per
silence for the detection to read (`stopped_sourcetype` names the source type that
stopped). The detection believes only events Signalith wrote itself
(`signalith_intake=signalith`), so a sender cannot raise it for hosts it names.
Sample data, Signalith's own events and its vulnerability scans are left out of
the check. A broken agent, a full disk, a firewall change and an attacker who turned
logging off all look the same from here, so the finding's guidance says where to
look first.

Each section loads on its own: if one part fails (for example, OpenSearch rejects a
query), that card shows the error and the rest of the dashboard still works. Cards
with an **Open in Search** link show the exact query behind them.

## Malware

A built-in panel dashboard for antivirus data: hosts with malware, malware not
removed, protection turned off, the top threats and hosts, protection rule blocks
and antivirus health problems, across Microsoft Defender, ClamAV and antivirus
consoles. It opens on the last 7 days. Until antivirus events arrive it shows a
**Set up antivirus logs** button (for admins) that opens Add data. See
[Antivirus](antivirus.md#the-malware-dashboard) for each panel.

## Network

A built-in panel dashboard for a [network sensor](network-sensor.md) (Zeek,
Suricata): IDS alerts and the hosts with high ones, connections and data sent to the
internet, alerts over time by severity, the top signatures, talkers and external
destinations, DNS lookups and failed lookups, web requests by status and user agent,
files by type, self-signed certificates, the commonest and rarest TLS client fingerprints
(JA4, JA3; click one to search every event with it), sign-ins seen on the network, files
changed on shares, and the sensor's packet loss. It opens on the last 24 hours. Until sensor events arrive it shows a **Set up a network sensor** button
(for admins) that opens Add data.

## Industrial network

A built-in panel dashboard for the industrial protocols a [network sensor](network-sensor.md#industrial-protocols)
sees (Modbus, DNP3, S7comm, EtherNet/IP and CIP, BACnet and others): messages by protocol,
write, control and program commands over time, which hosts command which devices,
controller stops, starts and program changes, the commonest functions, the busiest
devices, errors devices sent back, industrial traffic from outside your network, and the
devices that named their product. It opens on the last 24 hours. Until industrial
events arrive it shows a link to the Industrial protocols guide; on a network with no
industrial devices it simply stays empty.

## Vulnerabilities

A built-in panel dashboard for the scans on the [Vulnerabilities page](vulnerabilities.md):
hosts with known exploited and critical CVEs, the known exploited CVEs to patch first,
the top CVEs, the most vulnerable hosts and software, open services, remote access and
cleartext services left open, and the hosts found on each network. It opens on the last
7 days. Until a scan has run it shows an **Open Vulnerabilities** button.

## Built-in dashboards are read-only

Built-in dashboards are part of Signalith and change only with it, so they have
no Settings, Add panel or panel editing, and the panel menu has only **Open in
Search**. **Download YAML** saves a built-in dashboard's definition, and works
without `dashboards.dir`.

To change one, choose **Make a copy** (analysts and admins, when custom dashboards
are on). It saves *Malware (copy)* as a custom dashboard with the same panels and
opens it, ready to edit. **Add to dashboard** on the Search page lists custom
dashboards only.

The ids `posture`, `malware`, `network`, `ot-network` and `vulnerabilities` belong to the built-in dashboards. A file
`malware.yaml` in `dashboards.dir` is ignored and listed as a problem: rename the
file and change its `id` to keep it.

## Custom dashboards

A custom dashboard is a list of **panels**. Each panel is a Signalith query and a
way to show its result.

| Visualization | `viz` | Best for |
| --- | --- | --- |
| Single value | `single` | `| stats count` or any query whose first row has a number; can show the change from the previous period |
| Table | `table` | Any result |
| Bar chart | `bar` | `| stats count by field`, `| top field`; one bar per row |
| Line chart | `line` | `| timechart ...` |
| Stacked columns | `area` | `| timechart ...`; one column per time bucket, series stacked |

Ways to add a panel:

- **From Search.** Run a search, then click **Add to dashboard**. Pick a dashboard
  (or create one), check the preview and save. If the query came from the plain-English
  Ask box, the question becomes the panel title.
- **Ask in plain English.** In **Add panel**, type a question such as *failed logins
  by source ip* and click **Write query**. The query is written for you (and by the AI
  model if one is configured and the question needs it), and a preview runs.
- **Write the query** yourself; the visualization is picked from its shape
  (`timechart` is a line, `stats` with no `by` a single value, other `stats` and
  `top` bars, anything else a table). You can change it.

Click **Edit dashboard** to rename it, set its default time range and auto-refresh,
move panels up and down, remove panels, or delete the dashboard. **Edit** on a panel
changes its query, title, visualization or width. **Search** on a panel opens its
query on the Search page.

Panels run in parallel, four at a time, through the same engine as the Search page.
A panel whose query fails shows the error in its own card; the others are not
affected. A panel returns at most 500 rows and 4 MB, and a dashboard at most 16 MB for all its panels; past that, the panel shows only its first rows and says so.

## Where dashboards live

Each custom dashboard is one YAML file, `<id>.yaml`, in `dashboards.dir` (default: a
`dashboards` folder next to the config file; `/var/lib/signalith/dashboards` for the
systemd unit and Docker image; `SIGNALITH_DASHBOARDS_DIR` overrides it). Saving in
the UI writes the file. Files are read every time the list or a dashboard is opened,
so dashboards you copy in or `git pull` show up without a restart. A file with
mistakes is listed at the top of the Dashboards page with every problem, and
`signalith validate` checks every file.

On the servers of a cluster, custom dashboards are shared: a dashboard saved on any
server is the same everywhere, and every server's dashboards folder holds a copy. A file
added or changed in a server's folder is shared; removing one changes nothing unless
`detections.sync` is `mirror`. A save made from a page that read an older version is
refused with `412`, and the page offers to reload or overwrite. See
[Shared detections, dashboards and asset lists](servers.md#shared-detections-dashboards-and-asset-lists).

## Format

```yaml
id: auth-watch              # 3-64 lowercase letters, digits, - or _; must match the file name
title: Authentication watch
description: Failed logons and where they come from    # optional
time_range: 24h             # default range: m, h, d or w; the page's picker overrides it
refresh: 5m                 # optional auto-refresh, at least 30s; empty is off
panels:
  - title: Failed logons
    query: datamodel=Authentication action=failure | stats count
    viz: single
    compare: true           # show the change from the previous period
    width: third            # third, half or full
  - title: Distinct users targeted
    query: datamodel=Authentication action=failure | stats count, dc(user) as users
    viz: single
    field: users            # which column a single value shows (default: the first number)
  - title: Logons over time
    query: |
      datamodel=Authentication
      | timechart count by action
    viz: area
    width: full
  - title: Failures by source
    query: |
      datamodel=Authentication action=failure
      | stats count by src
      | sort -count
      | head 10
    viz: bar
  - title: Accounts created this week
    query: datamodel=Change action=created earliest=-7d | table _time, host, user, object
    viz: table
```

| Key | Default | Meaning |
| --- | --- | --- |
| `id` | from the title | File name without `.yaml`. `posture`, `malware`, `network`, `ot-network` and `vulnerabilities` are reserved for the built-in dashboards |
| `title` | required | Shown in the dashboard list |
| `description` | none | Shown under the title |
| `time_range` | `24h` | Default time range for panels |
| `refresh` | off | Auto-refresh interval |
| `panels[].title` | required | Panel heading |
| `panels[].query` | required | Any Signalith query; see [Query language](query-language.md) |
| `panels[].viz` | from the query | `single`, `table`, `bar`, `line` or `area` |
| `panels[].width` | `third` for single values, `full` for line and area, else `half` | Panel width on wide screens; every panel is full width on a phone |
| `panels[].field` | first number | Column a single value shows |
| `panels[].compare` | `false` | Single values only: also run the query over the previous period and show the change |

A query that sets its own `earliest=` keeps it whatever the time picker says.
`compare` needs a relative range such as `24h` or `earliest=-7d`; a query with
`latest=` is not compared. Unknown keys are rejected so typos are caught.

## API

Every endpoint needs the admin sign-in, like the rest of the API.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/posture?range=24h` | The security posture report (range 1m to 90d) |
| `GET /api/dashboards` | List: the built-in dashboards (posture, then malware, network, ot-network and vulnerabilities, each with `"builtin": true`, even when custom dashboards are off), every custom one, and files with problems |
| `POST /api/dashboards` | Create; without `id`, one is made from the title. 409 if the id exists or belongs to a built-in dashboard |
| `GET /api/dashboards/{id}` | One dashboard as JSON |
| `GET /api/dashboards/{id}/yaml` | Download its YAML file |
| `PUT /api/dashboards/{id}` | Replace a dashboard (save edits, reorder panels) |
| `DELETE /api/dashboards/{id}` | Delete its file |
| `POST /api/dashboards/{id}/panels` | Append one panel (`{"title", "query", "viz", ...}`) |
| `POST /api/dashboards/{id}/run` | Run every panel; body `{"range": "7d"}` is optional. Returns one result per panel, each with `result`, `value` and `previous` for single values, `drill` (how to find the events behind its numbers), or `error` |
| `POST /api/panels/run` | Run an unsaved panel: `{"range": "24h", "panel": {...}}` |

Validation errors return 400 with a `problems` list naming each field to fix.

`GET`, `/yaml` and `/run` also work for the built-in `malware` and `vulnerabilities` dashboards, without
`dashboards.dir`. `PUT`, `DELETE` and adding a panel to it return 400: *The Malware
dashboard is built in and can’t be changed. Make a copy to change it.*
