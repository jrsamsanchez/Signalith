---
hide:
  - navigation
description: Where Signalith stands, what 1.0 means, what is not being added before then, and what it does today.
---

# Roadmap

Signalith aims to be a complete, general-purpose open-source SIEM: collect events from
the systems you run, find the attacks in them, and help you respond. It is a personal
project built in the open, so this page has no dates.

**Where we are.** Signalith 1.0 is out (see [Done](#done)). It is still young: it has
not been independently audited, no install outside the maintainer's lab has run it for
long, and one person reviews every change. The work after 1.0 goes into those (see
[Later](#later)), and the [stability promise](stability.md) says what keeps working across
1.x releases.

Ideas and requests are welcome as
[feature requests](https://github.com/jrsamsanchez/Signalith/issues/new/choose) on GitHub.

## Now <span class="sg-pill sg-pill--now">In progress</span> { #now data-toc-label="Now" }

**Next steps**
:   The work listed under [Later](#later): outside review, proof in real use, and a
    signed Windows installer.

**The next release**
:   Finished and waiting for the next release: URLhaus and MalwareBazaar moved to
    abuse.ch's keyed downloads (see [Threat intel](threat-intel.md)).

## The 1.0 checklist { #next data-toc-label="1.0 checklist" }

Signalith 1.0 was released in December 2026, and every line below is ticked. Each line
can be checked by a link or a command.

**Trust**

- [x] The AI-assisted security reviews published (see [Built with AI](built-with-ai.md)
  and the [December 2026 review](security-review-2026-12.md)),
  every high and critical finding fixed with regression tests, retested on the test lab
  where a small, safe request can show it (see
  [Retest on 1.0.0](security-review-2026-12.md#retest-on-100)), and the docs saying plainly
  that Signalith has not been independently audited. An independent audit comes after 1.0.
- [x] A final AI-assisted review of the finished 1.0 code with Claude Mythos 5.2, and
  every code fix it calls for in before the release. The two repository settings it asks
  for (a required reviewer for releases and a rule protecting release tags) are the
  maintainer's to add.
- [x] The [OpenSSF Best Practices](https://www.bestpractices.dev/projects/15694) silver
  badge.

**Proof**

- [x] A seven-day lab run, at small-team size and with three servers, that loses no
  accepted event, raises no late detection, and keeps disk and memory flat.

**Easy to keep running**

- [x] Backup and restore for Docker, Linux and Windows, with a wipe-and-restore test in CI.
- [x] Upgrades from every release of the past 90 days tested in CI: each week the Docker
  quick start, the `.deb`, `.rpm` and `.msi` packages, and two servers on mixed versions
  are upgraded from every release published in that time.
- [x] A written promise of what settings, API and query language keep working after 1.0:
  the [stability promise](stability.md).

**Easy to use**

- [x] The Instrument look on every screen of the web app.
- [x] The docs, website screenshots and videos, and the Signalith Fundamentals course and
  final updated to match the new look.
- [x] A README that fits on two screens, with upgrade notes in these docs
  ([Upgrading](upgrading.md)).

## Not being added for now { #freeze }

To keep the work on what comes after 1.0, these stay as they are for now. Bug fixes still
land, and community contributions in these areas are welcome.

- **New compliance frameworks.** The eight already mapped stay; the evidence behind them
  gets fixed first.
- **New cloud log sources.** Anything else can still come in through
  [OpenTelemetry](opentelemetry.md), [syslog](sending-data.md#syslog) or a
  [custom parser](custom-logs.md).
- **New query commands**, beyond what tested detection content needs.

## Later <span class="sg-pill sg-pill--later">Exploring</span> { #later data-toc-label="Later" }

**After 1.0**
:   An independent security audit by people outside the project, a second person who
    reviews and merges changes, the maintainer's own install running for 30 days with
    real Windows computers, and first-time users timed from opening
    [Getting started](getting-started.md) to their first finding. Signalith never
    reports installs, so the
    [I run Signalith](https://github.com/jrsamsanchez/Signalith/blob/main/ADOPTERS.md)
    list, where anyone running it can add themselves, is the only count. Also a
    code-signed Windows installer and agent (see the [code signing policy](code-signing.md)),
    a published false-positive rate for the starter rule set on a real network, and
    releases on a fixed two-week schedule.

**Features after 1.0**
:   Mutual TLS for senders, per-tenant quotas and tenant removal, permissions on saved
    objects, an allow-list for outbound connections, OCSF export, and filtering events
    before they are stored.

**Managed service providers**
:   A console for running Signalith for several customers, once several single-team
    installs are running well.

## Not planned { #not-planned }

These are outside what Signalith is for:

- **An EDR.** Signalith collects and analyses endpoint events; it does not block or
  quarantine on its own.
- **Packet capture.** The [network sensor](network-sensor.md) keeps Zeek and Suricata
  logs, not packets.
- **Its own storage engine.** Events stay in OpenSearch.
- **Matching every SPL command.** The query language reads like SPL so it feels
  familiar, and grows where detections need it, not toward full parity.
- **Paid features.** Everything is in the open-source release under Apache 2.0.

## Done <span class="sg-pill sg-pill--done">Available</span> { #done data-toc-label="Done" }

Everything below is in Signalith now.

**Released in 1.0.1**

- Fixes: restoring a backup now removes accounts and tokens made after it; several
  servers join, restart and upgrade more reliably; viewers no longer see the AI model's
  name (LAB-01) and the build token no longer reveals the release (WEB-02).

**Released in 1.0.0**

- The Instrument look on every screen, with pinned pages; `signalith opensearch snapshot`
  for the OpenSearch Signalith installed; backup and restore tested end to end on Docker,
  Linux and Windows; upgrades tested each week from every release of the past 90 days;
  the docs, website, videos and course redone to match; and the fixes from a final
  AI-assisted review of the 1.0 code.

**Released in 0.5.0**

- The fixes from the [December 2026 security review](security-review-2026-12.md): firmer
  limits on searches, dashboards, notebooks and intake, osquery results checked before they
  are read, detections that no longer skip older matches, tenant switching only with an
  admin's grant, and audited command-line actions. Search answers checked against Splunk's
  documented examples, a [stability promise](stability.md) and an Upgrading page.

**Released in 0.4.9**

- Go 1.26.12. The Docker quick start's OpenVAS add-on installs again: it follows
  Greenbone's image tags, and the scanners trust only Greenbone's Community Feed signing
  key, picked by its fingerprint. Course learners who lost their badge mail can have the
  same badge mailed again from the final page.

**Released in 0.4.8**

- Course sign-up server updates that finish instead of hanging, and **Check for updates
  now** on its owner page. The Docker quick start's OpenVAS add-on starts again (it had
  pinned Greenbone feed images that Greenbone deletes after a day).

**Released in 0.4.7**

- [Vigil](vulnerabilities.md#scanning-with-vigil-in-place-of-nmap) scans in place of Nmap
  where it is installed, Vigil's own results taken in over HEC, and a practical final exam
  and completion badge for the course sign-up server (off until its owner turns them on).

**Released in 0.4.6**

- The free Signalith Fundamentals course on signalith.io, a one-step OpenVAS add-on for
  the Docker quick start, a fix for `signalith cluster rotate-key` on busy clusters, and
  a fix for retrying a Windows upgrade right after a failed one.

**Released in 0.4.5**

- Sample data whose intrusion stories happen in the order they would, clearer custom
  log steps for hosts running the Signalith Agent, and upstream detection rules
  refreshed to December 7.

**Released in 0.4.4**

- Cluster keys sealed with hybrid post-quantum encryption, a TLS 1.3 only setting (see
  [Post-quantum protection](post-quantum.md)), and two-step sign-in set-up that works
  behind a load balancer.

**Released in 0.4.3**

- Temporary passwords that stop working after
  24 hours, `signalith passwd -reset-mfa` for a built-in admin who lost their
  two-step sign-in, quiet data models stored by month so a single OpenSearch node
  stays under its shard limit, detections that still catch events arriving late, risk
  for one person or host shown under one name, a size cap on cases, saves that no
  longer undo a teammate's change, Windows firewall rules limited to domain and
  private networks, syslog taken only from private addresses until you list your
  devices, saved searches and custom time ranges, **Release name** for a reinstalled
  agent, and agent installs on computers without internet access.

**Search foundation**

- The [Signalith Agent](signalith-agent.md): one line installs it on Linux, Windows
  (with optional Sysmon) or macOS, it runs Fluent Bit and osquery, and what each group
  of computers collects is chosen on the Endpoints page, so nobody edits a configuration.
  Its buffer on disk is capped, it stops sending when the server refuses its token, and an
  update is kept only once the new agent has reached the server. It runs on Windows 11 on
  ARM, updates in stages, raises an alert when an agent goes silent and checks its Fluent
  Bit configuration.
- Fluent Bit agents for Windows and Linux, set up from the **Add data** page, plus
  [syslog and CEF](sending-data.md#syslog) from network devices and
  [OpenTelemetry](opentelemetry.md) logs over OTLP, each agent with its own
  [token](agent-tokens.md).
- Parsing into CIM-style data models (Authentication, Endpoint, Network traffic, Web,
  Change, Malware and more).
- A pipe-based [query language](query-language.md) that reads like SPL, plain-English
  questions that become queries, a visual query builder, and an optional AI model.
- A Docker quick start, [packages](install-packages.md) for Linux and Windows, signed
  apt and dnf repositories, `signalith opensearch install` to set up OpenSearch on Linux
  in one command, and a [Helm chart](kubernetes.md) for Kubernetes with an Ingress and an
  agent Service.
- A first-use [setup guide](getting-started.md#the-setup-guide) that opens the page for
  each step and ticks it off once it is done.
- A [Data sources](sending-data.md#checking-that-sources-still-send) page that shows
  which hosts and source types still send, and which stopped or changed sharply.

**Detect and triage**

- Scheduled [detections](detections.md) mapped to MITRE ATT&CK, with throttling, a
  findings queue for triage, and an ATT&CK coverage map.
- Content packs of tested community rules: 2,639 from
  [SigmaHQ](https://github.com/SigmaHQ/sigma) and 1,341 from Splunk Security Content,
  each with test events that prove it fires, and signed content updates.
- [Sigma](https://github.com/SigmaHQ/sigma) rule import.
- A [starter set](detections.md#the-starter-set) of about 140 high and critical rules
  that read only what hosts send as installed, and a Windows install line that turns on
  the process auditing and the logs those rules need.
- [Describe a detection](detections.md#describe-a-detection-in-plain-english) in plain
  English, then backtest it over the past 7, 30 or 90 days before turning it on.
- [Share detections](detections.md#sharing-detections) as one YAML file, and
  [set up notifications](notifications.md#from-a-detection) straight from a detection.

**Security depth**

- Risk-based alerting with asset and identity context, and
  [behavior baselines](baselines.md) that add risk for first-seen and rare activity.
- [Threat intel](threat-intel.md) feeds (lists, CSV, STIX, TAXII 2.1) matched against
  your events.
- A security posture dashboard and [dashboards](dashboards.md) of your own, where any
  number or row opens the events behind it.
- [Sample data](sample-data.md) with attacks hidden in it, to try everything out.
- A [public demo](https://demo.signalith.io) that runs read-only with the sample data,
  and the [demo mode](demo.md) behind it for running your own.

**Respond and scale**

- Investigation [cases](cases.md) that collect findings, notes, searches, evidence and
  attached files, with templates and tasks and case reports signed with SHA-256
  fingerprints, and
  [Investigate with AI](investigate.md) for a first verdict on a finding, with an
  optional [AI first pass](investigate.md#ai-first-pass-on-new-findings) on new findings.
- An [attack storyline](storyline.md) that shows one intrusion as a single story: the
  ATT&CK tactics it reached, a timeline and the entities that tie it together.
- [Hunting notebooks](hunting-notebooks.md): saved, shareable hunts of notes and searches
  tagged to ATT&CK, with seven starter hunts.
- [Notifications](notifications.md) to email, webhooks, Slack and Microsoft Teams, with
  [buttons](notifications.md#buttons-in-slack-and-teams) to acknowledge findings and approve
  playbook steps from chat, and
  [response actions](response-actions.md) and [playbooks](playbooks.md) with an approval
  step that asks for the password again. [Audit alerts](notifications.md#audit-alerts)
  tell admins about sign-ins, lockouts and changes to Signalith itself.
- [Jira and ServiceNow tickets](ticketing.md) for cases, kept in step both ways.
- [Several teams or customers](multi-tenant.md) on one install, each with its own data,
  users, detections and behavior baselines, managed on **Settings > Tenants** with a
  tenant picker in the top bar.
- [Several servers](servers.md) sharing one OpenSearch (a preview): [add a server](multi-server.md)
  with one line on Linux, Windows or Docker, shared settings, users and detections,
  each server's detection health on the Servers page,
  [detections spread over the servers](servers.md#the-background-jobs) (on by default
  from 0.3.1), one certificate authority, rolling upgrades,
  draining and removing a server, and
  [OpenSearch with several nodes](opensearch-failover.md).
- OpenSearch's shard limit checked before it bites (on the Servers page, from 0.3.2), and
  syslog that keeps events in a spool on disk through an OpenSearch restart
  ([When OpenSearch is down](sending-data.md#when-opensearch-is-down), from 0.3.2).
- [Load balancers](load-balancers.md) in front of several servers, with PROXY protocol so
  the real sender of each connection is kept, and sample HAProxy, nginx and keepalived
  setups.
- A load test with [sizing numbers](performance.md), including a
  [lab run](performance.md#lab-sizes) of about 21,500 events a second (about 1 TB a day)
  on one 2-core Signalith server and two OpenSearch nodes, in two 4-hour runs on
  consecutive days with no late detections; a 4-hour run on three Signalith servers that
  stored all 25,000 events a second (about 1 TB a day) with 1,520 detections and none
  late; and a three-server run in which detections stayed evenly shared through a
  restart and a crash.
- A [seven-day run](performance.md#a-week-of-recorded-windows-events) on three Signalith
  servers that replayed recorded Windows and Sysmon events: 769 million events stored,
  none lost, no restarts, and the sizing advice that came out of it.

**More data**

- [Endpoints with osquery](endpoints.md): file integrity monitoring, inventory and
  configuration checks, plus [Wazuh](wazuh.md) alerts.
- [Antivirus](antivirus.md) logs from Defender, ClamAV and consoles that send CEF or LEEF.
- Apache and Nginx access logs, with web rules from SigmaHQ and Splunk.
- [AWS CloudTrail](aws-cloudtrail.md) through the OpenTelemetry Collector, with 38 SigmaHQ
  and 32 Splunk CloudTrail rules.
- [Microsoft Entra ID and Azure](azure.md) sign-ins, audit log, risk detections and
  activity log through an Event Hub and the OpenTelemetry Collector, with 108 SigmaHQ and
  30 Splunk Entra ID rules.
- [Microsoft 365](microsoft-365.md) audit log, read from Microsoft with no agent, with 17
  SigmaHQ and 54 Splunk Microsoft 365 rules.
- [Okta](okta.md) System Log, read from Okta with no agent, with 19 SigmaHQ and 13 Splunk
  Okta rules.
- [Kubernetes audit logs](kubernetes-audit.md), posted by the API server's audit webhook or
  tailed from its log file, with 15 SigmaHQ and 13 Splunk Kubernetes rules.
- [GitHub audit log](github-audit-log.md) of GitHub Enterprise Cloud and Server, streamed
  through an Azure event hub or sent by a script, with 12 SigmaHQ and 18 Splunk GitHub rules.
- [Google Cloud](google-cloud.md) audit logs through a log sink, Pub/Sub and the
  OpenTelemetry Collector, with 16 SigmaHQ Google Cloud rules, and Google Workspace's
  admin and sign-in audit logs the same way, with 7 SigmaHQ Google Workspace rules.
- A [network sensor](network-sensor.md) with Zeek and Suricata, installed with one line,
  network detections for sensor, firewall, DNS and proxy data, a Network dashboard, and
  [Settings > Network sensors](network-sensor.md#settings-network-sensors) to check every
  sensor's health, tune rules on all sensors at once or revoke one.
- [Any other log](custom-logs.md): a guided page that builds a parser from a sample, with
  optional help from AI.
- [Vulnerability scanning](vulnerabilities.md) with Nmap and CVE matching, ranked with
  CISA KEV and EPSS, a scanner for each network zone, and OpenVAS for deeper scans, with
  [encrypted SSH, Windows, VMware ESXi and SNMP logins](vulnerabilities.md#credentialed-openvas-scans),
  and installed Linux packages matched against distribution advisories.
- A read-only [MCP server](ai-tools.md) for AI tools, with API tokens.

**Built in from the start**

- HTTPS by default, a secured OpenSearch, and [encrypted](encryption.md) passwords, keys
  and archives.
- [Users and roles](users.md), with Active Directory and LDAP sign-in,
  [single sign-on](sso.md) with OpenID Connect or SAML 2.0 and SCIM provisioning (which can
  [require the provider's two-step sign-in](sso.md#two-step-sign-in-at-the-provider)), and two-step sign-in
  with [passkeys](users.md#passkeys) or an authenticator app; a list of your signed-in
  sessions with a way to end them, **Sign out everywhere** for admins, and a
  [sign-in notice](sign-in-notice.md) people can be asked to agree to.
- A separate [agent port](sending-data.md#the-agent-port), so agents never need the web
  page.
- [Data retention](retention.md) policies with archives you can restore, and a disk guard.
- [Backup and restore](backup.md) of a server's files and OpenSearch data, with scheduled
  OpenSearch snapshots and a Backups card.
- A [Prometheus metrics](metrics.md) endpoint.
- A [security check](security.md) of how each server is set up, a
  [tamper-evident audit log](audit.md#tamper-evidence), and API tokens that expire.
- [Compliance](compliance.md) coverage for NIST SP 800-53, CIS Controls v8, PCI DSS 4.0.1,
  ISO/IEC 27001, HIPAA, SOC 2, NIS2 and the GDPR, with evidence reports for auditors and
  signed monthly evidence records.
- Fuzz tests for every parser that reads data from the network, run in CI and nightly.
