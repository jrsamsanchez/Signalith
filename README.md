# Signalith

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15694/badge)](https://www.bestpractices.dev/projects/15694)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/jrsamsanchez/Signalith)](https://github.com/jrsamsanchez/Signalith/releases/latest)

**A free, open-source SIEM for Windows and Linux: easy to set up, easy to query, ready for AI.**

![The findings queue: open findings ranked by urgency, with ATT&CK techniques, evidence and an Investigate with AI button](site/assets/shots/findings.webp)

Signalith collects your logs, runs thousands of tested detections over them, and gives
you one queue of findings to triage, investigate and respond to. It is built for small
security teams and anyone who wants a real SIEM without a big budget or weeks of setup.

- **Collect** Windows, Linux and macOS logs with one install line per computer, plus
  syslog, OpenTelemetry and cloud audit logs. Events are stored in OpenSearch.
- **Detect** with 2,639 SigmaHQ rules and 1,335 rules from Splunk's open-source
  security_content, each tested in CI. Signalith also ships 61 built-in detections
  (brute force, password spray, encoded PowerShell and more); 56 are on by default.
- **Triage** with risk-based alerting, a findings queue, cases and an optional
  *Investigate with AI* step that also works with a local model.
- **Search** with a pipe-style language familiar to SPL users, a query builder, or a
  question in plain English.
- **Run it your way** with Docker, signed `.deb`/`.rpm` repositories, a Windows installer
  or Helm. HTTPS by default, no default passwords, passkeys.

Try the read-only [demo](https://demo.signalith.io), or run it yourself:

## Quick start

With [Docker Desktop](https://www.docker.com/products/docker-desktop/) and
[Git](https://git-scm.com/downloads) installed
([help](https://signalith.io/docs/getting-started/#docker-quick-start)):

```sh
git clone https://github.com/jrsamsanchez/Signalith.git
cd Signalith
docker compose -f deploy/docker/docker-compose.yml up -d
docker compose -f deploy/docker/docker-compose.yml exec signalith signalith initial-password
```

Open https://localhost:9000, sign in as `signalithadmin` with that password and choose
your own. Then open **Add data** to install the agent or load the sample data. For Linux
and Windows servers, see [Install from packages](https://signalith.io/docs/install-packages/).

## Learn more

[Documentation](https://signalith.io/docs/) ·
[Upgrading](https://signalith.io/docs/upgrading/) ·
[Stability promise](https://signalith.io/docs/stability/) ·
[How it compares](https://signalith.io/docs/comparison/) ·
[Roadmap](https://signalith.io/docs/roadmap/) ·
[I run Signalith](ADOPTERS.md) ·
[Contributing](CONTRIBUTING.md) ·
[Security policy](SECURITY.md)

> Signalith is a personal project by Samuel Sanchez Jr., written with Claude Code
> ([Built with AI](https://signalith.io/docs/built-with-ai/)). It is early software,
> working toward 1.0: it has not had an independent security audit yet, and the Windows
> installer is not code signed yet. Issues and feedback are welcome. Release GPG key:
> `58F0 AF4F 674A 5391 431C  1D5F 580C B767 9DAF 957A`
> ([how to check a download](https://signalith.io/docs/install-packages/#check-a-download)).

## License and trademarks

[Apache 2.0](LICENSE). See [NOTICE](NOTICE) for third-party data.

Signalith is an independent open-source project. It is not affiliated with,
endorsed by or sponsored by Splunk or Cisco, and contains no Splunk software code.
Its optional Splunk Security Content pack ships detection rules from Splunk's open
source security_content project under the Apache License 2.0 (see NOTICE).
Splunk, Splunk Enterprise Security and SPL are trademarks or registered trademarks
of Splunk LLC, a Cisco company, in the United States and other countries; they are
named here only to describe the rules Signalith can run and its search syntax. OpenSearch, Fluent Bit,
Sigma and MITRE ATT&CK are trademarks of their respective owners.
