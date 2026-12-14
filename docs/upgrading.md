---
description: How to upgrade Signalith on Docker, Linux, Windows and Kubernetes, which upgrades are tested, and the notes for older versions.
---

# Upgrading

## Before you upgrade

1. Read the **Before you upgrade** notes of the new release, and of every release you
   skip, on the [releases page](https://github.com/jrsamsanchez/Signalith/releases).
2. Take a backup: [Backup and restore](backup.md) says how for each kind of install.
3. Check that the download is the real one: [Check a download](install-packages.md#check-a-download).

[Supported upgrade paths](install-packages.md#supported-upgrade-paths) says which upgrades
the project tests, how to skip releases and how to go back. The
[stability promise](stability.md) says what keeps working from 1.0 on.

## How to upgrade

| Install | How |
| --- | --- |
| Docker quick start | `git pull`, then the same `docker compose ... up -d` as when you started it. See [Docker quick start](docker.md) |
| Debian and Ubuntu | `sudo apt update && sudo apt upgrade` with the [apt repository](install-packages.md#debian-and-ubuntu) |
| Red Hat, Rocky, Alma, Fedora and SUSE | `sudo dnf upgrade signalith` (`sudo zypper update signalith` on SUSE) with the [dnf repository](install-packages.md#red-hat-rocky-alma-fedora-and-suse) |
| Windows installer | Run the new `.msi`; it keeps your settings and data. See [Windows](install-packages.md#windows) |
| Linux by hand | [Linux](getting-started.md#linux): stop the service, replace the program and the unit, start it |
| Windows by hand | [Windows](getting-started.md#windows): unpack the new zip and run the same two lines |
| Kubernetes (Helm) | [Upgrading](kubernetes.md#upgrading) |
| Several servers | One at a time: [Rolling upgrade](servers.md#rolling-upgrade-one-server-at-a-time) |

Agents update themselves from the server once it is upgraded:
[Agent updates](signalith-agent.md#updates).

## Notes for older versions

Read the ones for every version you pass on the way.

| Coming from | What changes | Notes |
| --- | --- | --- |
| A Docker quick start from before 0.3.2 | It runs the newest release instead of `main` | [Upgrading the Docker quick start](docker.md#upgrading-the-docker-quick-start) |
| A Docker quick start that served plain HTTP | HTTPS, OpenSearch security, a new admin password, agents get their own tokens | [Upgrading the Docker quick start](docker.md#upgrading-the-docker-quick-start) |
| Before 0.3.1 | Plain syslog stays on for upgraded installs, off for new ones | [Upgrading to 0.3.1](docker.md#upgrading-to-031-syslog-over-tls-only) |
| Before 0.3 | Agents send to port 7779 | [Upgrading to 0.3](sending-data.md#upgrading-to-03) |
| A Docker quick start before 0.3.0 | OpenSearch 2.17 moves to 3.9, which can't be undone | [Moving to OpenSearch 3.x](opensearch-security.md#moving-to-opensearch-3x) |
| A version that served plain HTTP | HTTPS on the same port | [Upgrading from plain HTTP](https.md#upgrading-from-plain-http) |
| Retention on several servers | It runs on one server at a time | [Data retention: Upgrading](retention.md#upgrading) |
| Before 0.4.3 | Admins must set up two-step sign-in (an authenticator app or passkey) at their next sign-in, and an admin's password no longer works over HTTP Basic: scripts use an API token instead | [Two-step sign-in](users.md#two-step-sign-in) |
| 0.4.3 or older, on several servers | Once every server runs 0.4.4 or later, older versions cannot start against the cluster; rotate the cluster key once afterwards | [`signalith cluster rotate-key`](cluster-cli.md#rotate-key) |
| 0.4.9 or older, with tenants on | A provider analyst no longer switches into customers' tenants until a provider admin grants it. Upgrade every server first, then on **Users** choose **Let work in all tenants** for each analyst who needs it | [Multi-tenant mode](multi-tenant.md#how-tenants-are-kept-apart) |
| 1.0.0 or older, after restoring a backup | Accounts and tokens made after the backup could still be used. After upgrading every server, check **Users**, **API tokens** and unused server join tokens, and delete any you did not expect | [Backup and restore](backup.md) |
