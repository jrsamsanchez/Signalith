# Security policy

Signalith is a security product, so reports of weaknesses in it are very
welcome.

## Reporting a vulnerability

Please report it privately, not in a public issue:

- On GitHub, open the repository's **Security** tab and choose
  **Report a vulnerability**
  ([direct link](https://github.com/jrsamsanchez/Signalith/security/advisories/new)).

Say what you found, which version or commit, and how to reproduce it.

What happens next:

| Step | Target |
| --- | --- |
| A first answer, saying whether we can reproduce it | Within 7 days |
| A fix for a high or critical problem, in a patch release | Within 30 days of confirming it |
| A fix for anything else | In the next planned release |
| A published GitHub security advisory, with a CVE when it applies | When the fix is released |
| Public disclosure | When the fix is out, or 90 days after the report, whichever is first, unless we agree another date with you |

We keep you told at each step, and credit you in the advisory and the release
notes unless you ask not to be. The advisory lists the affected and fixed
versions, so tools such as Dependabot and OSV can warn people who run an
affected release.

Please give us that time before talking about it publicly, don't access data
that isn't yours, and test only against your own install.

## Supported versions

Security fixes go to the `main` branch and to the latest release: the newest
minor version (0.4 now, starting with v0.4.0), as a new patch release. Older
releases, such as 0.3, are not patched, so please upgrade to the latest release
to get a fix.

| Version          | Gets security fixes |
| ---------------- | ------------------- |
| `main`           | Yes                 |
| 0.4.x (latest)   | Yes                 |
| 0.3.x and older  | No                  |

Each release's files and container image are signed, and you can check that
what you downloaded is what GitHub Actions built: see
[Check a download](docs/install-packages.md#check-a-download).

The `.deb` and `.rpm` packages, the apt and dnf repositories and each release's
`SHA256SUMS.asc` are signed with this GPG key. Check the fingerprint of any copy
before you trust it:

```text
Signalith releases <releases@signalith.io>
rsa4096, created 2026-10-14, expires 2029-10-13
58F0 AF4F 674A 5391 431C  1D5F 580C B767 9DAF 957A
```

Sigstore signatures name the workflow that made them; a release's signature names
`https://github.com/jrsamsanchez/Signalith/.github/workflows/release.yml@refs/tags/v<version>`.

## What is in scope

The Signalith server, its web UI and API, the `signalith` command, the agent
configs it generates, and the Docker and Windows install files in `deploy/`.
Weaknesses in OpenSearch, Fluent Bit or other projects Signalith uses belong
with those projects, but tell us too if Signalith's defaults make them worse.

How Signalith protects data and what to check on your own install:
[docs/security.md](docs/security.md). What it defends against, what it trusts and its
known limits: [docs/threat-model.md](docs/threat-model.md).

## Independent review

Signalith has not had an independent security audit yet. One is planned after 1.0.

It has one maintainer, and most of its code is written with an AI coding
assistant (Claude Code). Security-sensitive changes get a security review before
they are merged, but that review is AI-assisted too, and no second person
approves changes. CI tests, fuzzing and static analysis are the other checks.
[How it is reviewed](docs/threat-model.md#how-it-is-reviewed) says what is
covered.
