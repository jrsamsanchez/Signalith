---
description: Run Signalith and OpenSearch with Docker Compose, run a release or your own build, and upgrade an older quick start.
---

# Docker quick start

The Docker quick start runs OpenSearch and Signalith on one computer with Docker Compose.
It is the quickest way to try Signalith, and it suits labs and small sites. To run
Signalith as a service on a server instead, see [Install from packages](install-packages.md)
or [Kubernetes](kubernetes.md).

## Start it

It needs Docker Compose 2.20 or newer (Docker Desktop has it). Check with
`docker compose version`; on Linux, update the `docker-compose-plugin` package if it is
older. Get the code with
`git clone https://github.com/jrsamsanchez/Signalith.git` and, from the `Signalith`
folder it makes, run:

```sh
docker compose -f deploy/docker/docker-compose.yml up -d
docker compose -f deploy/docker/docker-compose.yml exec signalith signalith initial-password
```

The first command downloads Signalith's ready-made image from GitHub
(`ghcr.io/jrsamsanchez/signalith`) and starts OpenSearch and Signalith. On first start a setup step makes the
admin password, a shared agent token and the certificates OpenSearch and Signalith use
with each other, and keeps them in Docker volumes; no password is written in the compose
files. Once OpenSearch is up, a second step loads OpenSearch's security settings (who may
sign in, and what each may do), and Signalith starts after it. If the first command ends
with `service "opensearch-security" didn't complete successfully`, see
[If OpenSearch's security settings aren't loaded](opensearch-security.md#if-opensearchs-security-settings-arent-loaded).
The second command shows the admin password. Open https://localhost:9000 and sign
in as `signalithadmin` with it; since Signalith made that password, you then choose your own
before anything else. Signalith serves HTTPS with a certificate it makes for itself, so
the browser warns until you trust it; the sign-in page has a **Download the server
certificate** link, and [HTTPS](https.md) says how to trust it.

Agents get their configuration from the **Add data** page: they send over HTTPS, and each
group of agents gets its own token when you copy or download its configuration. A new
install refuses events sent over plain `http://`, and refuses `change-this-ingest-token`,
the example token older versions gave every agent.

The token the setup step made (`ingest-token` in the `signalith-secrets` volume, passed in
as `SIGNALITH_INGEST_TOKEN_FILE`) is a **legacy shared token**: every agent set up with it
uses the same secret. It is kept so agents set up before per-agent tokens keep working.
To switch, give those agents a new configuration from **Add data**, then, under **Agent
tokens**, choose **Stop accepting** on the shared token. That's all: you don't need to
edit `docker-compose.yml`, and the Security page counts the token as retired. On a new
install no agent has it, so you can choose **Stop accepting** straight away. See
[Replace a shared token](agent-tokens.md#replace-a-shared-token).
Coming from an older version? See
[Upgrading the Docker quick start](#upgrading-the-docker-quick-start).

Ports 9000 (the web page) and 7779 (agents) are open on every network this computer is
on, and so is 6514 for syslog over TLS. Syslog over TLS asks devices for no certificate,
so from 0.4.3, while `syslog.allow` is empty it is taken only from private, loopback and link-local
addresses (such as `192.168.0.0/16` and `10.0.0.0/8`); list your devices' addresses or
ranges in **Allowed senders** (`syslog.allow`) to narrow that, or to take syslog from a
public address (see [Syslog](sending-data.md#syslog)). Docker Desktop shows every
sender as the same private address, so there anything that reaches port 6514 is taken: limit it with this computer's firewall.
Until a device has sent syslog, Signalith can't tell whether Docker hides senders' addresses, so it warns in its log at
start-up and the Security page says that anyone who can reach the port could send fake events. Plain syslog on port 514 is
unencrypted and can be forged, so nothing answers there until you turn it on (**Add
data** > **Syslog**, **Turn on plain syslog**). To take agents and browsers from one network only, put this computer's address on that
network in front of each in `docker-compose.yml`, for example `- "192.168.1.20:9000:9000"`
and `- "192.168.1.20:7779:7779"`, then run the first command again.

OpenSearch runs with its security plugin on: it answers only over HTTPS, publishes no
port, and lets in only Signalith's certificate, which may use only Signalith's own
indices. See [Securing OpenSearch](opensearch-security.md).

To change the admin password (the first one then stops working):

```sh
docker compose -f deploy/docker/docker-compose.yml exec signalith signalith passwd
docker compose -f deploy/docker/docker-compose.yml restart signalith
```

Settings changed on the **Settings** page are kept in the `signalith-data` volume
(`/var/lib/signalith/lookups/settings.yaml` in the container), with Signalith's own
certificate authority, so they survive updates; settings given in `docker-compose.yml`'s
`environment:` show there locked.

The quick start runs the newest release. To update, run `git pull` and then the first
command again: once a new release is out, it downloads that release's image. If `git pull` says your local changes to
`deploy/docker/signalith.yaml` would be overwritten, run `git stash` and `git pull` again.
If the change you had made there was `plaintext_ingest: deny`, add that line back under
`mode: auto`, indented the same, before you run the first command; otherwise agents on
plain `http://` and the old example token may be accepted again. After a reboot
everything starts again by itself once Docker is running; in Docker Desktop turn on
Settings > General > "Start Docker Desktop when you sign in". If the computer restarted
while the first command was still waiting for the step that loads OpenSearch's security
settings, Signalith had not started yet and does not start by itself: https://localhost:9000
doesn't answer. Run `docker compose -f deploy/docker/docker-compose.yml up -d` again then.

## Adding OpenVAS for deeper scans

Signalith scans your networks with Nmap out of the box. To add
[OpenVAS](vulnerabilities.md#deeper-scans-with-openvas-optional) (Greenbone Community
Edition), which tests each host for thousands of known weaknesses, add the OpenVAS add-on
file to the same command:

```sh
docker compose -f deploy/docker/docker-compose.yml -f deploy/docker/docker-compose.openvas.yml up -d
```

That starts Greenbone next to Signalith, makes a gvmd login for Signalith with a random
password that only Signalith can read, and connects the two. There is nothing to type or
copy. The add-on is not in the default install because it downloads several GB, and
OpenVAS loads its tests for about 40 minutes the first time. **Settings > Scanners** says
"still loading its feed" until then. Then edit a network on the **Vulnerabilities** page
and turn on **Also scan with OpenVAS**.

If the download stops with `not found` for an image such as `notus-data` or `pg-gvm`,
your copy of the add-on is from Signalith 0.4.6, 0.4.7 or 0.4.8, which pinned Greenbone's
images to exact versions that Greenbone has since removed. Run `git pull`, then the
command again. If
`git pull` says you are not on a branch, you checked out a release tag: run
`git checkout main` first.

Greenbone's download server sometimes stops partway through its largest image. If the
command sits on one image for more than about 10 minutes, press Ctrl+C and run it again:
it continues from where it stopped.

Once it is added, use both `-f` files in every command, for example
`docker compose -f deploy/docker/docker-compose.yml -f deploy/docker/docker-compose.openvas.yml logs gvmd`.
A command with only the first file leaves OpenVAS out.

How it is set up:

- Greenbone's images come from Greenbone's own registry over HTTPS. They are open source
  (GPL and AGPL), and Signalith does not copy or ship them. They use the same tags as
  Greenbone's own setup (`stable` for its programs, `latest` for its feed), not exact
  versions: Greenbone replaces the images behind its tags often and removes the old
  ones within days, so an exact version soon stops downloading. Signalith's CI checks
  every week that each tag still downloads and scans with them. To get Greenbone's
  newest programs and tests, run the command above with `pull` in place of `up -d`,
  then with `up -d` again.
- The scanner only accepts vulnerability tests signed by the keys in its keyring. Because
  the images are not pinned, the keyring Greenbone ships (`gpg-data`) comes from
  Greenbone's registry too, and it holds more than one key. So before the scanner starts,
  `feed-key-check` (`deploy/docker/openvas/check-feed-key.sh`) builds the scanner's
  keyring from it with only Greenbone's Community Feed integrity key, picked by its
  fingerprint as Greenbone publishes it (`8AE4BE429B60A59B311C2E739823FAA60ED1E580`).
  Without that key, the scanner does not start. This pins the feed's signing key; it
  does not verify the registry itself. Greenbone's programs, including the one that runs
  this check, and the other feed data (SCAP, CERT, report formats) are trusted as they
  come from Greenbone's registry.
- Greenbone runs on a Docker network of its own and publishes no port. Signalith reaches
  gvmd only through its socket, in a volume that only the two of them mount.
- There is no `admin`/`admin` login. gvmd's feed owner, `admin`, gets a random password
  that is not kept. Signalith signs in as `signalith`, which has gvmd's **User** role, not
  **Admin**. Its password is made by gvmd and written to a file that only Signalith's
  user can read (`deploy/docker/openvas/openvas-login.sh`). No password is put on a
  command line.
- As in Greenbone's own setup, the scanner container (`ospd-openvas`) runs with the
  `NET_ADMIN` and `NET_RAW` capabilities and without the seccomp and AppArmor profiles,
  so it can send raw probes, and `openvasd` answers HTTP on port 80 without a sign-in.
  Both are reachable only on Greenbone's own network, not from Signalith's or from
  other computers.
- To use Greenbone's own web interface too, give its `admin` a password inside the gvmd
  container (`gvmd --user=admin --new-password=...`) and run Greenbone's web containers.
  Signalith does not need them.

To take OpenVAS away again, run `down` with both files, then `up -d` with the first file
only. Its volumes stay until you remove them (`docker volume ls`, the ones whose names
have `gvm`, `openvas`, `notus` or `_data_vol` in them).

## If OpenSearch's container does not start

If `docker compose up` stops with

```text
error setting rlimits for ready process: error setting rlimit type 7: operation not permitted
```

Docker may not raise the open files limit to the 65536 that `docker-compose.yml` asks for
OpenSearch. This happens with rootless Docker, in unprivileged containers (a Proxmox LXC
container, for example) and on some CI hosts. See the most this host allows with
`ulimit -Hn`, then put a lower limit in a file of your own, for example
`deploy/docker/rlimits.yml` (20000 here):

```yaml
services:
  opensearch:
    ulimits:
      nofile: { soft: 20000, hard: 20000 }
```

and add it after `docker-compose.yml` in every command:

```sh
docker compose -f deploy/docker/docker-compose.yml -f deploy/docker/rlimits.yml up -d
```

A single OpenSearch node works with a lower limit, but keeps fewer files open at once, so
raise it on the host when you can. Three nodes (`docker-compose.opensearch3.yml`) do not
start below 65535: OpenSearch checks it when its nodes form a cluster.

## If an update gets stuck

Signalith stops within a few seconds when an update replaces it, and Docker stops it by
force after 90 seconds at most. If the first command stays at `Container
docker-signalith-1 Stopping` for longer than that, and `docker kill docker-signalith-1`
doesn't help either, Docker itself is stuck, not Signalith. On Windows, quit Docker Desktop
(right-click its icon by the clock, **Quit Docker Desktop**), run `wsl --shutdown` in
PowerShell, start Docker Desktop again and run the first command again. Your data is kept.
If `wsl --shutdown` hangs too, restart the computer, or end WSL in PowerShell run as
administrator with `taskkill /F /IM wslservice.exe`, then start Docker Desktop again.

This happens most when the computer is short of memory: OpenSearch alone uses about 1.5 GB.
To keep Docker from taking all of it, give WSL a fixed share in `%UserProfile%\.wslconfig`
(make the file if there is none), for example on a computer with 16 GB:

```ini
[wsl2]
memory=6GB
```

then run `wsl --shutdown` and start Docker Desktop again. Signalith with OpenSearch needs
at least 4 GB there.

## Running another version, or building the image yourself

The quick start runs the image of the newest release, named in
`deploy/docker/docker-compose.yml`, and moves to the next release when `git pull` brings
it. To run another version, set `SIGNALITH_VERSION` before the first command. `main` is
the image built from every change to `main`: the newest code, not yet released, for
trying what's coming or for development. For example in PowerShell:

```powershell
$env:SIGNALITH_VERSION = "main"
docker compose -f deploy/docker/docker-compose.yml up -d
```

(in a Linux or macOS terminal: `export SIGNALITH_VERSION=main`). To keep it for every
command, put `SIGNALITH_VERSION=main` in a file called `.env` in `deploy/docker`. Going
back from `main` to a release isn't supported: a newer version may have changed your
data, so to leave `main`, wait for the release that follows it. For an older release,
check out its tag first (`git checkout v0.3.1`) and set `SIGNALITH_VERSION` to the same
version. Each release also has the quick start locked to its own image, which needs no
`git`: see [The quick start locked to a release](install-packages.md#the-quick-start-locked-to-a-release). To build the image
from the code you checked out, for example to try a change of your own, add
`-f deploy/docker/docker-compose.build.yml` after the first `-f` in every command:

```sh
docker compose -f deploy/docker/docker-compose.yml -f deploy/docker/docker-compose.build.yml up -d
```

## Upgrading the Docker quick start

Up to 0.3.1 the quick start ran the image built from `main`; from 0.3.2 on it runs the
newest release. If you updated from `main` after 0.3.1 was released, you are on code newer
than that release: to stay on `main` until the next one, put `SIGNALITH_VERSION=main` in
`deploy/docker/.env` before you `git pull`.

From 0.3.0 on, the quick start runs OpenSearch 3.9 instead of 2.17. Your data moves over
by itself on the next start, but OpenSearch can't go back to 2.17 afterwards, so copy the
OpenSearch volume first as in
[Moving to OpenSearch 3.x](opensearch-security.md#moving-to-opensearch-3x).

Earlier versions of the quick start served plain HTTP, ran OpenSearch without security,
and took the admin password and ingest token from `docker-compose.yml`
(`change-me-please` and `change-this-ingest-token` unless you changed them). To upgrade,
in the folder you cloned Signalith into (PowerShell or a terminal, the commands are the
same):

1. Put your own edits aside and update:
   ```sh
   git stash
   git pull
   ```
   `git stash` keeps what you changed (such as the admin password in
   `docker-compose.yml`, which is no longer needed); `git stash show -p` shows it later.
2. Start it as usual:
   ```sh
   docker compose -f deploy/docker/docker-compose.yml up -d
   ```
   This downloads the new Signalith image, runs the setup step once, restarts OpenSearch with its
   security plugin on, and then runs the step that loads OpenSearch's security settings;
   Signalith starts after that. The first start takes a minute or two longer, and up to
   about 10 minutes on a slow computer, where that step keeps trying while OpenSearch is
   slow. Events, findings, investigations, users, detections and dashboards are kept: they
   are in the `opensearch-data` and `signalith-data` volumes, which stay. If the command
   ends with `service "opensearch-security" didn't complete successfully`, or the
   **Servers** page later says OpenSearch's security settings aren't loaded, follow
   [If OpenSearch's security settings aren't loaded](opensearch-security.md#if-opensearchs-security-settings-arent-loaded).
3. Show the new admin password:
   ```sh
   docker compose -f deploy/docker/docker-compose.yml exec signalith signalith initial-password
   ```
   The old one no longer works. People you added on the **Users** page keep theirs.
4. Open **https**://localhost:9000 (old `http://` bookmarks are redirected) and sign in as
   before: `admin` on an install made with 0.2.0 to 0.3.0, `signalithadmin` on a newer one. An install made with 0.1.0 kept no shared settings to hold the name `admin`, so after the upgrade it signs in as `signalithadmin`, with the same password. You are asked to choose your own password before anything else (an install
   that still uses the first password Signalith made is asked once, after any upgrade,
   however often it was used before). Trust the certificate as described in [HTTPS](https.md).
5. Update the agents. Agents you set up before keep sending for now: on its first start
   Signalith sees that OpenSearch already holds events from before the upgrade, so it
   still accepts agents over plain `http://`, with the old example token. (A new install
   refuses both. Signalith decides this once and keeps the answer, so events stored later,
   such as sample data, never change it.) The **Health** page lists each agent still
   sending over plain `http://` (behind Docker Desktop they share one address, so it names
   them by the computer names in their events). On each of them, install the configuration
   from the **Add data** page again; it gives the agent a token of its own and moves it to
   HTTPS. Syslog devices need no change. If you had set a token of your own in
   `SIGNALITH_INGEST_TOKEN`, add that line back under `environment:` of the `signalith`
   service in `docker-compose.yml` and run step 2 again; new agents still get their own
   token.
6. If you had changed other things, such as ports or `SIGNALITH_PUBLIC_URL`, make the same
   changes in the new files (`SIGNALITH_PUBLIC_URL` now starts with `https://`).
7. Once the **Health** page lists no agent still sending over plain `http://`, set
   **Agents on plain HTTP** to **Refuse them** on the **Settings** page (the **HTTPS**
   card; it applies at once). That also ends the old token for good: it stays refused even
   if you accept agents on plain HTTP again later. An agent you missed is turned away until
   it gets a new configuration; it keeps its events and sends them then, and Health names
   it. Until then the **Security** page shows the old token as a risk.

## Upgrading to 0.3.1: syslog over TLS only

A new install takes syslog over TLS (port 6514) only: plain syslog over UDP and TCP 514 is
unencrypted and can be forged, so it is off until you turn it on. An upgrade keeps plain
syslog as it was, so devices that send to port 514 need no change: package, Windows and
hand-made installs keep their `signalith.yaml`; a Docker quick start that was set up before
keeps it on although the new `signalith.yaml` has it off (decided once, at its first start
with this version, and noted in `plain-syslog.json` in the `signalith-data` volume); and a
Helm upgrade keeps it when the release's syslog Service takes port 514. Once every device
sends over TLS, turn plain syslog off on the **Settings** page (Syslog), or with
`server.syslog.plain=false` on Helm.

## Upgrading to 0.3: the agent port

From 0.3 agents send to a port of their own, 7779, and the web page of a new install is on
port 9000.
In the Docker quick start, `git pull` and the first command bring files that publish
9000 and 7779 and set `server.agent_listen`: open https://localhost:9000 after the
update, and set up each agent again from **Add data**: agents set up before send to port
8080, which the quick start no longer publishes.

A server set up by hand, from packages or with the installers keeps its web port (such as
8080), since it is in its `signalith.yaml`. It also listens on port 7779, and keeps taking
agents on the web port, with a warning in the log for each one, so nothing stops. Then:

1. Allow port 7779 through the firewall, and through any load balancer in front of the
   servers.
2. Set up each agent again from **Add data**: its new configuration sends to port 7779.
3. Set `server.agent_listen` (for example `0.0.0.0:7779`) so the web port stops taking
   agents. A later release will stop taking agents on the web port.

See [The agent port](sending-data.md#the-agent-port).

This version encrypts the passwords and keys it keeps in the `signalith-data` volume
(`directory.json`, `intel_feeds.yaml` and `settings.yaml`), which older versions cannot
read. Before going back to one, run `secrets decrypt` in a container of its own (see
[Going back to an older version](encryption.md#going-back-to-an-older-version), which has the
Docker commands).
