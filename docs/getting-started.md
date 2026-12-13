---
hide:
  - navigation
description: Install Signalith with Docker, on Linux or on Windows, sign in, and send it your first events.
---

# Getting started

Signalith needs two things: **OpenSearch 2.17 or newer (3.x included)**, where events are stored, and the
**`signalith` server**, a single program with the web UI built in. The Docker quick start
and the Windows installer run both for you, and on Linux one command sets up OpenSearch
next to Signalith. Or try it first, with nothing to install, in the
[live demo](https://demo.signalith.io).

| Way to run it | Good for | Takes |
| --- | --- | --- |
| [Docker quick start](#docker-quick-start) | Trying Signalith, labs, small sites | Two free installs, then two commands |
| [Linux](#linux) | A systemd service on a server | A few commands, OpenSearch included |
| [Windows](#windows) | A Windows service | One installer, OpenSearch included |

## Docker quick start

Docker runs OpenSearch and Signalith in containers on your own computer. You need two
free programs, Docker Desktop and Git, and a computer with at least 8 GB of memory. Steps
1 and 2 install them; skip either if you already have it. Then you download Signalith,
start it and read the first admin password. Allow about half an hour the first time.

1. **Install Docker Desktop.** Download it from
   [docker.com](https://www.docker.com/products/docker-desktop/){target="_blank" rel="noopener noreferrer"} for Windows or Mac
   and run the installer with its default choices. Restart if it asks. Open **Docker
   Desktop**, accept its terms (signing in to Docker is optional), and leave it open
   until it says the engine is running. On Linux, install
   [Docker Engine](https://docs.docker.com/engine/install/){target="_blank" rel="noopener noreferrer"} with the Compose plugin
   (2.20 or newer) instead.
2. **Install Git.** On Windows, get it from
   [git-scm.com](https://git-scm.com/install/windows){target="_blank" rel="noopener noreferrer"} and keep the default choices. On
   a Mac, typing `git` in Terminal offers to install it. On Linux, use
   `sudo apt install git` or `sudo dnf install git`.
3. **Open a new terminal** after both installs, so it can find them: PowerShell on
   Windows (Start menu, type *PowerShell*), Terminal on a Mac or Linux. Check that both
   answer with a version number:

    ```sh
    git --version
    docker compose version
    ```

4. **Get the code and start it.** Later, run the commands from the `Signalith` folder
   this makes:

    ```sh
    git clone https://github.com/jrsamsanchez/Signalith.git
    cd Signalith
    docker compose -f deploy/docker/docker-compose.yml up -d
    docker compose -f deploy/docker/docker-compose.yml exec signalith signalith initial-password
    ```

    If `docker` says it cannot connect, Docker Desktop is not running: open it, wait
    until the engine is running, and run the line again.

The `up` command starts OpenSearch and Signalith. On the first start a setup step makes
the admin password, the agents' ingest token and the certificates OpenSearch and
Signalith use with each other, and keeps them in Docker volumes; no password is written
in the compose files. The last command shows the admin password.

Open **https://localhost:9000** and sign in as `signalithadmin` with that password. The
browser warns about the certificate the first time, because Signalith made it itself;
[trust the certificate](https.md#trust-the-certificate) to stop the warning. Since
Signalith made it, you are then asked to choose your own before anything else; from then
on `signalith initial-password` no longer shows the first one, which no longer works.

!!! tip "The browser warns about the certificate"
    Signalith serves HTTPS with a certificate it makes for itself, so the browser warns
    until you trust it. The sign-in page has a **Download the server certificate** link;
    [HTTPS](https.md#trust-the-certificate) shows how to trust it on Windows, macOS and
    Linux.

OpenSearch runs with its security plugin on: it answers only over HTTPS, publishes no
port, and lets in only Signalith's certificate, which may use only Signalith's own
indices. See [Securing OpenSearch](opensearch-security.md).

To change the admin password again later:

```sh
docker compose -f deploy/docker/docker-compose.yml exec signalith signalith passwd
docker compose -f deploy/docker/docker-compose.yml restart signalith
```

Settings changed on the **Settings** page are kept in the `signalith-data` volume, so
they survive updates. To update, run `git pull` and then the `up` command again; once a new release
is out, it downloads that release's image (the quick start runs the newest release). After a reboot everything
starts again by itself once Docker is running (in Docker Desktop, turn on *Start Docker
Desktop when you sign in*).

[Docker quick start](docker.md) has the rest: which ports are open and how to limit
them, [running the newest build of `main` or your own build](docker.md#running-another-version-or-building-the-image-yourself),
[what to do if an update gets stuck](docker.md#if-an-update-gets-stuck), and
[step-by-step upgrades from older quick starts](docker.md#upgrading-the-docker-quick-start)
that keep your events, findings, users and detections.

## Try it with sample data

No logs to hand? On the **Add data** page (under Data, admins only), **Load sample
data** fills Signalith with a week of made-up activity for a fictional company, with a
handful of attacks hidden in it, so detections fire, the triage queue fills, risk builds
up, threat intel matches and the dashboards light up. Everything is fictional and kept
apart from your own data, and one click removes all of it. From the shell:

```sh
docker compose -f deploy/docker/docker-compose.yml exec signalith signalith sample-data load
```

[Sample data](sample-data.md) has a guided tour of the attacks it contains.

## Finding your way around

The narrow menu strip on the left has one button per group of pages:
**Monitor**, **Hunt**, **Detect & respond** (shown as "Detect"), **Data** and,
for admins, **Settings**. Choose a group and its pages appear as tabs across the
top, so "open **Detections** (under **Detect & respond**)" means: choose
**Detect** on the strip, then the **Detections** tab. **All pages** on the strip,
or Ctrl+K or / anywhere, lists every page with a box to type in. The **Guide**
button opens the query guide, and the dot on the strip's **Health** button
turns red when something needs attention (the **Health** page says what).

To keep a page one click away, open **All pages** and click the pin beside it.
Pinned pages appear on the menu strip below the groups, and first on a phone's
bottom bar (up to five, remembered in this browser, also after you sign out).

On a phone, a bar along the bottom has **Dashboards**, **Findings**,
**Investigations**, **Search** and **More**, which opens the list of all pages.

## The setup guide

The first time you sign in, Signalith offers a short **setup guide**: a few steps that
take a new install from "running" to "watching". Each step says why it matters, opens the
page that does it, and is checked off by itself once Signalith sees it done, so the guide
also shows what an install still lacks. For an admin the steps are:

1. **Turn on two-step sign-in** for your own account, with an authenticator app or a
   passkey (skipped for single sign-on users, whose identity provider handles it).
2. **Bring in your logs**: the guide opens **Add data** at the one-line install of the
   Signalith Agent for Windows, Linux and macOS, or load the [sample data](sample-data.md)
   to try things first. Done once events arrive.
3. **Get told when something fires**: an e-mail, Slack, Teams or webhook channel on
   **Settings > Notifications** ([Notifications](notifications.md)).
4. **Add your team**: their own accounts on **Settings > Users**, directory sign-in or
   single sign-on, so nobody shares the admin account ([Users and roles](users.md)).
5. **Fix what the security check finds** on **Settings > Security**: HTTPS, encryption,
   OpenSearch and the other checks ([Security](security.md)). Done when nothing is at risk.
6. **Connect an AI model** (optional) for plain-English questions on **Settings > Server**
   ([Investigate with AI](investigate.md) covers what is sent).
7. **Run your first search** with the **Query guide** and the Ask box.

Analysts and viewers get a shorter guide: two-step sign-in, the findings queue and a
first search.

Nothing in the guide changes a setting by itself, and every step can be left for later:

- **Skip this step** moves on and remembers it as skipped.
- **Ask me later** puts the guide away for a day.
- **Don't ask again** stops it from opening by itself.

While you work through it, a **Setup** button at the top of the page shows how many steps
are left and opens the guide again. **Setup guide** in the account menu opens it at any
time, even after **Don't ask again**. Your answers are your own and follow you to any
browser; on a [multi-tenant](multi-tenant.md) install each tenant's users have their own.

## Linux

The [packages](install-packages.md) are the easiest way on Linux; these steps install by
hand.

1. Download `signalith-linux-amd64` (or `-arm64`) and `install.sh` from the
   [latest release](https://github.com/jrsamsanchez/Signalith/releases/latest).
   [Check the download](install-packages.md#check-a-download) against the release's signed
   `SHA256SUMS` before you run anything from it.
   Then, in the folder holding both:

    ```sh
    sudo sh install.sh --binary ./signalith-linux-amd64
    ```

    It installs the program as `/usr/local/bin/signalith`, creates the `signalith`
    system account, `/etc/signalith` and `/var/lib/signalith` with the same owners and
    permissions as the packages, installs the systemd unit, runs `signalith init` and
    starts the service.

    `init` prints the admin password once, and where it put the master key that
    encrypts the passwords and keys Signalith stores
    (`/var/lib/signalith/keys/master.key`). Back that file up, apart from the config;
    see [Encryption](encryption.md#the-master-key).

2. Set up OpenSearch on this server (from 0.4.0):

    ```sh
    sudo signalith opensearch install
    ```

    It downloads the official OpenSearch release, checks it against the SHA-512 Signalith
    pins, runs it as the `signalith-opensearch` service on this server only, over HTTPS
    with no passwords, and has Signalith sign in to it with a certificate
    ([OpenSearch on Linux](install-packages.md#opensearch-on-linux)).

    To use an OpenSearch 2.17 or newer (3.x included) that you run yourself instead
    ([instructions](https://opensearch.org/docs/latest/install-and-configure/install-opensearch/index/)),
    give its address on the **Settings** page (**OpenSearch** > **Address**), replace its
    demo security setup, whose passwords and certificates are public, and have Signalith
    sign in with a certificate of its own: [Securing OpenSearch](opensearch-security.md).

3. Open `https://<server>:9000` and sign in as `signalithadmin`. The browser warns
   about the certificate the first time, because Signalith made it itself;
   [trust the certificate](https.md#trust-the-certificate) to stop the warning.

To upgrade, stop the service, replace the program and the unit, encrypt passwords an
older version kept as plain text, and start it again:

```sh
sudo systemctl stop signalith
sudo install -m 0755 signalith-linux-amd64 /usr/local/bin/signalith
sudo systemctl daemon-reload
sudo signalith secrets encrypt
sudo systemctl start signalith
sudo signalith secrets status
```

Older versions cannot read encrypted values: before going back to one, run
`sudo signalith secrets decrypt` (see
[Going back to an older version](encryption.md#going-back-to-an-older-version)).

## Windows

The easiest way is the `.msi` installer: see [Install from packages](install-packages.md#windows).
From 0.3.1 on it installs OpenSearch as well, so there is nothing to set up first; with 0.3.0, install OpenSearch first and give the installer its address with
`OPENSEARCHURL`. To install by hand instead:

1. Download `signalith-<version>-windows-amd64.zip` from the
   [latest release](https://github.com/jrsamsanchez/Signalith/releases/latest) and unpack
   it. [Check the download](install-packages.md#check-a-download) against the release's
   signed `SHA256SUMS` first, since the next lines lift Windows' guard against downloaded
   scripts. The zip holds `signalith.exe` and `install.ps1` side by side. Open PowerShell as
   Administrator (right-click **Windows PowerShell** > **Run as administrator**), go to
   that folder with `cd`, and run:

    ```powershell
    Get-ChildItem | Unblock-File
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -SavePassword
    ```

    `Unblock-File` clears the "downloaded from the internet" mark, and
    `-ExecutionPolicy Bypass` lets this one script run without changing Windows'
    policy, which blocks scripts by default.

    From 0.3.1, this installs OpenSearch on this computer (see
    [OpenSearch on Windows](install-packages.md#opensearch-on-windows)), installs
    Signalith in `C:\Program Files\Signalith`, writes
    `C:\ProgramData\Signalith\signalith.yaml`, installs the **Signalith** service and
    starts it. The service runs as its own account, `NT SERVICE\Signalith`, and only
    SYSTEM, Administrators and that account can read `C:\ProgramData\Signalith`. To use an
    OpenSearch you run yourself instead, add its address:
    `-OpenSearchUrl https://opensearch.example.com:9200`, then
    [secure it](opensearch-security.md).

2. Show the first admin password, in the same PowerShell:

    ```powershell
    & "$env:ProgramFiles\Signalith\signalith.exe" initial-password
    ```

    (`-SavePassword` keeps it for this command; without it, the script prints it once.)

3. Open `https://localhost:9000` and sign in as `signalithadmin`. The browser warns
   about the certificate the first time, because Signalith made it itself;
   [trust the certificate](https.md#trust-the-certificate) to stop the warning.

To upgrade, unpack the new release's zip and run the same two lines from its folder: it stops
the service, replaces the program, encrypts passwords an older version kept as plain
text, moves the service off LocalSystem and starts it again. An archive folder outside
`C:\ProgramData\Signalith` (`retention.archive_dir`), and certificate and key files named in
`signalith.yaml` or on the **Settings** page, are given to the service's account too; the
script says which. After naming one outside `C:\ProgramData\Signalith` on the page later,
run `signalith service install` again, as Administrator, so the service may read it.
Before going back to an older version, run `signalith secrets decrypt`.

## Install from packages

Each [release](https://github.com/jrsamsanchez/Signalith/releases) has `.deb`, `.rpm`
and `.msi` packages that install Signalith as a service in one step, and a container
image. The `.deb` and `.rpm` are GPG-signed; the `.msi` is not Authenticode-signed yet
(see [Code signing](code-signing.md)). See [Install from packages](install-packages.md).

## Send data

Open **Add data** in the UI and pick **Signalith Agent**: it gives you one line to paste
on each Windows, Linux or macOS computer. The line installs the agent, which runs Fluent
Bit and osquery for you and asks Signalith what to collect, so there is no configuration
file to edit. It sends over HTTPS with a token of its own and checks the server's
certificate ([Signalith Agent](signalith-agent.md)).

- To set up Fluent Bit by hand instead: pick **Linux** or **Windows**
  ([Agents and syslog](sending-data.md)).
- Firewalls, switches and other network devices: pick **Syslog**
  ([Agents and syslog](sending-data.md#syslog)).
- Hosts with an OpenTelemetry Collector, and apps with an OpenTelemetry SDK: pick
  **OpenTelemetry** ([OpenTelemetry](opentelemetry.md)).

!!! warning "Use an address the agents can reach"
    Agents on other machines must send to an address they can reach, such as
    `https://192.168.1.20:7779`, not `localhost`. Enter it under **Agents send to** on
    the Add data page (or set `server.public_url`). Agents send to a port of their own,
    7779 by default, not the web page's 9000; allow both through this computer's
    firewall. See [The agent port](sending-data.md#the-agent-port).

## Next steps

- Learn the [query language](query-language.md), or ask questions in plain English on
  the Search page.
- Follow [Your first finding](first-finding.md): load the sample data and triage a
  finding from start to finish, in about half an hour.
- Review the built-in [detections](detections.md) and import Sigma rules.
- Add [users](users.md), or sign in with Active Directory, LDAP or
  [single sign-on](sso.md).
- Run the [security check](security.md) to see what to tighten on your server.
- Set how long data is kept on the [Data retention](retention.md) page.
