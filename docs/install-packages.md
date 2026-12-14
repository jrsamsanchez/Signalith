# Install from packages

Each [release](https://github.com/jrsamsanchez/Signalith/releases) has ready-made
packages that install Signalith as a service in one step. Downloads for the current
release, 1.0.1 (newer ones are on the
[latest release](https://github.com/jrsamsanchez/Signalith/releases/latest) page):

| System | Download |
| --- | --- |
| Debian, Ubuntu | [amd64 .deb](https://github.com/jrsamsanchez/Signalith/releases/download/v1.0.1/signalith_1.0.1-1_amd64.deb), [arm64 .deb](https://github.com/jrsamsanchez/Signalith/releases/download/v1.0.1/signalith_1.0.1-1_arm64.deb) |
| Red Hat, Rocky, Alma, Fedora, SUSE | [x86_64 .rpm](https://github.com/jrsamsanchez/Signalith/releases/download/v1.0.1/signalith-1.0.1-1.x86_64.rpm), [aarch64 .rpm](https://github.com/jrsamsanchez/Signalith/releases/download/v1.0.1/signalith-1.0.1-1.aarch64.rpm) |
| Windows 10, 11, Server 2019 and later (64-bit) | [signalith-1.0.1-x64.msi](https://github.com/jrsamsanchez/Signalith/releases/download/v1.0.1/signalith-1.0.1-x64.msi) |
| Docker | `ghcr.io/jrsamsanchez/signalith:1.0.1` |
| Checksums | [SHA256SUMS](https://github.com/jrsamsanchez/Signalith/releases/download/v1.0.1/SHA256SUMS) ([check a download](#check-a-download)) |

On Linux, the [apt](#debian-and-ubuntu) and [dnf](#red-hat-rocky-alma-fedora-and-suse)
repositories are easier than a download: they install the latest release and upgrade
with the rest of the system.

Signalith keeps its events in [OpenSearch](https://opensearch.org) 2.17 or newer (3.x included). The
Windows installer sets it up for you from 0.3.1 on ([OpenSearch on Windows](#opensearch-on-windows));
with 0.3.0 and older, install OpenSearch first and give the installer its address with
`OPENSEARCHURL`.
On Linux, from 0.4.0, `sudo signalith opensearch install` sets it up on the same server
after you install the package ([OpenSearch on Linux](#opensearch-on-linux)). To use an
OpenSearch you run yourself instead
([instructions](https://opensearch.org/docs/latest/install-and-configure/install-opensearch/index/)),
the Linux packages expect it at `http://127.0.0.1:9200`; if yours is elsewhere, change the
address afterwards on the **Settings** page (**OpenSearch** > **Address**). Then
[secure OpenSearch](opensearch-security.md) and give Signalith a certificate to sign in
with.

Want to try Signalith without installing anything? Use the
[Docker quick start](getting-started.md#docker-quick-start) instead.

## Debian and Ubuntu

Add Signalith's apt repository once, then install. `apt upgrade` brings each new
release from then on:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/signalith.asc https://signalith.io/apt/signalith.asc
gpg --show-keys --with-fingerprint /etc/apt/keyrings/signalith.asc
```

Check that the fingerprint it prints matches [The release key's fingerprint](#the-release-keys-fingerprint).
If it does not, stop and delete the file. If it matches, add the repository and install:

```sh
echo "deb [signed-by=/etc/apt/keyrings/signalith.asc] https://signalith.io/apt stable main" | sudo tee /etc/apt/sources.list.d/signalith.list
sudo apt update
sudo apt install signalith
sudo signalith initial-password
```

Or install a downloaded package (upgrades are then by hand, with the next one):

```sh
sudo apt install ./signalith_1.0.1-1_amd64.deb
```

## Red Hat, Rocky, Alma, Fedora and SUSE

Add Signalith's repository once, then install. `dnf upgrade` brings each new release
from then on (`dnf` asks you to accept the Signalith key the first time; accept it only if the
fingerprint it shows matches [The release key's fingerprint](#the-release-keys-fingerprint)):

```sh
sudo curl -fsSL -o /etc/yum.repos.d/signalith.repo https://signalith.io/rpm/signalith.repo
sudo dnf install signalith
sudo signalith initial-password
```

On SUSE: `sudo zypper addrepo https://signalith.io/rpm/signalith.repo`, then
`sudo zypper install signalith`.

dnf, yum and zypper check the repository's signature but, unlike apt, accept a signed
copy however old it is, so whoever controls what the server downloads could hold it on
an older release. `signalith.repo` has dnf and yum fetch the repository data every 6
hours, and the Security page's [Package repository](security.md#package-repository)
check says when the copy the server last accepted was built more than 14 days ago.

Or install a downloaded package (upgrades are then by hand, with the next one):

```sh
sudo dnf install ./signalith-1.0.1-1.x86_64.rpm
```

### What the Linux packages do

- Put the program in `/usr/bin/signalith` and the service in
  `/usr/lib/systemd/system/signalith.service` (the same sandboxed unit as a manual
  install).
- Create the `signalith` system account the service runs as.
- On a first install, write `/etc/signalith/signalith.yaml` with HTTPS on and syslog over TLS on port 6514, make the master key in
  `/var/lib/signalith/keys`, and start the service. The first admin password is kept in
  `/etc/signalith/initial-admin-password`, readable only by root, and
  `sudo signalith initial-password` shows it until you change it. The first sign-in
  with it asks you to choose your own before anything else, and the file is removed
  when you change the password with `sudo signalith passwd` (the service may not remove
  it itself; it no longer works either way).
- On an upgrade, keep the config, encrypt any passwords an older version kept as plain
  text, and restart the service. An install made before 0.3.1 keeps plain syslog on
  port 514 if its config has it. While the admin password is still the first one
  Signalith made, the next sign-in with it asks for a new one, also on an install that
  has used it for a long time.
- On removal, also with `apt purge`, stop the service and keep `/etc/signalith` and
  `/var/lib/signalith`, so installing again picks up where you left off. `apt purge`
  then prints the `rm` commands that delete them. To remove everything, see
  [Uninstall completely on Linux](#uninstall-completely-on-linux).

### OpenSearch on Linux

After installing the package, set up OpenSearch on the same server with one command
(from 0.4.0):

```sh
sudo signalith opensearch install
```

It sets up OpenSearch for Signalith the same way the Windows installer does
([OpenSearch on Windows](#opensearch-on-windows)), and then points Signalith at it:

- It downloads the official OpenSearch release for Linux (version 3.9.0, x64 or arm64,
  about 1 GB) from `artifacts.opensearch.org` and installs it only if its SHA-512 is the
  one pinned in Signalith. It needs about 3.5 GB free. To go through a proxy, add
  `-proxy proxy.example.com:3128` (`sudo` drops `HTTPS_PROXY`). Without internet access, download
  `opensearch-3.9.0-linux-x64.tar.gz` (or `-linux-arm64`) from
  [opensearch.org](https://opensearch.org/downloads.html) on another computer and run
  `sudo signalith opensearch install -zip opensearch-3.9.0-linux-x64.tar.gz`.
- The program goes to `/opt/signalith-opensearch`, which only root can change. Its
  settings, data and logs go to `/var/lib/signalith-opensearch`.
- It runs as the `signalith-opensearch` systemd service under its own system account,
  `signalith-opensearch`, sandboxed so it may write only to its data, logs and temporary
  folders and reach only this server. Its settings are root's, which it may read but not
  change; the installer writes them again on every run.
- It listens on this server only (`127.0.0.1`, port 9200, or the next free one), over
  HTTPS with certificates from a CA of its own. There are no passwords and no demo users;
  the CA's key and the admin certificate stay in `/var/lib/signalith-opensearch/ca`, which
  only root can read. Signalith's certificate goes to `/etc/signalith/opensearch`.
- Its Java heap is a quarter of the server's memory, from 1 to 8 GB, unless you choose
  another with `-heap` ([OpenSearch's memory](#opensearchs-memory)), and it sets
  `vm.max_map_count` to 262144 (in `/etc/sysctl.d/90-signalith-opensearch.conf`).
- It sets Signalith's OpenSearch address and certificate on the **Settings** page and
  restarts Signalith.

Run it again after an upgrade of Signalith that pins a newer OpenSearch (the upgrade
says so); it keeps the data. `sudo signalith opensearch status` shows what is installed,
`sudo journalctl -u signalith-opensearch` its log, and `sudo signalith opensearch remove`
removes the service and program, keeping `/var/lib/signalith-opensearch`.

### Uninstall completely on Linux

Removing the package, even with `apt purge`, keeps Signalith's config and data so a
reinstall picks up where it left off, and it does not touch the OpenSearch that
`signalith opensearch install` set up. Remove OpenSearch **first**, while the
`signalith` program that removes it is still installed. To remove everything, events
included:

```sh
sudo signalith opensearch remove
sudo apt purge signalith          # or: sudo dnf remove signalith
sudo rm -rf /etc/signalith /var/lib/signalith /var/lib/signalith-opensearch
sudo userdel signalith
sudo userdel signalith-opensearch
```

The `rm` deletes the master key, the settings and every stored event; there is no
undo. To keep the events for a later install, leave out `/var/lib/signalith-opensearch`
and `/var/lib/signalith`, and keep a copy of the master key (see
[Encryption](encryption.md#the-master-key)).

## Windows

!!! note "Before you start"
    - Windows Server 2019 or later, or Windows 10/11, 64-bit; 8 GB of memory or more is best
      (OpenSearch takes a quarter of it, from 1 to 8 GB). With under about 4 GB a new
      install stops ([OpenSearch's memory](#opensearchs-memory)).
    - About 3.5 GB free on the system drive for the install, plus room for your data.
    - The installer downloads OpenSearch from `https://artifacts.opensearch.org` (port 443).
      It uses the computer's proxy setting (`netsh winhttp show proxy`; its bypass list is not
      used, since the download host is always the same); to name one, add
      `OPENSEARCHPROXY=proxy.example.com:3128`. A proxy that needs a password is not supported:
      use `OPENSEARCHZIP` instead (below).
    - No internet access at all: download the OpenSearch `.zip` on another computer and
      install with `OPENSEARCHZIP` (below).

Check what Windows needs before you start: 4 GB of memory at the very least (above), and
the installer is not Authenticode-signed yet, so SmartScreen warns (below).

Double-click the `.msi` and follow the steps (it asks for administrator rights). From
0.3.1 on, it installs OpenSearch as well, which it downloads (about 1 GB), so the first
install takes a few minutes. With 0.3.0, install OpenSearch first and give its address
with `OPENSEARCHURL` (below). When it finishes, Signalith and OpenSearch are running as
the **Signalith** and **SignalithOpenSearch** services. Open
**Signalith** from the Start menu (https://localhost:9000) and sign in as `signalithadmin`.
The browser warns about the certificate the first time, because Signalith made it itself;
[trust the certificate](https.md#trust-the-certificate) to stop the warning. To see
the first password, open a **new** PowerShell **as Administrator** (one opened before the
install does not have Signalith on its `PATH` yet) and run:

```powershell
signalith initial-password
```

The installer is not yet signed with a Windows code-signing certificate (see the
[code signing policy](code-signing.md)), so Windows SmartScreen may say "Windows
protected your PC". [Check the download](#check-a-download) first, then click
**More info** > **Run anyway**.

For a silent install, for example from a deployment tool, run this in PowerShell **as
Administrator** (a silent install cannot ask for administrator rights, so it fails
without them). `Start-Process -Wait` waits for the install to finish, and the log says
what went wrong if it did not:

```powershell
Start-Process msiexec -Wait -ArgumentList '/i signalith-1.0.1-x64.msi /qn /l*v signalith-install.log'
```

To use an OpenSearch you already run instead of installing one, give its address (then
[secure it](opensearch-security.md) and give Signalith a certificate to sign in with):

```powershell
Start-Process msiexec -Wait -ArgumentList '/i signalith-1.0.1-x64.msi /qn OPENSEARCHURL=https://opensearch.example.com:9200'
```

To remove it silently, in the same kind of PowerShell:

```powershell
Start-Process msiexec -Wait -ArgumentList '/x signalith-1.0.1-x64.msi /qn'
```

Signalith's own log is `C:\ProgramData\Signalith\signalith.log`; when the service cannot start, the reason is also in the Windows Event Log (**Application**, source **Signalith**).

### What the Windows installer does

It puts `signalith.exe` in `C:\Program Files\Signalith` (and on the system `PATH`), then
runs the same `install.ps1` as a manual install: the config and state go to
`C:\ProgramData\Signalith`, which only SYSTEM, Administrators and the service can read;
the service runs as its own account, `NT SERVICE\Signalith`; and firewall rules open
the web UI, agent and syslog ports. Its output is in `C:\Windows\Temp\signalith-install.log`.

The service account may change what is in `C:\ProgramData\Signalith`, but not
`signalith.yaml`, which it only reads (settings saved on the Settings page go to a file of
their own). Each install, upgrade and repair gives the account the data folders and
certificate files that `signalith.yaml` and the Settings page name, but only when they are
in the config folder or in a folder set in the service's environment in the registry
(`SIGNALITH_ARCHIVE_DIR`, `SIGNALITH_SETTINGS_FILE` and the like, which only administrators
can change), and never in the Windows folder, Program Files, the folder of `signalith.exe`
or a drive's root. Links and junctions are followed first, and a certificate file with a
second name (a hard link) is not given. Anything else is skipped with a warning in the log
that gives the command to run, since a service someone took over could change the Settings
page's file and be given Windows' own files or another program's. For an archive on another
disk, either set `SIGNALITH_ARCHIVE_DIR` for the service or give the folder once yourself:

```powershell
icacls D:\SignalithArchive /grant "NT SERVICE\Signalith:(OI)(CI)M"
```

A certificate kept outside the config folder needs `/grant "NT SERVICE\Signalith:RX"` on the
file. The first upgrade or repair with this version takes back the access an earlier
version gave to such a folder or file (the log names each one), once: access you give
yourself afterwards is kept. One that could not be taken back is tried again at the next
upgrade or repair.

Junctions and symbolic links inside the config folder, and inside the folders the service
is given, are removed (with a warning in the log) before each install, upgrade and repair
changes owners and permissions there, since the service could make one that leads to a
folder of Windows or of an administrator. Only the link is removed, never what it leads to.
A file there with another name (hard link) outside the folder loses its name in the folder
the same way, since a file has one set of permissions under all its names; the file keeps
its other names.

A new install takes syslog over TLS on port 6514 only, and opens only that syslog port.
Plain syslog over UDP and TCP 514 is unencrypted and can be forged, so it is off; turn it
on later on **Add data** > **Syslog** (the page then gives the firewall rules for 514), or
from the start with `install.ps1 -SyslogUdp 0.0.0.0:514 -SyslogTcp 0.0.0.0:514`.

#### Firewall rules and public networks

!!! note "New in 0.4.3"
    Limiting the firewall rules to domain and private networks came with
    0.4.3.

The firewall rules (web UI, agents and syslog) apply on **domain and private** networks
only. On a network Windows calls public, such as a cafe's or hotel's Wi-Fi, other
computers can't reach the sign-in page or the agent and syslog ports. `https://localhost:9000`
on the computer itself always works. If the computer is on a public network while you
install, the installer warns that others can't reach it.

To let other computers on a public network in, either mark that network private
(`Set-NetConnectionProfile -InterfaceAlias Ethernet -NetworkCategory Private`), which is
usually right for a server, or open the rules on every network:

```powershell
msiexec /i signalith-<version>-x64.msi FIREWALLPROFILE=Any
# or, installing by hand:
.\install.ps1 -FirewallProfile Any
```

`FIREWALLPROFILE` (or `-FirewallProfile`) takes `Any`, or a list of `Domain`, `Private` and
`Public` such as `Domain,Private`. Upgrades and repairs keep the profiles you chose. Rules
made by 0.4.2 or older applied on every network: an upgrade moves them to domain and
private networks, except when the computer is on a public network at that moment, where
that could cut off the computers that use it. Then they stay open everywhere, the installer
says so, and the next upgrade or repair checks again.

Rules for syslog ports the config no longer uses are removed on each upgrade or repair.

To upgrade, run the newer `.msi`: it stops the service, replaces the program, keeps the
config (with plain syslog on, if it was), and starts the service again. It upgrades the OpenSearch it installed too, when
the new release pins a newer one, keeping its data. An install from 0.3.0 or older that never reached an
OpenSearch (it still has the address `http://127.0.0.1:9200` the older installer wrote, and
nothing answers there) gets one too, set up as on a new install on port 9201 or the next
free one; an OpenSearch you set up yourself is left as it is. The config as it was is kept
as `signalith.yaml.before-opensearch`: if you do run an OpenSearch of your own at that
address that was only stopped, copy that file back over `signalith.yaml` and restart the
**Signalith** service. **Settings > Apps** uninstalls it;
that removes the services, OpenSearch's program and the firewall rules, and keeps
`C:\ProgramData\Signalith` and `C:\ProgramData\SignalithOpenSearch` (OpenSearch's
settings, certificates and events), so installing again carries on with them. Delete
those folders by hand to remove everything.

If an install or upgrade fails, the installer undoes it: a failed upgrade puts the
previous version back and starts it again a minute later, and a failed first install
removes the services and firewall rules it set up. If a new OpenSearch's service does not
start, the previous OpenSearch runs again (one that starts but never answers is not
undone, since it may have changed its data already: run the `.msi` again). What went wrong is in
`C:\Windows\Temp\signalith-install.log`, and what was undone in
`C:\Windows\Temp\signalith-rollback.log`. Fix the cause and run the `.msi` again.

### OpenSearch on Windows

From 0.3.1, on a new install, unless you gave `OPENSEARCHURL`, the installer sets up OpenSearch for
Signalith the same way the [Docker quick start](getting-started.md#docker-quick-start)
does:

- It downloads the official OpenSearch release for Windows (version 3.9.0) from
  `artifacts.opensearch.org` and installs it only if its SHA-512 is the one pinned in
  Signalith, so a changed download is refused. OpenSearch is open source under the
  Apache License 2.0; it is downloaded from OpenSearch, not shipped inside the `.msi`,
  which keeps the installer small.
- The program goes to `C:\Program Files\Signalith\OpenSearch`, where only
  administrators can change it. Its settings, data and logs go to
  `C:\ProgramData\SignalithOpenSearch`, which only SYSTEM, Administrators and OpenSearch's
  service can use.
- It runs as the **SignalithOpenSearch** service under its own account,
  `NT SERVICE\SignalithOpenSearch`, which may change only its own settings, data and logs.
- It listens on this computer only (`127.0.0.1`, port 9200, or the next free one), over
  HTTPS with certificates from a CA of its own that the installer makes. It accepts only
  certificates from that CA: Signalith's, and an admin certificate for OpenSearch's
  security tools. There are no passwords and no demo users; the CA's key and the admin
  certificate stay in `C:\ProgramData\SignalithOpenSearch\ca`, which neither service can
  read. The download is checked and unpacked from a folder only administrators can change.
- Its Java heap is a quarter of the computer's memory, from 1 to 8 GB, unless you choose
  another with `OPENSEARCHHEAP` ([OpenSearch's memory](#opensearchs-memory)).

A computer without internet access: download
`opensearch-3.9.0-windows-x64.zip` from
[opensearch.org](https://opensearch.org/downloads.html) on another computer, copy it
over, and install with:

```powershell
msiexec /i signalith-1.0.1-x64.msi OPENSEARCHZIP=C:\Downloads\opensearch-3.9.0-windows-x64.zip
```

Behind a proxy that the computer's own setting (`netsh winhttp show proxy`) does not name:

```powershell
msiexec /i signalith-1.0.1-x64.msi OPENSEARCHPROXY=proxy.example.com:3128
```

The installer first checks there is room for the download and the program, and stops
before changing anything when there is not.

`signalith opensearch status`, in PowerShell as Administrator, shows what is installed.
OpenSearch's own log is `C:\ProgramData\SignalithOpenSearch\logs\signalith.log`.

### OpenSearch's memory

The OpenSearch that Signalith installs, on Windows or on Linux, gets a Java heap of a
quarter of the computer's memory, from 1 to 8 GB. The rest is left for the files OpenSearch
keeps in the system's cache, for Signalith and for other programs. To choose the heap
yourself:

```powershell
# Windows, on a new install or an upgrade
msiexec /i signalith-1.0.1-x64.msi OPENSEARCHHEAP=4g
# Windows, once installed: in PowerShell as Administrator
signalith opensearch install -heap 4g
```

```sh
# Linux
sudo signalith opensearch install -heap 4g
```

- The heap is a size such as `4g` or `6144m`, from 1 GB to 31 GB, and at most half of the
  computer's memory. Above 31 GB Java stops using compressed pointers, so a larger heap
  holds less. Anything else is refused before OpenSearch is changed.
- The heap you choose is kept: upgrades and repairs without `-heap` (or `OPENSEARCHHEAP`)
  keep it. `-heap auto` goes back to a quarter of the memory. If the computer later has
  too little memory for it, the installer warns and uses a quarter of the memory instead.
- Changing it restarts OpenSearch. `signalith opensearch status` shows the heap in use.
- OpenSearch and Signalith together need at least 4 GB of memory, and 8 GB or more is
  best. With less, a new install stops and says so. To install anyway, such as on a small
  test machine, choose the heap yourself (`-heap 1g`, or `OPENSEARCHHEAP=1g`). An upgrade
  on such a computer only warns.

## Docker image

Each release is also a container image for amd64 and arm64:

```sh
docker pull ghcr.io/jrsamsanchez/signalith:1.0.1
```

The [Docker quick start](getting-started.md#docker-quick-start) runs this image with
OpenSearch: the newest release by default, or another version when you set
`SIGNALITH_VERSION`, for example `SIGNALITH_VERSION=main` for the `:main` image, rebuilt on
every change to `main` and not yet released.

### The quick start locked to a release

Each release also has `signalith-<version>-docker.tar.gz`: the same quick start with
Signalith's image locked to the digest the release pushed and signed
(`ghcr.io/jrsamsanchez/signalith:<version>@sha256:...`), so it runs exactly that image
whatever later happens to the tag, and `SIGNALITH_VERSION` doesn't change it. It needs no
`git`: check it against `SHA256SUMS` (below), unpack it and run the quick start's
commands from its folder:

```sh
tar -xzf signalith-1.0.1-docker.tar.gz
cd signalith-1.0.1-docker
docker compose -f deploy/docker/docker-compose.yml up -d
```

To update, unpack the next release's file and run the same command from its folder. It is
the same Compose project as before (`docker`), so your data is kept. To check the image's
own Sigstore signature as well:

```sh
cosign verify ghcr.io/jrsamsanchez/signalith:1.0.1 \
  --certificate-identity https://github.com/jrsamsanchez/Signalith/.github/workflows/release.yml@refs/tags/v1.0.1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The identity names the release workflow at that version's tag, so an image signed by any
other workflow or branch, such as the nightly `:main` image or a test run, does not pass.

## Supported upgrade paths

How to upgrade each kind of install, and the notes for older versions, are in
[Upgrading](upgrading.md).

The released versions are 0.1.0, 0.2.0, 0.3.0, 0.3.1, 0.3.2, 0.4.0, 0.4.1, 0.4.2, 0.4.3, 0.4.4, 0.4.5, 0.4.6, 0.4.7, 0.4.8, 0.4.9, 0.5.0, 1.0.0 and 1.0.1.

### What the project tests

| Test | When it runs | What it upgrades |
| --- | --- | --- |
| Packages (`packages.yml`) | On every change to `main`, on pull requests that change `deploy/`, `cmd/signalith/`, `go.mod` or the package tests, and for each release | The latest release's packages to the new build: the `.deb` on an Ubuntu runner, the `.rpm` in Rocky Linux 9 and Fedora 42 containers, and the `.msi` on a Windows runner. Each is installed, upgraded, signed in to, removed and installed again |
| Mixed versions (`mixed-version.yml`) | On every push to `main`, and on pull requests that change code | The release before the commit, built from its tag, and the commit, on two servers sharing one OpenSearch 3.9.0: a [rolling upgrade](servers.md#rolling-upgrade-one-server-at-a-time) of the pair, each version's pages against the other's API, [upgrade-check](cluster-cli.md#upgrade-check) on a pair and on a single server, and detections spreading once both are upgraded |
| Upgrades (`upgrades.yml`) | Every week, and on pull requests that change the upgrade tests (from the newest and oldest release only) | Every release published in the past 90 days to the new build: the Docker quick start, the `.deb`, the `.rpm` and the `.msi`, and each release running next to the new build on one OpenSearch. Each upgrade must keep the data, the config and the admin password, and end in the same secured state as a new install |
| Rolling upgrade under load (`nightly-load.yml`) | Every night | Two servers of one build to a newer build of the same code, one at a time, while agents send and people work ([Performance](performance.md), scenario S7) |

So the tested paths are **from the latest release to the next one** on every change, and
**from every release of the past 90 days** each week.

Not tested:

- Upgrading from a release older than 90 days straight to the newest one.
- Upgrading a [Helm](kubernetes.md#upgrading) install from one release to the next. The
  Helm test upgrades a release to the same chart, to check that the secrets are kept.
- Moving OpenSearch from 2.x to 3.x. CI runs OpenSearch 3.9.0 only.
- Going back to an earlier version.

### Skipping releases

Nothing in Signalith refuses an upgrade that skips a release. The index template has one
version number that only goes up, so a newer server replaces an older template whatever
version wrote it. A one-time change tied to a cluster level runs once the cluster reaches
that level, whichever version it came from; none are defined today. But no test upgrades
across more than one release.

If you are more than one release behind:

- Read the **Before you upgrade** notes of every release you skip, on the
  [releases page](https://github.com/jrsamsanchez/Signalith/releases), and the
  upgrade notes in [Docker quick start](docker.md#upgrading-the-docker-quick-start). Some changes apply to every install that comes from an older
  version, such as the agent port from 0.3 ([Upgrading to 0.3](sending-data.md#upgrading-to-03)).
- To stay on the tested path, upgrade to each release in turn.

### Going back on one server

A server of an older version leaves a newer index template as it is, so days indexed by
the newer version keep their mappings. What decides whether you can go back is the
cluster's level, which a newer version raises once every server seen in the last 24
hours runs it. A single server raises it as soon as it runs the new version, when that
version has a new level.

- **Before the level rose,** install the previous version again.
- **After it rose,** the previous version refuses to start: its message says the shared
  settings were written by a newer version. Follow
  [Going back to the previous version](servers.md#going-back-to-the-previous-version).
  Those steps are written for several servers and have not been tried on one.

**Upgrade the servers** on the [Servers](servers.md) page shows the cluster's level and
the version from which it has been at each level. Going
back is not tested in CI.

### OpenSearch 2.x to 3.x is one way

OpenSearch can't go back to 2.x on the same data once 3.x has started on it. Copy the
OpenSearch data first, as [Moving to OpenSearch 3.x](opensearch-security.md#moving-to-opensearch-3x)
says. The Docker quick start moved from 2.17 to 3.9 in 0.3.0. Package installs keep the
OpenSearch you run; upgrade it with OpenSearch's own steps. See
[Supported platforms](platforms.md#opensearch) for the versions Signalith is tested with.

### Several servers

Upgrade one server at a time, as
[Rolling upgrade, one server at a time](servers.md#rolling-upgrade-one-server-at-a-time)
says, and run `signalith cluster upgrade-check` before each one
([upgrade-check](cluster-cli.md#upgrade-check)). Every server must run the same version
once the upgrade is done. Servers of a version from before the servers took turns need
the steps in [Versions before the servers took turns](servers.md#versions-before-the-servers-took-turns).

## Check a download

Every release is built by GitHub Actions from the tagged source, and you can check that
what you downloaded is exactly what it built.

**With the GitHub CLI** (any file from the release, or the image):

```sh
gh attestation verify signalith_1.0.1-1_amd64.deb --repo jrsamsanchez/Signalith \
  --cert-identity https://github.com/jrsamsanchez/Signalith/.github/workflows/release.yml@refs/tags/v1.0.1 \
  --source-ref refs/tags/v1.0.1
gh attestation verify oci://ghcr.io/jrsamsanchez/signalith:1.0.1 --repo jrsamsanchez/Signalith \
  --cert-identity https://github.com/jrsamsanchez/Signalith/.github/workflows/release.yml@refs/tags/v1.0.1 \
  --source-ref refs/tags/v1.0.1
```

To tie a file to the exact commit too, add `--source-digest` with the full commit ID of the
release, which `git rev-parse v1.0.1^{commit}` prints in a clone of the repository.

**With the checksums**: download `SHA256SUMS` and its signatures from the release, then
check the signature and the files. For the Sigstore check, use cosign 3 or newer.

```sh
v=1.0.1
base=https://github.com/jrsamsanchez/Signalith/releases/download/v$v
curl -fsSLO "$base/SHA256SUMS" -O "$base/SHA256SUMS.sigstore.json" \
  -O "$base/SHA256SUMS.asc" -O "$base/signalith-release-key.asc"

# Sigstore (no key to fetch: the signature names the workflow that made it)
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/jrsamsanchez/Signalith/.github/workflows/release.yml@refs/tags/v1.0.1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# or GPG, with the release key: check its fingerprint (below) before you trust it
gpg --show-keys --with-fingerprint signalith-release-key.asc
gpg --import signalith-release-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS

sha256sum --check --ignore-missing SHA256SUMS
```

`gpg --verify` says "Good signature" and then warns "This key is not certified with a
trusted signature". That is normal: it means you have not signed the key yourself. The
fingerprint check above is what makes it trustworthy.

**On Windows**, in PowerShell, from the folder holding the download and `SHA256SUMS`
(download both from the release page first):

```powershell
$f = 'signalith-1.0.1-x64.msi'
$h = (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()
if (Select-String -Path SHA256SUMS -SimpleMatch "$h  $f" -Quiet) { 'OK' } else { 'MISMATCH: do not install' }
```

It prints `OK` when the file matches the line for it in `SHA256SUMS`.

### The release key's fingerprint

The release key comes with each release and from the apt and dnf repositories, so a copy
from either place proves nothing on its own: compare its fingerprint with the one here,
which is also in [SECURITY.md](https://github.com/jrsamsanchez/Signalith/blob/main/SECURITY.md)
and the README.

```text
pub   rsa4096 2026-10-14 [SC] [expires: 2029-10-13]
      58F0 AF4F 674A 5391 431C  1D5F 580C B767 9DAF 957A
uid   Signalith releases <releases@signalith.io>
```

If the fingerprints differ, don't install, and report it as SECURITY.md says. A new key
would be announced in a release's notes and here, signed with the old key while it is
still valid.

The `.rpm` packages are signed with the same GPG key, so `dnf` and `rpm -K` can check
them once it is imported (`sudo rpm --import signalith-release-key.asc`). The apt and
dnf repositories are signed with it too, and `apt` and `dnf` check every download
from them.

## Software bill of materials

Each release lists what Signalith is built from (its Go modules and the Go version) as
an SBOM in two formats: `signalith-<version>.spdx.json` (SPDX) and
`signalith-<version>.cdx.json` (CycloneDX). Feed either to a scanner such as
[Grype](https://github.com/anchore/grype) or
[OSV-Scanner](https://github.com/google/osv-scanner) to check for known
vulnerabilities. The container image carries its own SBOM and provenance as image
attestations.
