# Security checks

The **Security** page (**Settings > Security**) and the `signalith security` command
check how this server is set up: what is encrypted on the network and on disk, who can
sign in, how passwords and keys are kept, and how Signalith runs on this computer. They
say what to fix first and how, and they are honest about what Signalith can't see.

What Signalith protects against, what it trusts, and its known limits are in the
[threat model](threat-model.md). Signalith has not had an independent security audit yet.

- [How the checks run](#how-the-checks-run)
- [What the states mean](#what-the-states-mean)
- [In transit](#in-transit)
- [At rest](#at-rest)
- [In use](#in-use)
- [Accounts and sign-in](#accounts-and-sign-in)
- [This server](#this-server)
- [Standard or strict certificate authority](#standard-or-strict-certificate-authority)
- [Always on](#always-on)
- [Not checked here](#not-checked-here)
- [The signalith security command](#the-signalith-security-command)
- [API](#api)

## How the checks run

- The server checks itself 30 seconds after it starts, then every hour, and after each
  step of a [change of certificate authority](https.md#switching-to-a-new-certificate-authority).
  **Re-check** on the page runs the checks again, at most once every 10 seconds.
- A whole run takes 15 seconds at most. Each part has its own time limit, so a slow disk
  or a slow OpenSearch never holds up the server or a page. A part that runs out of time
  shows **Can't tell** with "Signalith couldn't finish this check in time."
- The server logs a line when what is at risk changes: `security check: at risk` (a
  warning, with the ids of the checks) or `security check: nothing at risk`.
- Only admins can see the page and the report. It names files, folders and this
  server's addresses, but never shows a password, token or key.
- Every server that shares the same OpenSearch checks itself, whether or not it runs the
  jobs (see [docs/servers.md](servers.md)). The page shows the counts of the others
  too, with a link to each one's own page.
- Many checks look at the computer itself: its disks, its files and the process.
  `signalith security` run on the server as root or Administrator can see more than the
  service can; see [The signalith security command](#the-signalith-security-command).

## What the states mean

| State | Meaning |
| --- | --- |
| **At risk** | Right now, someone on the network or another account on this computer could read or change Signalith's data, or sign in, without anything special. |
| **Needs attention** | Weaker than it should be, or a step was left half-done. Nobody gets in because of it today. |
| **Can't tell** | Signalith can't see this from where it runs. This is never counted as a problem. The check says how to look by hand. |
| **Good** | Set up safely. Some good checks have a **Make it stronger** tip. |

A check that doesn't apply is left out, rather than shown as "not applicable". For
example, **Directory sign-in** appears only while directory sign-in is on.

A check with several problems shows the worst one, and lists the others under it.

**Fix first** lists everything at risk, then everything that needs attention, in the
order that matters most: OpenSearch open to the network and HTTPS first, then
passwords and tokens anyone can look up, then how keys are kept, then the rest. The page
shows the top three; `signalith security` lists them all.

## In transit

Whether data is encrypted as it crosses the network.

### HTTPS

**Looks at:** the **HTTPS** setting (`server.tls.mode`), the listen address
(`server.listen`), the agent address (`server.agent_listen`) and **Trusted reverse
proxies** (`server.trusted_proxies`). While HTTPS is off behind a proxy, the server also
notes computers that signed in, and agents that sent events, directly over plain HTTP in
the last day, not through the proxy; and those the proxy says reached it over plain
HTTP (`X-Forwarded-Proto: http`), wherever the proxy runs. It keeps up to 50 addresses
of each, in memory only. Computers and agents on the server itself aren't counted: what
they send doesn't cross the network.

- Good: HTTPS is on; or HTTPS is off but Signalith answers only on this computer
  (such as `127.0.0.1:9000`, with agents on `127.0.0.1:7779` or the web port); or a
  trusted reverse proxy serves HTTPS.
- Needs attention: a proxy serves HTTPS, but people signed in, or agents sent events,
  to Signalith directly over plain HTTP; or the proxy took sign-ins or events over
  plain HTTP itself (have it redirect `http://` to `https://`); or the web page answers
  only this computer, but the agent address answers others over plain HTTP; or HTTPS is
  left to a reverse proxy that
  Signalith believes only because `signalith.yaml` was written before HTTPS was the
  default (an `https://` public address and no `server.tls` section). List that proxy
  under **Trusted reverse proxies**.
- At risk: HTTPS is off, and Signalith answers other computers directly, or agents on
  other computers sent events to the agent address over plain HTTP.

**To fix:** turn on HTTPS, as in
[Upgrading from plain HTTP](https.md#upgrading-from-plain-http). Behind a proxy, set
the listen address so only the proxy reaches Signalith
([Behind a reverse proxy](https.md#behind-a-reverse-proxy)).

**How to check by hand:** from another computer,
`curl -sI http://siem.example.com:9000/` prints `Location: https://...` when Signalith
serves HTTPS itself.

### HTTPS certificate

**Looks at:** the certificate Signalith serves, for HTTPS or syslog over TLS: when it
expires, its key and signature, and the names it covers. With your own files, it also
looks at whether they cover the host in `server.public_url` and include the
certificate of the authority that issued them. With Signalith's own certificate, it
looks at when the certificate authority expires.

- At risk: the certificate has expired.
- Needs attention: it expires soon (30 days for your own files; 21 days for Signalith's
  own, which means renewal failed), it leaves out names people or agents use, it uses a
  key or signature that is too weak (RSA under 2048 bits, or SHA-1), your own
  certificate covers only IP addresses (so agents have no host name to check it
  against, see [Agents and syslog](https.md#agents-and-syslog)), or Signalith's
  certificate authority expires within 180 days.

**To fix:** see [Use your own certificate](https.md#use-your-own-certificate), or
[Names the certificate can cover](https.md#names-the-certificate-can-cover). Signalith
renews its own certificate by itself 30 days before it expires; if it can't, it says why
in its log when it starts.

**How to check by hand:**

```sh
openssl s_client -connect siem.example.com:9000 -servername siem.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -enddate -ext subjectAltName
```

### Certificate authority

Shown with Signalith's own certificate (**HTTPS** set to Automatic).

**Looks at:** how far the certificate authority in use may vouch, what
**Certificate authority reaches** (`server.tls.ca_scope`) is set to, and whether a
change of certificate authority is in progress. After a switch, it counts the computers
that refused the new certificate (from failed TLS handshakes, over HTTPS and syslog).

- Good: a standard or a strict certificate authority, whichever you chose. Neither is
  better for everyone; see
  [Standard or strict certificate authority](#standard-or-strict-certificate-authority). One made by an earlier version
  also vouches for the names under this server's names, such as `x.siem-1`; the line
  says so, and a new one covers each name exactly.
- Needs attention: a new certificate authority is ready but not switched to yet; the
  previous one is still kept after a switch; the one in use was made by an older version
  and can vouch for any website; the one in use was made by an older version and isn't
  limited to websites, so a stolen key could sign programs or email that computers
  trusting it accept; or the one in use isn't the kind you chose.

**To fix:** follow
[Switching to a new certificate authority](https.md#switching-to-a-new-certificate-authority).

On a server that uses the certificate authority the servers of a cluster share, the page
shows a **Cluster certificate authority** card with its fingerprint instead of the steps
to change it, and the buttons that would change it open the Servers page: the cluster's
certificate authority isn't changed on one server (see
[One certificate authority](servers.md#one-certificate-authority)). `GET /api/security`
then says `"ca_owner": "cluster"`, and `POST /api/security/ca` answers `409`. Its key
isn't in `tls/ca.key`, so the command below shows the copy of its certificate.

**How to check by hand:**

```sh
sudo openssl x509 -in /var/lib/signalith/tls/ca.pem -noout -subject -enddate -ext nameConstraints,extendedKeyUsage
```

A standard one lists private names such as `.local` and `.corp` and private ranges. A
strict one lists only this server's names and addresses. Under **Excluded**, the
server's names with a dot in front keep the names under them out. No name constraints at
all means it was made by an older version. **X509v3 Extended Key Usage** should read
`TLS Web Server Authentication` alone; without it, it was made before the website-only
limit.

### Agents on plain HTTP

Shown while HTTPS is on.

**Looks at:** **Agents on plain HTTP** (`server.tls.plaintext_ingest`), and which agents
sent events over plain HTTP in the last day. An agent on the server itself is counted
apart: its events don't cross the network.

- Good: agents can only send over HTTPS.
- At risk: agents on other computers still send over plain HTTP.
- Needs attention: plain HTTP is still accepted, though only agents on this computer,
  or none, use it.

**To fix:** give each agent a new configuration from **Add data**, then choose
**Refuse them**. An agent that was missed keeps its events, and the **Health** page
names it. See [Upgrading from plain HTTP](https.md#upgrading-from-plain-http).

**How to check by hand:** the **Health** page lists agents that send over plain HTTP.

### Agent port

Shown unless `server.agent_listen` is `off`, which sends agents to the web port on
purpose.

**Looks at:** **Agent address** (`server.agent_listen`). A server installed before 0.3
doesn't set it, so its web port still takes agents besides the agent port (7779). The web
page then has to be reachable from every computer that runs an agent.

- Good: agents send to a port of their own, and the web port turns them away.
- Needs attention: the web port still takes agents, or no agent port could be opened
  because port 7779 is taken.

**To fix:** let port 7779 through the firewall and any load balancer, set each agent up
again from **Add data**, then set **Agent address**, such as `0.0.0.0:7779`. See
[Upgrading to 0.3](sending-data.md#upgrading-to-03).

**How to check by hand:** the log warns once a day for each agent that still sends to the
web port.

### Syslog

Shown when a syslog listener is on (`syslog.udp`, `syslog.tcp` or `syslog.tls`).

**Looks at:** which listeners are on and the addresses they listen on, `syslog.allow`,
and how many devices sent over each protocol in the last day. A listener on a loopback
address, such as `127.0.0.1:5514`, takes syslog only from this computer, so only the
others count.

- Good: syslog is accepted only from this computer, or only from the addresses in
  `syslog.allow`. Plain syslog isn't encrypted, which is normal for devices that can't
  use TLS.
- Needs attention: syslog, plain or over TLS, is accepted from any computer on a private
  network that can reach the port (with `syslog.allow` empty, Signalith takes syslog only
  from private, loopback and link-local addresses), so any of them could send fake
  events. Syslog over TLS is encrypted but asks devices for no certificate, so it counts
  too; a new install, where plain syslog is off, shows this until you list your devices.
  Or `syslog.allow` holds `0.0.0.0/0` or `::/0`, so syslog is accepted from anywhere.
  In a container, until a device has sent syslog, it says anyone who can reach the port
  could send, since Docker may show every sender as the same private address.
- Can't tell: in Docker Desktop (or another setup that hides senders' addresses), every
  device seems to come from the same address, so Signalith can't limit who sends. Limit
  who reaches the port with this computer's firewall instead.

**To fix:** list the addresses or ranges of the devices that send syslog under
`syslog.allow`, such as `10.0.0.0/8`. Devices that can use TLS, such as rsyslog,
syslog-ng and many firewalls, can send over TLS instead
([Agents and syslog](https.md#agents-and-syslog)).

**How to check by hand:** `sudo ss -lntup | grep signalith` shows the ports Signalith
listens on, and on which addresses. Check the computer's firewall for those ports.

### Connection to OpenSearch

**Looks at:** the OpenSearch address (`opensearch.url`), whether Signalith checks
OpenSearch's certificate (`opensearch.tls_skip_verify`, `opensearch.ca_file`), whether
it sends a password, and the certificate OpenSearch presents. The demo certificate that
OpenSearch ships with is issued by **Example Com Inc. Root CA**; its key is public.

- Good: HTTPS with the certificate checked; or plain HTTP to OpenSearch on this
  computer.
- Needs attention: plain HTTP to OpenSearch on the same Docker network; or, for
  OpenSearch on this computer, the demo certificate or certificate checks turned off.
- At risk: certificate checks are off for OpenSearch on another computer; events or the
  password cross the network over plain HTTP; or OpenSearch on another computer uses
  the demo certificate.

**To fix:** see
[Point Signalith at it](opensearch-security.md#4-point-signalith-at-it) and
[Make the certificates](opensearch-security.md#1-make-the-certificates).

**How to check by hand:**

```sh
openssl s_client -connect opensearch.example.com:9200 </dev/null 2>/dev/null | openssl x509 -noout -issuer -enddate
```

### AI assistant and threat intel

Shown when the AI assistant is set up or a threat intel feed is on.

**Looks at:** whether the AI assistant (`assistant.url`) and each feed are reached over
`https://`, and whether a key, password or header is sent with them.

- Good: everything is reached over HTTPS, or the assistant runs on this computer.
- Needs attention: a feed is downloaded over plain HTTP, so someone on the network could
  change what it says.
- At risk: an API key or a feed's password crosses the network over plain HTTP.

**To fix:** use the `https://` address of the assistant (**Settings**) or the feed
(**Threat intel**), if it has one.

### Trusted reverse proxies

Shown when **Trusted reverse proxies** is set, or when Signalith believes a proxy only
because `signalith.yaml` was written before HTTPS was the default.

**Looks at:** each entry in `server.trusted_proxies`, and the proxies believed for the
older reason in the last day.

- Good: only the listed proxies are believed. With **Client address header** empty, a
  tip says that everyone behind them counts as one shared address for the sign-in
  limits, and how to count each person instead.
- Needs attention: an entry is wider than a /16 (IPv4) or /48 (IPv6), so any computer in
  it can claim a browser used HTTPS (and, with **Client address header** set, choose the
  address its failed sign-ins are counted under); or a proxy is believed only because of
  the older config.

**To fix:** list only the proxies' own addresses. See
[Behind a reverse proxy](https.md#behind-a-reverse-proxy).

### Addresses between servers

Shown when several servers share OpenSearch.

**Looks at:** each server's address for the other servers (`server.node_url`), from
its last sign of life.

- Good: every server's address is `https://`.
- Needs attention: a server's address is plain `http://`. While OpenSearch's disk is
  full, the other servers ask that address whether the server that runs the jobs
  still runs. Over plain `http://` anyone on the network could answer for it or hide
  it, so no server stands in for one reached that way, and the disk guard waits.

**To fix:** set `server.node_url` on that server to its `https://` address. See
[When OpenSearch's disk is full](servers.md#when-opensearchs-disk-is-full).

## At rest

Whether stored passwords, keys and events are protected on disk.

### Master key

**Looks at:** where the master key comes from (a file, a systemd credential, Windows
protection, a Docker volume or secret, or the `SIGNALITH_MASTER_KEY` environment
variable), who can read the key file, and whether an older key or an unused copy is
still kept. On Windows it reads the file's access list; it never trusts file modes
there.

- Good: only Signalith's account can read the key, or Windows protects it.
- Needs attention: a group can read it, it belongs to another account, it is in an
  environment variable, or an older key or unused copy is still kept.
- At risk: every account on this computer can read the key.

**To fix:** see [The master key](encryption.md#the-master-key),
[Keeping the key elsewhere](encryption.md#keeping-the-key-elsewhere) and
[Changing the key](encryption.md#changing-the-key).

**How to check by hand:** `sudo signalith secrets status` says where the key is. On
Linux, `sudo ls -l /var/lib/signalith/keys` should show `-rw-------` and Signalith's
account. On Windows,
`icacls C:\ProgramData\Signalith\keys\master.key.dpapi`.

### Stored passwords and keys

**Looks at:** the passwords and keys in `signalith.yaml`, `settings.yaml`,
`directory.json` and `intel_feeds.yaml`: whether each is encrypted with the master key,
and who can read a file that holds one as plain text. Values that come from environment
variables aren't stored, so they aren't counted.

- Good: every stored password and key is encrypted.
- Needs attention: some are plain text; a password is written into an address, where it
  can't be encrypted; some are still encrypted with the previous master key; or some
  can't be decrypted.
- At risk: plain text values are in a file other accounts can read.

Signalith's HTTPS keys and the Docker setup's generated secrets are protected by file
permissions, not by the master key (see [File permissions](#file-permissions)).

**To fix:** `sudo signalith secrets encrypt` (see
[What Signalith encrypts](encryption.md#what-signalith-encrypts) and
[Commands](encryption.md#commands)).

**How to check by hand:** `sudo signalith secrets status` lists each value and how it is
stored, without showing it.

### Disk encryption

**Looks at:** the disks that hold Signalith's state folder, its lookups folder and its
config file. Each disk is reported once.

- On Linux, it reads `/proc/self/mountinfo` and `/sys` to find the disk under each
  folder, and looks for an encryption layer such as LUKS (dm-crypt), eCryptfs or
  gocryptfs. It needs no access to `/dev`. Self-encrypting drives don't show this way.
- On Windows, only administrators may ask whether BitLocker is on. Run
  `signalith security` in a PowerShell opened as Administrator: it asks Windows and saves
  the answer for the page. The page uses a saved answer for 30 days.
- It also notes a virtual machine (QEMU, KVM, VMware, Hyper-V, Xen, VirtualBox,
  Parallels and the big clouds), a network share, memory, ZFS and containers.

- Good: the disk is encrypted, or Signalith's files are kept in memory only.
- Needs attention: a physical disk with no encryption, as far as the system can tell;
  or BitLocker is off or suspended.
- Can't tell: a virtual disk (its host may encrypt it), a container, a network share,
  ZFS, or Windows without a saved answer.

**To fix:** encrypt the disk, or move Signalith's folders to an encrypted one; see
[Disk encryption](encryption.md#disk-encryption).

**How to check by hand:**

- Linux: `lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS`. A `crypt` line above the disk means
  it is encrypted.
- Windows, as Administrator: `manage-bde -status C:`, or
  `& "$env:ProgramFiles\Signalith\signalith.exe" security`, which also saves the answer
  for the page.
- Docker Desktop: check the drive of the computer it runs on, with
  `manage-bde -status C:` on Windows or `fdesetup status` on macOS.
- ZFS: `zfs get encryption <dataset>`.
- A virtual machine or cloud server: check the disk's settings in the provider's
  console, or ask whoever runs the host.

### Archived days

Shown when the archive folder holds archives, or a retention policy archives days.

**Looks at:** the archive folder (`retention.archive_dir`): how many days it holds and
their size, how many are plain files rather than encrypted, who can read it, and,
when some are plain, the disk under it, as for [Disk encryption](#disk-encryption).
Signalith encrypts archives unless `retention.encrypt_archives` is `false`; days
archived before it did stay plain (see [Encryption](retention.md#encryption)).

- Good: every archive is encrypted, or the plain ones are on an encrypted disk, and
  only Signalith can read the folder.
- Needs attention: other accounts can read the archives, or plain archives are on a
  disk that isn't encrypted.
- Can't tell: Signalith can't see the disk or share under plain archives.

**To fix:** keep the archive folder readable only by Signalith, and keep plain
archives on an encrypted disk or leave archive encryption on; see
[Archives](retention.md#archives). Copies of archives you move elsewhere are only as safe
as where you put them.

### Where OpenSearch keeps events

**Looks at:** when OpenSearch runs on this computer and Signalith isn't in a container,
it asks OpenSearch for its data folder (`path.data`), with Signalith's own account, and
checks the disk under it, as for [Disk encryption](#disk-encryption). A folder that
doesn't exist here (OpenSearch in a container of its own reports the container's
folder) isn't checked.

- Good: an encrypted disk, or a folder kept in memory only.
- Needs attention: a disk that isn't encrypted, as far as the system can tell.
- Can't tell: OpenSearch runs on another computer or in its own container; its folder
  isn't on this computer's disks as Signalith sees them; Signalith's account may not
  look inside a folder on the way (such as `/home` under the systemd unit); or OpenSearch
  didn't answer.

**How to check by hand:** on the computer OpenSearch runs on, find `path.data` in
`opensearch.yml` and check the disk that holds it, with the commands under
[Disk encryption](#disk-encryption). In the Docker quick start, events are in the
`opensearch-data` volume, on the disk of the computer Docker runs on.

### Who can read OpenSearch

**Looks at:** whether OpenSearch answers a search with no sign-in at all. Signalith
sends one request with no user name, password or client certificate, to count the
events in its own indices, and gives it 5 seconds. When OpenSearch is on this computer,
it also tries the same port on this computer's other addresses, to see whether
OpenSearch listens on the network. If OpenSearch keeps an audit log, it records this as
a refused request.

- Good: OpenSearch turns away anyone who doesn't sign in.
- Needs attention: anyone on this computer can read events, but OpenSearch doesn't
  listen on the network.
- At risk: anyone who can reach OpenSearch can read events without signing in.
- Can't tell: OpenSearch couldn't be reached just now. The **Health** page shows why.

**To fix:** turn on OpenSearch's security plugin with your own certificates, as in
[OpenSearch on Linux or Windows](opensearch-security.md#opensearch-on-linux-or-windows)
(or [Docker quick start](opensearch-security.md#docker-quick-start)).

**How to check by hand:** this should print `401`, not `200`:

```sh
curl -s -o /dev/null -w '%{http_code}\n' --cacert root-ca.pem 'https://localhost:9200/signalith-*/_count'
```

## In use

Whether secrets stay private while Signalith runs.

### Memory

**Looks at:** on Linux, whether the process may write a crash dump (its core limit and
whether it is dumpable), and whether swap could hold its memory. On Windows, whether
Windows is set to keep full memory dumps of crashing programs.

- Good: Signalith's memory can't be saved in a crash dump. A tip says when swap is on
  and not encrypted, and when a confidential VM would protect memory from the host too.
  `signalith security` tells whether the running service is dumpable from the owner of
  its `/proc/<pid>/status` (Linux gives it to root when the process is not dumpable);
  for a service running as root it can't tell, so it claims only the core limit.
- Needs attention: a crash dump could hold passwords.

**To fix:** restart Signalith with this version, which turns crash dumps off; under
systemd, keep `LimitCORE=0` in the unit. On Windows, leave `signalith.exe` out of the
**LocalDumps** setting. See [In use](encryption.md#in-use).

**How to check by hand:**

- Linux: `grep 'core file' /proc/$(systemctl show -p MainPID --value signalith)/limits`
  shows `0`, and `swapon --show` lists swap.
- Windows:
  `reg query "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps" /s`.

### Confidential virtual machine

Shown only when found, on Linux: AMD SEV-SNP (`/sys/class/misc/sev-guest`) or Intel TDX
(`/sys/class/misc/tdx_guest`, or `tdx_guest` in `/proc/cpuinfo`). Such a machine is built
to keep even its host from reading its memory. Some platforms hide these markers, so
not finding one proves nothing, and Signalith doesn't report it as a problem.

**How to check by hand:** your cloud provider's console says whether the VM is
confidential.

## Accounts and sign-in

Who can sign in, and how well passwords and tokens are kept.

### Built-in admin's password

**Looks at:** whether the built-in admin still has the public example password, the
first password the Docker setup made, a password set in the `SIGNALITH_ADMIN_PASSWORD`
environment variable, or one read from the file in `SIGNALITH_ADMIN_PASSWORD_FILE`; and
how strongly it is hashed.

- Good: it has a password of its own, or it is turned off (unless its password is the
  example one).
- Needs attention: the Docker setup's first password, which is kept as plain text in a
  Docker volume; a password in an environment variable, or in a file named by one; or
  an older, weaker hash.
- At risk: the example password `change-me-please`, which anyone can look up.

**To fix:** sign in as the built-in admin and choose **Change password** in the account
menu. On a server whose users are the cluster's (a server makes its own cluster the
first time it runs, so the Docker quick start's too) the new password is in use at once
on every server, and so is one set with `signalith passwd`, with no restart. A server
that keeps its own users takes `sudo signalith passwd` and a restart. See
[The built-in admin](users.md#the-built-in-admin).

### Everyday sign-in

**Looks at:** whether the built-in admin is turned off, when it last signed in, and
how many other people have admin accounts.

- Good: the built-in admin is turned off; or nobody has a local admin account of their
  own yet, so it can't be (with a tip to give yourself one, so the audit log shows who
  did what, and then turn it off).
- Needs attention: someone has a local admin account of their own, but the built-in
  admin is still on, a well-known name with full rights on every install; or it signed
  in during the last 7 days.

**To fix:** sign in with your own admin account and turn the built-in admin off on the
Users page. See [Turning the built-in admin off](users.md#turning-the-built-in-admin-off).

### Temporary passwords

Shown when there are local users.

**Looks at:** enabled local users who still have the temporary password they were given
more than 7 days ago.

**To fix:** remind them to sign in and choose a password, or disable their account until
they need it ([Managing local users](users.md#managing-local-users)).

### Short passwords

Shown when there are local users.

**Looks at:** enabled local users without two-step sign-in whose password was shorter
than 15 characters at their last sign-in (set before 0.4.3, when 8 were enough). A
sign-in on the page asks them to change it first; over HTTP Basic it keeps working.
Accounts with two-step sign-in are not counted: 8 characters are allowed as one of two
factors. Accounts that have not signed in since the upgrade cannot be told yet.

**To fix:** ask them to sign in and choose a longer password, or turn on two-step sign-in
for them; for a script that signs in with HTTP Basic, give its account a longer password
or use an API token ([Short passwords from before](users.md#short-passwords-from-before)).

### Directory sign-in

Shown while directory sign-in is on.

**Looks at:** the directory addresses (main and failover): `ldaps://`, or `ldap://` with
StartTLS, and whether Signalith checks the directory server's certificate.

- Good: passwords go to the directory encrypted, and its certificate is checked.
- At risk: `ldap://` without StartTLS, so passwords cross the network unencrypted; or
  certificate checks are off, so someone could pose as the directory and collect
  passwords.

**To fix:** use an `ldaps://` address or turn on StartTLS, give the directory's CA
certificate, and turn off **Skip certificate check**
([Set it up](users.md#set-it-up)).

**How to check by hand:**
`openssl s_client -connect dc1.corp.example.com:636 </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer`.

### Sign-in sessions

**Looks at:** **Sign out after** (`auth.session_timeout`, 1 hour by default): how
long a sign-in lasts without use, and **Sign in again after** (`auth.session_max_age`,
24 hours by default): how long any sign-in lasts. An open tab's own refreshes (the
Health card, dashboards and other timers) don't count as use, so a tab left unattended
still signs out. **Keep me signed in** is offered only when **Offer Keep me signed in**
(`auth.keep_signed_in`) is on, which it is not by default from 0.4.3. Someone who ticks
it isn't signed out for being idle, but is still signed out once **Sign in again after**
has passed. It doesn't apply to admins: their sessions always end after **Sign out
after** without use.

- Good: 1 hour or less idle, and 24 hours or less in all: the NIST SP 800-63B rev 4
  limits for AAL2.
- Needs attention: longer than either.

**To fix:** set **Sign out after** to 1h or less and **Sign in again after** to 24h or
less on the **Settings** page.

### Two-step sign-in

**Looks at:** **Require two-step sign-in** (`auth.mfa_required`; from the release after
0.4.2, `admins` unless set to `off`, also when left out of `signalith.yaml`):
whether people who sign in with a password must also use a passkey or a code from
an authenticator app (see [Two-step sign-in](users.md#two-step-sign-in)). Single sign-on
users get their second step from their identity provider; with single sign-on on, it
also looks at whether Signalith checks it there (**Check two-step sign-in**,
**Two-step sign-in context**).

- Good: `admins` or `everyone`.
- Needs attention: `off`, so an admin's password alone signs in.
- Needs attention: `admins` or `everyone` with single sign-on on but the provider's
  second factor not checked, so admins who use single sign-on cannot sign in as admins
  (see [Two-step sign-in at the provider](sso.md#two-step-sign-in-at-the-provider)).

**To fix:** set **Require two-step sign-in** to `admins` or `everyone` on the
**Settings** page. Set it up for your own account first (user menu, **Two-step
sign-in**), so you are not asked to in the middle of something. With single sign-on,
have the provider ask for a second factor, then turn its check on, on the **Single
sign-on** tab.

### Agent tokens

Shown when there are agent tokens: tokens made on **Add data** or with
`signalith tokens`, or shared tokens from signalith.yaml (`ingest.tokens`),
`SIGNALITH_INGEST_TOKEN` or `SIGNALITH_INGEST_TOKEN_FILE`. See
[Agent tokens](agent-tokens.md).

**Looks at:** whether a shared token (one every agent uses) is still accepted, when an
agent last sent with it, how long it is, and whether it is the public example token. A
shared token copied from any one agent works for all of them, and can't be turned off
for one agent alone.

- Good: no shared token is accepted; each agent group sends with its own token
  ("Each agent group sends with its own token (N active)."). A shared token you chose
  **Stop accepting** on counts as retired, even while it is still in the configuration.
- Good, with a tip: a shared token is accepted but no agent has ever sent with it, and
  either agent tokens exist or this is the Docker quick start, whose setup step makes one
  ("No agent sends with a shared token, though one is still accepted."). The tip says to
  choose **Stop accepting** on it.
- Needs attention:
  - a shared token is accepted and an agent sent with it in the last 7 days ("Some agents
    still send with a shared token, so a copy taken from any one of them works for all of
    them.");
  - a shared token is accepted though no agent has used it in the last 7 days;
  - a shared token is shorter than 24 characters;
  - a shared token is accepted and the tokens couldn't be read from OpenSearch, so how it
    was used isn't known.
- At risk: the example token `change-this-ingest-token`, which anyone can look up, is
  accepted. On a Docker quick start upgraded from an older version, whose agents all have
  it, Signalith accepts it from them over plain HTTP while **Agents on plain HTTP**
  accepts them, even when it isn't in `ingest.tokens`. Choose **Refuse them** once every
  agent has its configuration from **Add data**; that ends it for good.
- Can't tell: the agent tokens couldn't be read from OpenSearch (for example when
  `signalith security` runs while OpenSearch is down).

On the Docker quick start the check also says why the old example token is refused: the
install started new, it was upgraded and agents on plain HTTP were refused since a date,
or Signalith couldn't yet ask OpenSearch which it is. See
[The Docker quick start's old example token](https.md#the-docker-quick-starts-old-example-token).

**To fix:**

1. Open **Add data** and give each agent a configuration with its own token.
2. Under **Agent tokens**, choose **Stop accepting** on the shared token once its
   **Last used** is older than the last agent you updated.
3. That's all. You may also delete it from signalith.yaml (`ingest.tokens`) or
   `SIGNALITH_INGEST_TOKEN`; on the Docker quick start, leave `docker-compose.yml` as it
   is.

See [Replace a shared token](agent-tokens.md#replace-a-shared-token).

### API tokens

Shown when there are API tokens that are accepted: tokens made on **Settings > API
tokens** for the AI tools server or your own scripts. See
[API tokens](ai-tools.md#api-tokens).

**Looks at:** whether each accepted token expires. A token that never expires keeps
working until someone revokes it, even if it leaks or the tool it was made for is long
gone. Tokens made before Signalith had expiry never expire.

- Good: every accepted token expires ("Every API token expires (N active).").
- Needs attention: one or more tokens never expire; the check names them.

**To fix:**

1. On **Settings > API tokens**, make a new token for each tool the check names, one
   that expires (90 days unless you pick another time).
2. Put the new token in the tool's settings, then revoke the old one.

### Signalith's OpenSearch account

Shown when OpenSearch requires sign-in and has its security plugin.

**Looks at:** what OpenSearch says Signalith's account may do
(`/_plugins/_security/authinfo`), and whether Signalith signs in as `admin` with the demo
password `admin`. The password is compared in memory and never shown.

- Good: an account without admin rights.
- Needs attention: an account that can do anything in OpenSearch (`all_access`,
  `security_manager` or the `admin` backend role), or one with the `signalith_snapshots`
  role, which may delete snapshots, while scheduled snapshots are off (as an install
  from before 0.4.0 keeps it).
- At risk: `admin` with the password `admin`.
- Can't tell: OpenSearch couldn't be reached, or didn't say.

**To fix:** give Signalith its own account with the `signalith_server` role, ideally
signing in with a certificate
([Load the security settings](opensearch-security.md#3-load-the-security-settings)). To take
the snapshot role away, run `signalith opensearch snapshot-role off` (the Windows
installer and the Linux packages), `snapshot.sh unregister` (the Docker quick start) or
set `opensearch.snapshotRole: false` (the Helm chart)
([What OpenSearch needs](backup.md#what-opensearch-needs)).

**How to check by hand:**

```sh
curl -s --cacert root-ca.pem --cert signalith.pem --key signalith-key.pem 'https://localhost:9200/_plugins/_security/authinfo?pretty'
```

### OpenSearch's revocation list

Shown when `opensearch.crl_file` is set: the revocation list OpenSearch checks client
certificates against, which makes a removed server lose its OpenSearch access at once
(see [Ending a server's OpenSearch access at once](servers.md#ending-a-servers-opensearch-access-at-once)).

**Looks at:** whether the file is there, signed by the CA in `opensearch.ca_file`, and in
force.

- Good: it is, and OpenSearch hears of a revocation at once.
- Needs attention: it expires within 30 days, with OpenSearch's CA.
- At risk: it is missing, can't be read, isn't signed by OpenSearch's CA or has expired.
  OpenSearch refuses every certificate sign-in, Signalith's included, while the list it
  checks is in that state.

**To fix:** on the Docker quick start, run `docker compose -f
deploy/docker/docker-compose.yml up -d`, which makes it again. Otherwise, when the
cluster keeps OpenSearch's CA, Signalith writes it again within a minute; `signalith
cluster opensearch-ca crl -o crl.pem` writes a copy for OpenSearch's nodes.

**How to check by hand:**

```sh
openssl crl -in crl.pem -CAfile root-ca.pem -noout -nextupdate
```

### Who can change audit records

Shown when the cluster keeps its [audit records](audit.md) in OpenSearch: which
OpenSearch login this server adds them with. With the roles in `roles.yml`, Signalith's
own login (`signalith_server`) may read the audit indices, but not write, change or delete a
record, nor delete or change an audit index; records are added by a login of their own with
the `signalith_audit_writer` role (see
[A login of their own for the audit records](opensearch-security.md#a-login-of-their-own-for-the-audit-records)).

**Looks at:** what this server's heartbeat says of its OpenSearch sign-in: whether its
audit records go through an audit login (`opensearch.audit_cert_file`,
`opensearch.audit_username`, the certificate the cluster issued it,
`CN=signalith-audit-<name>`, or the one the setup made, `CN=signalith-audit`), and why it has
none yet.

- Good: they do. That login may add records but not change or delete them.
- Needs attention: it has none, so it writes them with Signalith's own login. With this
  version's `roles_mapping.yml`, OpenSearch refuses that and the records wait in the server's
  spool until it has one; with older roles, they are not append-only: whoever holds that
  login, or a bug that sends requests with it, can overwrite them. The
  [integrity check](audit.md#tamper-evidence) shows such changes, but doesn't prevent them.

**To fix:** run the setup again, which makes `CN=signalith-audit` next to Signalith's own
certificate (`docker compose ... up -d`, a Helm upgrade, or `signalith opensearch install`
as an administrator), or hand OpenSearch's CA to the cluster (`signalith cluster
opensearch-ca import`), and each server gets an audit certificate within a minute; if the
reason shown says OpenSearch doesn't give it the role yet, load the security settings again.
Without Signalith's certificates, make an OpenSearch user with only `signalith_audit_writer`
and give it to Signalith: a certificate in `opensearch.audit_cert_file` and
`opensearch.audit_key_file`, or a user name and password in `opensearch.audit_username` and
`opensearch.audit_password`.

**How to check by hand:** who the audit certificate signs in as, and with which roles
(only `signalith_audit_writer`):

```sh
curl -s --cacert opensearch-ca.pem --cert <state>/opensearch/audit.pem --key <state>/opensearch/audit-key.pem 'https://localhost:9200/_plugins/_security/authinfo?pretty'
```

### Who hears of audit tampering

Shown on the server that sends notifications: where the **Audit records lost or settings
tampered with** [audit alert](notifications.md#audit-alerts) goes. It goes out when audit
records are lost, OpenSearch keeps refusing them (a write block on the audit index among
the causes), the hourly integrity check finds records changed or removed or cannot run, or
settings are changed in OpenSearch outside Signalith. It is on by default and always shows
on the **Health** page.

**Looks at:** whether the alert is on, and the channels it goes to.

- Good: it goes to at least one channel.
- Needs attention: it shows only on the Health page, so nobody hears of it while no one
  is looking.
- At risk: an admin turned it off.

**To fix:** on the **Notifications** page, add a channel your security team watches and
pick it for the alert under **Audit alerts**.

## This server

How Signalith runs on this computer.

### Account Signalith runs as

**Looks at:** the account of the Signalith process: root or not on Linux and in
containers, and on Windows whether it is Local System, an administrator, or its own
service account.

- Good: its own account (`signalith` under systemd, `NT SERVICE\Signalith` on Windows),
  or an unprivileged account in a container.
- Needs attention: root, Local System or an administrator, so a flaw in Signalith could
  reach the whole computer.
- Can't tell: on Windows, the service runs as an account Windows couldn't say is an
  administrator or not, such as a domain account while the domain can't be reached.

**To fix:** on Linux, install the systemd unit from [Linux](getting-started.md#linux); on
Windows, run `install.ps1` from this version again ([Windows](getting-started.md#windows)). In
Docker, remove a `user:` line that overrides the image's account.

**How to check by hand:**

- Linux: `ps -o user= -p $(systemctl show -p MainPID --value signalith)`.
- Windows: `sc.exe qc Signalith` shows `SERVICE_START_NAME`.
- Docker: `docker compose -f deploy/docker/docker-compose.yml exec signalith id`.

### Service protections

Shown on Linux. On Windows, [Account Signalith runs as](#account-signalith-runs-as)
covers the service.

**Looks at:** the protections the systemd unit in `deploy/systemd` sets up, as the
process sees them: no new privileges, a system-call filter, no extra capabilities, a
read-only system, hidden processes, a private `/dev` and private new files. In a
container: no new privileges, no capabilities, a read-only system and no core dumps. In a
Kubernetes pod, the same except core dumps, which a pod's spec can't turn off.

- Good: all of them are in place. Linux before 5.8 can't hide processes, so there it
  isn't counted as missing.
- Needs attention: some are missing, or Signalith doesn't run as a systemd service.

**To fix:** install the current unit and restart, as in [Linux](getting-started.md#linux). If
you changed the unit on purpose, compare it with `systemctl cat signalith`. In Docker,
keep `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]` and
`ulimits: core: 0` in `docker-compose.yml`. In Kubernetes, keep the Helm chart's
`securityContext` (see [Kubernetes](kubernetes.md#security)).

**How to check by hand:** `systemd-analyze security signalith`.

### File permissions

**Looks at:** who may read or change Signalith's keys (the HTTPS keys in `tls/`, the
sign-in key `signin.key`, a key file for OpenSearch, and the files named by
`SIGNALITH_*_FILE` variables), its private
files (`users.json`, `directory.json`, `settings.yaml`, `intel_feeds.yaml`, the admin
password hash), its folders, and `signalith.yaml` with its folder. The master key is
left to [Master key](#master-key). On Windows it reads each file's access list; on Linux
and macOS, the owner and mode.

- Good: only Signalith's account (and administrators) can change them, and only they
  can read the keys and private files. For `signalith.yaml` and the folders, it looks
  only at who can change them. Whether others can read plain passwords in
  `signalith.yaml` is part of [Stored passwords and keys](#stored-passwords-and-keys).
- Needs attention: a group or other accounts can read private files, or a group can
  change a folder; or the state folder is on a network share, so keys cross the network
  each time they are read.
- At risk: every account can read a key, or change the config or a folder.

**To fix:** the check gives the exact commands for each file. On Linux,
`sudo chmod -R go-rwx /var/lib/signalith` covers the state folder. On Windows, running
`install.ps1` from this version again resets access in `C:\ProgramData\Signalith`. Keep
the state folder on a local disk ([Identity](servers.md#identity)).

**How to check by hand:**

- Linux: `sudo ls -la /var/lib/signalith /var/lib/signalith/tls /etc/signalith`.
- Windows: `icacls C:\ProgramData\Signalith /t`.

### Package repository

Shown on Linux servers that install Signalith from its rpm repository
(`/etc/yum.repos.d/signalith.repo` or `/etc/zypp/repos.d/signalith.repo`).

**Looks at:** the newest copy of the repository's `repomd.xml` that dnf, yum or zypper
kept in `/var/cache`, and the build time it carries under the repository's signature.
signalith.io rebuilds the repository every week. dnf, yum and zypper accept any
`repomd.xml` with a good signature, however old: unlike apt, which refuses Signalith's
apt repository 14 days after it was built (`Valid-Until`), they have no way to refuse
an old copy. So someone who controls what this computer downloads could serve an old
signed copy and keep it from seeing new releases. This check can't stop that; it shows
it.

- Good: the copy was built in the last 14 days.
- Needs attention: it was built more than 14 days ago. Either the package manager hasn't
  fetched it lately (dnf's own timer does, every few hours, with the 6-hour
  `metadata_expire` of `signalith.repo`), or something serves an old copy.
- Can't tell: the repository is set up but its data hasn't been fetched yet.

**To fix:** `sudo dnf makecache --repo signalith` (SUSE: `sudo zypper refresh signalith`),
then re-check. If it is still old while the server reaches signalith.io, compare with
`https://signalith.io/rpm/repodata/repomd.xml` fetched from another network (its
`<revision>` is the build time in seconds), and the version in it with the latest
release.

**How to check by hand:** `grep -h revision /var/cache/dnf/signalith-*/repodata/repomd.xml`
and `date -d @<revision>`.

## Standard or strict certificate authority

With Signalith's own certificate, computers that trust its certificate authority accept
any certificate it makes. **Certificate authority reaches** (`server.tls.ca_scope`)
chooses how far that goes. Neither choice lets it vouch for other public websites: of
public names, only this server's own, each exactly.

- **Standard**, the default, can also vouch for private network names and addresses,
  such as `intranet.corp` or `192.168.1.5`. A new address for this server works right
  away.
- **Strict** can vouch only for this server's own names and addresses. A stolen key
  then lets someone pose only as this server's website, but a new name or address later means a
  new certificate authority, which every browser and agent must trust again.

Strict suits a server whose name and address won't change, especially when many
computers trust it. Both are **Good** on the page. The setting only applies to a
certificate authority made from now on; see
[How far the certificate authority reaches](https.md#how-far-the-certificate-authority-reaches)
and [Switching to a new certificate authority](https.md#switching-to-a-new-certificate-authority).

## Always on

The report also lists protections that can't be turned off, as they apply to this
server:

- With HTTPS on, passwords, API sign-ins and sessions are refused over plain HTTP, and
  the sign-in cookie is sent over HTTPS only.
- With HTTPS on, browsers that reach Signalith by name are told to use HTTPS only
  (HSTS).
- The web UI and API, the agent port and syslog over TLS accept TLS 1.2 or newer. From
  the release after 0.4.2, TLS 1.2 is offered only with forward secret, authenticated
  encryption (ECDHE with AES-GCM or ChaCha20-Poly1305), not the older CBC and SHA-1
  suites.
- Every page has a strict Content Security Policy and can't be shown inside another
  site.
- Guessing passwords is slowed: after 10 wrong tries for one account from one address in
  15 minutes, sign-in pauses for 15 minutes. The API is limited the same way.
- Sign-ins end after 1 hour without use (`auth.session_timeout`) and 24 hours in all
  (`auth.session_max_age`, 30 days at most) by default. **Keep me signed in**, which
  skips the idle limit for users who are not admins, is off unless an admin turns on
  `auth.keep_signed_in` (from 0.4.3; it was on by default before). An admin's sign-in
  always ends after `auth.session_timeout` without use.
- New passwords need at least 15 characters (from 0.4.3; 8 before), as NIST SP
  800-63B-4 asks for a password that is the only way an account signs in. A local user
  whose older, shorter password is that only way must change it at their next sign-in
  on the page ([Short passwords from before](users.md#short-passwords-from-before)).
- From the release after 0.4.2, temporary passwords from an admin stop working after 24 hours by
  default (`auth.temp_password_max_age`).
- Passwords are stored only as bcrypt hashes.
- Logs, pages and the API never show stored passwords or keys.
- With HTTPS on, agents set up from **Add data** check the server's certificate before
  sending.
- Sign-ins, sign-outs and every change to users and settings go to the audit log.

## Other protections

These are built in too, and are not part of the report:

- **Connections**: clients get 10 seconds to send request headers and a minute to send a
  request body (after their token or sign-in is checked, agent batches get 2 minutes, more
  while they keep arriving, and signed-in uploads 10 minutes); idle kept-alive connections
  close after 2 minutes, and headers are limited to 64 KB. Open connections are capped
  (`server.max_connections`), and one client may hold a tenth of them; a client is one IPv4
  address or one IPv6 /64 network, since an IPv6 host can pick any address in its /64. Over
  HTTPS (HTTP/2) each request in progress counts too, at most 32 per connection, so one
  connection cannot carry hundreds. Agent batches are also limited (see
  [Ingest limits](sending-data.md#ingest-limits)).
- **Browser cache**: API replies are never stored in the browser cache, and signing out
  clears this site's cache and the last query; display preferences such as the theme stay.
- **Disguised text**: invisible and text-reordering Unicode characters in event data are
  shown as a marked `⟨U+202E⟩`. U+202E, for example, would otherwise make `invoice`,
  U+202E, `fdp.exe` look like `invoiceexe.pdf`. The stored events are unchanged; finding
  titles, which copy values from events and become the titles of new cases, are stored with
  the marker. Entity values in chat, mail and webhook alerts and the text of a case report
  show the marker too; the report's signed data keeps the characters, written as `\u202e`.
- **Logs**: values in log lines are cut to a sensible length, and the Windows service log
  (`C:\ProgramData\Signalith\signalith.log`) rotates at 10 MB, keeping 5 old files. The Docker
  quick start caps container logs the same way; under systemd, journald limits the log.

## Not checked here

Signalith can't see these, so it says so once rather than showing **Can't tell** for
them every time:

- **Firewalls**: which computers can reach Signalith's ports (9000 for the web page and
  7779 for agents by default, and the syslog ports) and OpenSearch's (9200 by default). Check the firewall of this computer
  and of the network.
- **Backups**, and whether the master key is kept apart from them (see
  [Backing up the key](encryption.md#backing-up-the-key)).
- **Updates** for Signalith, OpenSearch and the operating system. Signalith doesn't
  contact the internet to check.
- **The computers agents run on**.
- **Copies of events outside Signalith**, such as exports, moved archives and OpenSearch
  snapshots.

## The signalith security command

```sh
sudo signalith security            # Linux
sudo signalith security -json      # the same report as JSON
```

```powershell
& "$env:ProgramFiles\Signalith\signalith.exe" security    # Windows, as Administrator
```

```sh
docker compose -f deploy/docker/docker-compose.yml exec signalith signalith security
```

It runs the same checks as the page, from the files and processes on this computer, and
prints the report as plain text: a summary, **Fix first** with the commands for this
kind of install, then every check by group. Docs links are printed in full.

- On Linux it uses the folders, files and master key the service is given in its systemd
  unit, like `validate`, `settings` and `secrets` do, and looks at the running service's
  process. In Docker it looks at the container's first process. When it finds no
  running service for the config file (it is stopped, or was started another way), the
  checks of the process say so. The Security page checks them either way.
- On Windows, run as Administrator, it also asks whether BitLocker is on and saves the
  answer for the page. It says so on standard error, so the report itself stays the
  same.
- It can't see what only the running server sees: agents and devices that sent in the
  last day, sign-ins over plain HTTP, and computers that refused a new certificate. The
  checks that need those say so, rather than claiming "none". The page has them.
- Without root or Administrator, it may not be able to read the config file. It then
  stops and says to run it with `sudo` or as Administrator. A folder or file it can't read
  makes that check **Can't tell**.
- `-json` prints the same JSON as `GET /api/security`, without what only the running
  server sees (`others`, `seen_names` and `refusals`). Notes go to standard error, so the
  output stays JSON.

Exit codes, for scripts and monitoring:

| Code | Meaning |
| --- | --- |
| `0` | Nothing is at risk. |
| `2` | Something is at risk. |
| `1` | The command couldn't run, for example the config file couldn't be read. |

**Needs attention** and **Can't tell** never change the exit code.

## API

Both routes are for admins only.

- `GET /api/security` returns the last report as JSON. It never waits for a new run,
  unless there is no report yet. `?recheck=1` runs the checks again first (at most once
  every 10 seconds). `?format=text` returns the plain text report, and `&download=1`
  saves it as a file.
- `POST /api/security/ca` takes the steps of a change of certificate authority:
  `{"action": "prepare"}` (with `"scope": "standard"` or `"strict"` to change
  `server.tls.ca_scope` too), `switch`, `rollback`, `discard` or `prune`. It returns the
  new report. See
  [Switching to a new certificate authority](https.md#switching-to-a-new-certificate-authority).

The report has `checked_at`, `server`, `summary` (counts by state), `fix_first` (check
ids), `groups`, `checks`, `always_on`, `not_checked`, and, with Signalith's own
certificate, `ca`. Each check has its `id`, `group`, `title`, `state` (`risk`,
`attention`, `unknown` or `good`), `line`, `details`, and a `fix` or `tip` with steps,
a setting, a page, commands and a docs link.
