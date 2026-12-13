# Server settings

Admins change how the server runs on the **Settings** page (its **Server** tab): the public address,
the web address and certificate, the OpenSearch connection, search limits, syslog,
the detection scheduler, the AI assistant and more, without editing
`signalith.yaml` on the server. Each setting says where its value comes from, and
whether it applies at once or after a restart, which the page does for you.

**Settings**, under the gear at the foot of the menu strip, opens this page. Tabs along its top
lead to the other pages that set Signalith up: **Users** (with directory
sign-in), **Notifications**, **Data retention**, **Security**, **Servers**,
**Scanners** (which server scans which network; see
[Scanning each network zone from inside it](vulnerabilities.md#scanning-each-network-zone-from-inside-it)),
**Network sensors** (each sensor's health, what to fix, and the rule tuning they fetch; see
[Settings > Network sensors](network-sensor.md#settings-network-sensors)) and **Health**. Agent tokens are on **Add data**, threat intel feeds on **Threat
intel**; the Settings page links to them too.

Only admins see the page (**Settings** on the menu strip, or press Ctrl+K and
type "settings" in the **All pages** box). Viewers and analysts do not see it, and its API
answers them `403`.

When several servers share one OpenSearch, the page changes the settings of all of
them, and of any one of them, from any server: see
[Settings on several servers](#settings-on-several-servers).

## Using the page

The page has one card per section (General, Web server, HTTPS, OpenSearch,
Search, Syslog, Detections, AI assistant, Threat intel, Vulnerability scans) and **About this server**. On a
wide screen a list of the sections stays on the left; on a phone the sections
are a row of buttons under the top bar that scrolls sideways.

Each setting has its name and what it does. A setting with no note comes from
`signalith.yaml` or the built-in default (an empty box shows what empty means,
such as "When empty: 12h"); the page says so once, at the top. A note shows only
when it tells you something:

- **Changed here by ann, 2h ago**, with **Reset** to take it off the page.
- A lock and **Set by SIGNALITH_…** when an environment variable sets it. The box
  cannot be changed; change the variable where Signalith's environment is set.
- **Set aside**, when a restart could not use a change (see below), with why,
  **Try it again** and **Remove**.

Changes wait until you save them. A bar at the bottom says how many are not
saved yet, with **Discard** and **Save changes**; leaving the page or closing the
tab with unsaved changes asks first. When something cannot be saved, nothing is
saved: each setting with a problem says what is wrong, and the cursor moves to
the first one.

Changes that are hard to undo ask before they are saved, and say what will happen:
a new listen address, OpenSearch address or index prefix, turning HTTPS on or off,
skipping OpenSearch's certificate check, turning the detection scheduler off, and
allowing threat intel feeds from this computer. The server checks the changes
first, so you are only asked about changes that can be saved. When the listen
port or HTTPS changes and the public address still names the old one, the same
question offers to change the public address too, since agents send to its host. A
listen address on `127.0.0.1` chosen from another computer says plainly that you
could not open the page again from there.

The public address may be left empty: it is then worked out from the listen
address, and the page shows what it works out to. When it is set and does not
match how Signalith answers (`http://` while it serves HTTPS, or another port),
the page warns and offers the matching address with one click. That is right
only behind a proxy or a port forward.

**Agent address**, in the **Web server** card, is where agents send events
(`server.agent_listen`, 7779 by default): Fluent Bit, the OpenTelemetry Collector,
osquery and network sensors. It is a port of its own, apart from the web page, with the
same certificate; **off** sends agents to the web port, as before 0.3. Add data gives
agents the public address's host on this port. A change applies after a restart, and
agents that send to the old port stop until you set them up again from **Add data**.
See [The agent port](sending-data.md#the-agent-port).

**Proxies and gateways**, in the **Web server** card, lists addresses that stand for
many people, such as a NAT gateway or Docker Desktop's port forwarding. Such an
address is not held to one computer's share of connections, and wrong passwords
from it count against each account instead of pausing sign-ins from the whole
address. For a reverse proxy that sets `X-Forwarded-For` itself, list it under
**Trusted reverse proxies** in the **HTTPS** card instead and choose **Client address
header**, so each person is counted by their own address. See
[failed sign-in limits](users.md#signing-in). Applies after a restart.

**PROXY protocol from load balancers**, in the **Web server** card and again in the
**Syslog** card, reads the header a load balancer that passes connections through
writes before each one, so Signalith sees each client's own address. Only the
**Trusted reverse proxies** may send it. Both apply after a restart; see
[Load balancers](load-balancers.md).

A new install takes syslog over TLS only (**TLS address**, `0.0.0.0:6514`). Plain
syslog is two settings in the **Syslog** card (UDP and TCP address, such as
`0.0.0.0:514`), then a restart. It is unencrypted and can be forged, so it is off
until you set them; **Turn on plain syslog** on the **Add data** page's Syslog option
sets both in one click (see [Turning on plain syslog](sending-data.md#turning-on-plain-syslog)).

**Replicas**, in the **OpenSearch** card, is how many extra copies of each day's
events OpenSearch keeps on its other nodes, so losing one node loses no events. It
is `auto` unless you change it: one copy on another node once OpenSearch has more
than one node, and none while it has just one (where a copy would have nowhere to
go). Enter a number instead to choose yourself, such as `0` for no copies. A change
applies to each data model's next index after a restart: the next day's, or, for a
data model stored by month, the next month's; indices already created keep the
copies they have. Findings, investigations and threat intel follow the setting too,
from when they are first stored; if they were stored by an older version with no
copy, they get the setting when a server starts running the background jobs.
Copies someone set on them by hand in OpenSearch are kept.

**Shards**, in the same card, is how many primary shards each new day's events get,
per data model. It is automatic unless you change it: one per OpenSearch data node, up
to 8, so every node writes and merges a share of each day instead of one node doing a
whole day's merges. On one node that is one shard. Enter a number to fix it, up to 64;
Signalith never uses more than the number of OpenSearch data nodes. That limit is there
because OpenSearch refuses new indices once a node holds 1,000 shards
(`cluster.max_shards_per_node`), and each day adds an index per data model, so too many
shards would stop new events at the start of a day. For the same reason, automatic
gives one shard per data model while OpenSearch already holds more than half the
shards it allows, and logs a warning saying so. A change applies to each data model's
next index after a restart (with automatic, a data node added also counts within a few
minutes): the next day's, or, for a data model stored by month, the next month's.
Indices already created keep the shards they have, and a day restored from an
archive gets the current setting. Findings, investigations and threat intel always
have one shard; they are small.

**How many shards a day uses.** A data model's events go to one index a day, or, for
a quiet one, one a month (see **Store quiet data models by month** below). Each index
holds its primary shards times one plus its replicas, and stays until retention
deletes it. Stored by day, a data model kept 90 days holds 91 indices (today and the 90
before it); stored by month, it holds 4 or 5. For example, one OpenSearch node receiving
Windows and Sysmon events writes about 12 data models: by day that would be
12 x 91 = 1,092 shards, more than the 1,000 one node allows, so about 12 weeks after
install OpenSearch would refuse the day's new indices. By month it is about 60. The
limit counts every open index, Signalith's own and OpenSearch's system indices too.
See [Sizing and scaling out](scaling.md) for the numbers on more nodes and servers.

**Store quiet data models by month** (`opensearch.monthly_indices`), in the same card,
is on by default from 0.4.3. A data model whose retention policy keeps it more than 30 days (or
forever), with no size cap and no move to cold storage within 30 days, keeps a whole
month of events in one index, `<prefix>-<datamodel>-YYYY.MM`, such as
`signalith-network_resolution-2026.11`. That month's index takes events until it holds
the rollover size per primary shard (40 GB unless set), or has many field names
(1,600, about 550 more than Signalith's own); the rest of that month is then stored by
day as before (an event sent again after that is stored again in its day's index, as
with rollover parts). So a busy data model stays daily, and a quiet one uses about 30
times fewer shards. Searches, detections, summaries, retention, cold storage and the archive
read both kinds. A month is deleted, compacted or moved to cold storage once its last
day is old enough, so it can stay up to a month longer than its days would one by one;
turn the setting off, or give the category a size cap, where days must go exactly on
time. Policies of 30 days or fewer always store by day: 31 days of every data model
fit on one node. The setting applies after a restart, from the next month for data
models already written this month. On servers that share an OpenSearch it starts once
every server runs a version that reads monthly indices (cluster level 14, shown on the
**Servers** page).

When an upgrade brings a newer index template, the server that installs it also adds
the fields the template maps to this month's indices, so a data model stored by month
gets them at once rather than next month. A field such an index already maps another
way (a keyword from events sent before the template typed it) keeps that mapping until
the next month's index, and the server logs which fields; shards and replicas of an
index already created do not change.

Signalith warns before that happens: the OpenSearch card on the Servers page shows
the shards in use against the limit, and warns when OpenSearch holds 80% of the
shards it allows, or will hold that many once each data model written today has
been kept for as many days as its retention policy says. Each server's log warns
too when 80% is in use. If OpenSearch still refuses a new index for this reason,
the server logs a warning naming `cluster.max_shards_per_node`, and answers
senders that the events could not be stored for now, so agents, Fluent Bit and HEC
senders send them again once there is room (syslog cannot be asked to send again).

To make room, keep **Store quiet data models by month** on, keep fewer days on the
[Data retention](retention.md) page (the categories you need least first), send fewer
data models, add an OpenSearch data node (the limit is per data node), or raise the
limit. `cluster.max_shards_per_node`
is a soft limit meant to stop runaway index creation, and the indices of quiet data
models are small; raise it on nodes with enough memory, as each shard costs some heap.
Raise it in OpenSearch's Dev Tools or with curl:

```
PUT _cluster/settings
{ "persistent": { "cluster.max_shards_per_node": 3000 } }
```

**Rollover size**, in the same card, keeps shards from growing without bound on a busy
day. Once a day's index of one data model holds 40 GB per primary shard (or the size
you enter, from 10 to 200 GB), that day's events continue in a new index with `-2`
after the day, as in `signalith-network-2026.10.17-2`, then `-3`, and so on. Shards
of 30 to 50 GB are what OpenSearch recommends for logs: a much larger shard merges
ever larger files while it is written, which slows storing events with the CPUs
mostly idle, and takes hours to move or recover. Searches, summaries, retention,
cold storage and the archive treat every part as that day; each part is its own
index on the Data retention page. Each server checks the size of the days being
written every minute. An event sent again after its day rolled over is stored again
in the new part rather than counted as a duplicate.

## HTTPS

The **HTTPS** card has how Signalith keeps the web page, the API, agents and syslog
over TLS private (see [HTTPS](https.md)):

- **HTTPS**: Automatic (Signalith's own certificate, the default), your own certificate
  files, or Off, only behind a reverse proxy that serves HTTPS.
- **Extra certificate names**: other names or addresses people and agents use, for the
  automatic certificate.
- **Certificate authority reaches**: standard (this server and private network names,
  the default) or strict (only this server's own names and addresses), for a
  certificate authority Signalith makes. Saving it changes nothing for browsers or
  agents. It is used when you make a new certificate authority on the Security page,
  which then helps you switch to it (see
  [How far the certificate authority reaches](https.md#how-far-the-certificate-authority-reaches)).
- **Certificate file** and **Key file**: used only with your own certificate files. The
  page checks that they load before saving.
- **Agents on plain HTTP**: whether agents set up for `http://` may still send while you
  update them from **Add data**. Applies at once. On a Docker quick start upgraded from an
  older version, choosing **Refuse them** also ends the old example token
  `change-this-ingest-token` for good.
- **Trusted reverse proxies**: the proxies whose `X-Forwarded-Proto` header is believed.
  Applies at once. With this empty, a `signalith.yaml` from before HTTPS was the default
  believes a proxy on this computer or a private network, and the field says so; listing
  one ends that. A list that leaves out the proxy you opened the page through is
  refused, since with HTTPS on that proxy would stop working at once: add it, or make
  the change from a browser that reaches Signalith without the proxy.
- **Client address header**: the header the trusted proxies set to each person's
  address, `X-Forwarded-For` or `Forwarded`. The sign-in limits and the log then use
  that address instead of the proxy's (see [failed sign-in limits](users.md#signing-in)).
  Choose one only if the proxy sets the header itself; for nginx that takes
  `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` (see
  [Behind a reverse proxy](https.md#behind-a-reverse-proxy)). With **None**, everyone
  reaching Signalith through a trusted proxy counts as one shared address. Applies at once.

The rules are those of `signalith.yaml`: your own files need both files, and the files
are refused with the other modes; an `http://` public address is read as `https://`
while HTTPS is on, and the page offers the `https://` one. Certificate files saved on
the page by a version without the **HTTPS** setting, which was then how HTTPS was turned
on, mean your own certificate files, as they do in a `signalith.yaml` without
`server.tls.mode`. A restart keeps the same
certificate authority, so browsers and agents that trust it go on doing so; a public
address saved on the page joins the certificate at once. **In use now**, under the
settings, shows the mode in use, the names the certificate covers and the CA's
fingerprint, with a link to download the CA.

## Where changes are kept

Changes made on the page are written to `settings.yaml` in the lookups folder
(`/var/lib/signalith/lookups/settings.yaml` on Linux,
`C:\ProgramData\Signalith\lookups\settings.yaml` on Windows, the `lookups` volume in
Docker), never to `signalith.yaml`, which is often read-only. Set
`SIGNALITH_SETTINGS_FILE` to keep it somewhere else.

The file holds only the settings changed on the page, each with who changed it and
when, when a restart last checked it (`checked_at`), and for a change a restart set
aside, why (`refused`). Signalith rewrites it whole on every save, through a
temporary file and a rename, readable only by its own account: mode 0600, even
when the file it replaces allowed more (on Windows, only SYSTEM, Administrators,
the service account and the account that saved it). A link put in its place is
replaced by the new file, and the file it pointed to is left as it was, with
whatever it held; `signalith secrets` and the server's log say so. The
OpenSearch password and the AI model's API key saved on the page are kept in it
encrypted with Signalith's master key (`enc:v1:...`, see
[Encryption](encryption.md)); one kept as plain text, as earlier versions did,
still works and is encrypted when the server next starts. When `signalith settings
reset` runs as root, the new file keeps the owner the old one had (or takes its
folder's), so the service can still read it.

```yaml
settings:
  opensearch.index_prefix:
    value: siem2
    changed_by: ann
    changed_at: 2026-10-12T18:52:32Z
    checked_at: 2026-10-12T18:53:02Z
  server.listen:
    value: 0.0.0.0:443
    changed_by: ann
    changed_at: 2026-10-12T18:55:10Z
    refused: "Signalith cannot listen on 0.0.0.0:443 (bind: permission denied). Signalith kept running with the previous settings. Choose another address or port."
    refused_at: 2026-10-12T18:55:12Z
  opensearch.password:
    secret: enc:v1:9096cd23:zNhdzHvpeSnrdiqQHGOGMRlih2VUzUrwcOjWVF3w4lW1dAVcs-fPcn_nBiPB6wM
    sent_to: https://opensearch.corp.example:9200
    changed_by: ann
    changed_at: 2026-10-12T18:52:32Z
```

## Which value wins

1. An **environment variable**, such as `SIGNALITH_LISTEN` or
   `SIGNALITH_OPENSEARCH_PASSWORD`. The page shows these settings locked, with the
   variable's name: change them where Signalith's environment is set (for example
   `docker-compose.yml` or the service's settings), then restart it.
2. The **Settings page**.
3. **`signalith.yaml`** (every setting is in [Configuration file](configuration.md#all-settings)).
4. The **built-in default**.

Every setting on the page shows which of these its value comes from, and
**Reset** takes it off the page, so `signalith.yaml` or the default applies again.

On servers that share their settings, the settings of all servers follow other rules:
see [Which value wins on several servers](#which-value-wins-on-several-servers).

## Applying changes

Settings marked **applies at once** take effect when you save: the public address,
the sign-out time, the oldest event time, the default time range and events per search, the quiet data
source time, the most findings per run, the AI assistant, and the NVD API key and feed addresses for vulnerability scans. A new public address
waits for the restart when the listen address or the certificate also changes, so
agents set up meanwhile are not sent to an address nothing answers yet.

The others are saved and wait for a restart. A banner at the top of the page
names what is waiting (**What changes** lists the value in use and the saved
one) and has a **Restart now** button. While Signalith restarts, the banner
shows its progress; the page reloads when Signalith is back, or moves to the new
address when the web address or HTTPS changed, and you stay signed in (unless
HTTPS was turned on or off: browsers keep sign-ins over `http://` and `https://`
apart, so you sign in again there). If the new settings cannot work, the banner
says why, with a link to the setting to change, and **Try again** is no longer
the main button until something changes. Signalith restarts
itself inside the same process: it stops its components (web handlers, OpenSearch
client, syslog receiver, detection scheduler, feed downloader and the rest) and
builds them again from the saved settings. This works the same under Docker,
systemd, a Windows service or a terminal. People stay signed in, and requests that
arrive during the few milliseconds of the switch wait for it. The server keeps its
identity, and, when it runs the background jobs, keeps running them: they finish
their current step and start again with the new settings. If the restart turns
**Run detections on schedule** off, or moves to another OpenSearch, it hands them to
another server that shares the OpenSearch, if there is one.

### Protection against locking yourself out

The page makes it hard to lock yourself out, though not impossible: a firewall
or a proxy between you and Signalith can still make a working address
unreachable. Keep shell access to the server for the steps below.

Before anything stops, a restart checks that the new settings can work:

- data retention is not deleting, archiving or restoring days right now;
- the files and folders Signalith reads can be read (users, directory sign-in,
  detections, dashboards);
- the certificate and key files load;
- OpenSearch answers with the new connection settings (within 10 seconds);
- the new web address and syslog addresses can be listened on.

If one of these fails, nothing changes: Signalith keeps running with the settings
in use, and the page says what failed. A change that caused it is **set aside**:
it stays in the settings file, marked with why, but is not used, not even when
Signalith next starts, until you **Try it again**, change it or **Remove** it.
Changes that cannot be used without it are set aside with it, such as the
certificate files saved with **HTTPS** set to your own files, so the rest still
work at the next start. The
other changes can then be applied with **Restart now**. If the new
components then fail to start anyway, Signalith goes back to the previous
settings, sets the changes aside, and says so. If even the previous settings
cannot start, the web page stays up to say so, and Signalith tries again every
30 seconds.

When the web address or HTTPS changes, the page moves to the new address, and
Signalith waits up to 2 minutes for an admin to open a page there. Behind a
trusted reverse proxy, turning HTTPS on or off leaves the proxy's address as it
is, so the page stays there, and its next request confirms the change. If nobody
does (the new address cannot be reached from your computer, or a firewall blocks
it), Signalith goes back to the previous address by itself and sets the change
aside. For a move to another port, the old address keeps answering until then.
A listen address on `127.0.0.1` saved from another computer asks once more
before the restart, and is then kept, since only the server can reach it.

Settings saved on the page never keep Signalith from starting. If the settings
file cannot be read, or Signalith cannot start with the settings in it (for
example, the saved web address is taken) but can with `signalith.yaml` alone, it
starts with `signalith.yaml` alone, logs why, and shows it at the top of the
Settings page, on the setting to blame, and in `signalith validate`. An
OpenSearch connection saved on the page but not checked by a restart yet is
checked when Signalith starts: if OpenSearch answers with the settings in
`signalith.yaml` but not with the page's, those are set aside.

### If you are locked out anyway

On the server, with the file the service uses. On Linux, the service's unit
points the lookups folder at `/var/lib/signalith`. `signalith settings` and
`signalith validate` read the folders the service is given from its unit
(`systemctl show signalith`, as `signalith secrets` does) when it runs with the
same config file, and say so, so they find its file by themselves:

```
sudo signalith settings list  -c /etc/signalith/signalith.yaml
sudo signalith settings reset -c /etc/signalith/signalith.yaml server.listen
sudo signalith settings reset -c /etc/signalith/signalith.yaml   # every change
sudo systemctl restart signalith
```

Where the unit cannot be read (no systemd, or another config file), give the
file with `-file`, which always wins:

```
sudo signalith settings reset -c /etc/signalith/signalith.yaml -file /var/lib/signalith/lookups/settings.yaml server.listen
```

`list` shows what was changed on the page, by whom and when, and what was set
aside. Passwords and keys are never printed. When there is no settings file
where the command looks, it says so and names the service's file if it finds
one; it never claims to have reset anything. A file that cannot be read is kept
as `settings.yaml.broken` when `reset` starts a new one. `signalith validate`
takes `-file` too.

On Windows (PowerShell as administrator):

```
signalith settings reset server.listen
Restart-Service Signalith
```

In Docker, see below.

## Docker

In the quick start (`deploy/docker/docker-compose.yml`), `signalith.yaml` is
mounted read-only, and the page keeps its changes in the `signalith-data` volume.

- The page's file is `/var/lib/signalith/lookups/settings.yaml`, in the
  `signalith-data` volume with Signalith's own certificate authority (`tls`) and
  master key (`keys`), so changes survive updates and `docker compose down`.
- Only settings set in the compose file's `environment:` are locked on the page.
  In the quick start that is the public address, once you uncomment
  `SIGNALITH_PUBLIC_URL`, and the OpenSearch password or the AI model's API key if
  you add a `SIGNALITH_..._FILE` variable for one (the admin password and ingest
  token it reads from files are not page settings). Change them in
  `docker-compose.yml`, then `docker compose -f deploy/docker/docker-compose.yml up -d`.
- The listen address, the OpenSearch connection and the other settings come from
  the read-only `deploy/docker/signalith.yaml`, so they can be changed on the page,
  and the page's value wins. Change the OpenSearch settings only if you run
  OpenSearch somewhere else: the quick start's own OpenSearch is set up for the
  client certificate in `signalith.yaml`.
- A port Signalith listens on inside the container only reaches it when the
  compose file publishes it under `ports:`. The quick start publishes 9000 (web),
  7779 (agents), 514 to the container's 5514 (plain syslog over UDP and TCP, which listens
  only once it is turned on) and 6514 (syslog over TLS). If you change the listen port, the agent address or a syslog address on the
  page, add the port to `ports:` too (and for syslog set **Port devices send to** to the port on
  the host). The page reminds you on those settings when it runs in a container.
- To undo a change from the command line:

```
docker compose -f deploy/docker/docker-compose.yml exec signalith signalith settings list
docker compose -f deploy/docker/docker-compose.yml exec signalith signalith settings reset server.listen
docker compose -f deploy/docker/docker-compose.yml restart signalith
```

## Passwords and API keys

The OpenSearch password and the AI assistant's and the NVD's API keys are never shown or sent back
to the browser; the page only says whether one is set.

- One saved on the page shows as **Saved encrypted, hidden**, and one from
  `signalith.yaml` as **Saved, hidden**. **Replace** opens a box to type a new one
  (**Keep saved** closes it again), and **Remove** removes it when you save.
- One saved on the page that cannot be decrypted (the master key it was saved with
  is not there) is not used: its field says so, with what to do. Enter it again,
  or restore that master key. When OpenSearch refuses Signalith without it, a
  restart says why and sets none of the page's settings aside.
- A password is only ever sent to the address it was entered for (its scheme, host
  and port). To point Signalith at another OpenSearch or AI provider, enter the
  password or key again, or clear it; the page refuses to save otherwise. A password
  from `signalith.yaml` or the environment is likewise only sent to the address set
  there.
- An address with a user name and password in it (`http://user:pass@host`) or a
  key in its query is refused on the page: put them in their own fields. One that
  comes from `signalith.yaml` is shown, logged and exported without it.

**Test connection** checks OpenSearch with the values on the form, saved or not,
and says plainly what is wrong: nothing answers, wrong password, a certificate that
is not trusted, HTTP on an HTTPS port, or not an OpenSearch at all. It also says when
the problem is OpenSearch itself, so that no setting here would fix it: its security
settings aren't loaded, it is too busy, or it took the request but didn't answer in time.
[When this server can't use OpenSearch](servers.md#when-this-server-cant-use-opensearch)
says what to do about each. **Test** for the
AI assistant asks the model one fixed question ("failed logins in the last 24
hours") and shows the query it wrote, or says what is wrong, such as an unknown
model, a refused key, or a model too slow for **Answer time limit** (a local model on a
CPU without a GPU may need `15m` or more). A result is marked out of date as soon as one
of the settings it used changes.

The AI assistant's **Address** lists the usual addresses for the provider chosen:
the provider's own service, and for **Local model or OpenAI-compatible** also Ollama, LM Studio and
vLLM on this computer (in Docker, on the computer running Docker) and other
compatible services. **Other** takes any address. **Model** lists the models the
provider offers: with an API key saved (or for a model server that needs none), the
list is read from the provider through this server, so the key never reaches the
browser; otherwise it shows the models Signalith knows of. **Other** takes any
model's ID. A model written by its name, such as "Opus 5.5", is sent as its ID,
`claude-opus-5-5`, and the page offers to save the ID.

## Exporting settings

**Download settings as YAML**, in **About this server**, downloads the page's
settings in the format of `signalith.yaml`, for a second server or a backup.
Passwords and keys are left out, and settings that belong to this server only (its
addresses and certificate files) are marked. A public address worked out from the
listen address is left empty, so the other server works out its own.

**About this server** also shows the version, platform and how long Signalith has
been running, where its files and folders are, and **Reset all**, which takes every
change off the page.

## Not on this page

| Setting | Where instead |
| --- | --- |
| `retention.days` | The data retention page. |
| `auth.admin_user`, `auth.admin_password_hash` | `signalith.yaml` and `signalith passwd` only: the built-in admin is the break-glass account, so no page can lock everyone out. On servers that share their settings, `signalith cluster apply` renames it (see [apply](cluster-cli.md#apply)). |
| `auth.ldap` | The Users page sets up directory sign-in. |
| `auth.oidc`, `auth.saml`, `auth.scim` | The **Single sign-on** tab of Settings; see [Single sign-on](sso.md). They are saved like the settings on this page (`PUT /api/settings`) and shared by every server the same way. |
| `metrics` | The **Metrics** tab of Settings, for the Prometheus scrape endpoint; see [Metrics (Prometheus)](metrics.md). Saved like the settings on this page (`PUT /api/settings`), and changing them asks for your password or code again. |
| `auth.users_file`, `intel.feeds_file`, `notify.file`, `ticketing.file`, `playbooks.file`, `detections.dir`, `dashboards.dir`, `lookups.dir` | `signalith.yaml`: pages save into these files and folders, and the lookups folder holds the Settings page's own file. The page shows where they are. |
| `ingest.tokens` | Shared agent tokens from older setups and the Docker quick start: `signalith.yaml` (`ingest.tokens`) or `SIGNALITH_INGEST_TOKEN` (`SIGNALITH_INGEST_TOKEN_FILE` in Docker). New agents get their own token on **Add data**, under **Agent tokens**, where shared tokens can also be retired; see [Agent tokens](agent-tokens.md). The page shows how many tokens are active and how many shared tokens are still accepted. |
| `intel.feeds` | The Threat intel page. |
| `demo.enabled`, `demo.admin_networks` | `signalith.yaml`, or `SIGNALITH_DEMO` and `SIGNALITH_DEMO_ADMIN_NETWORKS`, only: demo mode turns off password sign-in, event intake and everything that reaches other systems, so no page may turn it off. See [Public demo](demo.md). |

## Settings on several servers

Servers that share one OpenSearch (see [Servers](servers.md)) share their settings
too, once every server runs this version (see
[When the settings become shared](#when-the-settings-become-shared)). The Settings page
of any server then changes them for every server, and the own settings of any one
server. One server on its own, not part of a cluster, works exactly as described
above.

### The three groups

The page shows a server's settings in three groups, and each setting carries a
badge with its group:

- **All servers**: one value on every server. The public address, the sign-out
  time, the oldest event time, extra certificate names, agents on plain HTTP,
  trusted reverse proxies and the client address header, replicas and shards, the search
  defaults and quiet data source time, the syslog senders allowed and the port
  devices send to, the most findings per run, making up missed runs and the
  detection content address, the AI assistant, threat intel from this computer,
  the vulnerability scan settings, the cluster's name and the OpenSearch address new
  servers are given. How often retention runs and the shared agent tokens of older
  setups (`ingest.tokens`) are shared too, though they are not on the page.
- **This server: siem-b**: the server's own settings, such as its listen address,
  HTTPS mode, certificate files, syslog addresses, whether it updates its detection
  content, what removing a file from its detection and dashboard folders does
  (`detections.sync`) and **May run background jobs** (`cluster.leader_eligible`, the new name
  of `detections.scheduler`). They can be changed for any server on any server's
  page.
- **This server's connection and folders**: what the server needs to reach
  OpenSearch (its address, sign-in and certificates, the index prefix). They stay in
  that server's `settings.yaml` and are changed only on its own page, also while
  OpenSearch cannot be reached.

**Settings of**, at the top of the page, picks the server to show; it is hidden while
there is only one. Another server's page shows its own settings as it saved and runs
them, and links to its own page for its connection and folders.

Each shared setting says where its value came from: **Changed by ann on siem-a**, or
**Applied from the environment on siem-b, 12 Oct** for one that came from a server's
files (below). **Reset** takes a shared setting back to its default on every server.

### Saving

A change applies to every server; a change of another server's own settings is
checked there first: that server checks it against its own files, environment and
certificate files, and answers within 5 seconds. When it is offline, or does not
answer in time, the change is saved after the page's own checks, and the page says
so: that server checks it when it starts, and keeps its previous value if it cannot
use it.

Each setting is saved with the version the page read. When someone else changed the
same setting in the meantime, nothing is saved, and the page says who changed it, on
which server and when, with **Reload**; your changes stay on the page. Changes of
other settings by someone else never get in the way.

While the shared settings cannot be changed (OpenSearch refuses writes, or this
server cannot read them and runs on its saved copy), the page says so, and only this
server's connection and folder settings can be changed.

### Applying changes on every server

A change that applies at once reaches every server within a few seconds: the sign-out
time, the public address, the search defaults, the most findings per run, the AI
assistant, the vulnerability scan settings, trusted reverse proxies, the oldest event
time, how often retention runs, the shared agent tokens and **Address for other
servers**. The others wait for each server's restart, and the setting says where it is
in use yet: "Applied on siem-a; waiting for a restart on siem-b".

When servers other than this one wait for a restart, a banner names them and what
waits, with **Restart these servers one at a time**. Each server restarts once the one
before it serves again, so the others keep answering behind a load balancer; this
server goes last. Each one checks the new settings first, as a restart of one server
does, and keeps its current settings when they cannot work: then the servers after
it are not restarted, and the banner says why. **Restart now**, in this server's own
banner, still restarts this server alone.

A restart that moves another server's web page (a new listen address or HTTPS mode)
is confirmed by the server that asked for it, which opens the new address; without
that within 2 minutes, the server goes back to its previous address. Until servers
share one certificate authority, that check does not check the new address's
certificate: the proof is a random token only the moving server knows.

### When a server cannot use a shared value

A shared value that one server cannot use (for example extra certificate names its
certificate cannot be made for) never stops the others. That server keeps its
previous value, records why, and reports it: the setting shows a red line
("siem-b couldn't use the shared value, so it keeps its own") with **Try again**, the
other servers' pages name it at the top, and the Servers page lists it. It keeps its
own value until the shared value changes or someone clicks **Try again**.

A server that cannot start with its saved settings starts without its own settings
saved on a page, or, if that is not enough, with `signalith.yaml` alone, and says so
at the top of its Settings page.

### Which value wins on several servers

| Group | Which value wins |
| --- | --- |
| All servers | The shared value, then the default. A value in a server's `signalith.yaml` or environment is **applied when it changes**: when you change `SIGNALITH_PUBLIC_URL` on siem-b and restart it, the new value becomes the shared one, and the audit log says "applied from the environment on siem-b". An unchanged value never undoes a change made on the page since, and taking a setting out of the file changes nothing. |
| This server | Its environment, then the page, then its `signalith.yaml`, then the default, as on one server. A setting set by the environment is locked. |
| Connection and folders | Its environment, then its `settings.yaml`, then its `signalith.yaml`, then the default, as on one server. |

`auth.admin_user` is shared too, but only `signalith cluster apply` changes it (see
[signalith cluster apply](cluster-cli.md#apply)): a changed name in one server's
`signalith.yaml` is listed on the Servers page, never applied, so a forgotten edit on
one server cannot rename the break-glass account everywhere. A value in a server's
files that differs from the shared one without having changed is listed on the
Servers page too (**Differs**).

### When the settings become shared

A new cluster shares its settings from the start. Servers set up by hand before this
version start sharing them once every server seen in the last 24 hours runs it: the
server that founded the cluster brings in its settings (or, when it has been gone for
7 days, the server that runs the background jobs, and the Servers page says so), then
every server restarts by itself, and brings in its own:

- The shared settings are those of the server that brought them in: its page,
  `signalith.yaml` and environment.
- Each server's own settings saved on its page move to the shared settings, as that
  server's.
- A setting for all servers that one server's page had with another value is listed on
  the Servers page, in that server's panel, for 7 days ("siem-b's Settings page had Sign
  out after = 8h; the shared value is 12h"). Change the shared value if siem-b's was
  the right one.
- Each server's `settings.yaml` then keeps only its connection and folder settings; the
  file as it was is kept next to it as `settings.yaml.imported-YYYYMMDD`.

Until then, each server keeps its own settings and the page says which servers still
run an older version. Once the settings are shared, an older version refuses to start
against the cluster: upgrade it.

What you will notice once the settings are shared:

- A setting for all servers set by an environment variable is no longer locked: a
  change on the page wins until the variable's value changes.
- `settings.yaml` keeps only the connection and folder settings.
- **Run detections on schedule** shows as **May run background jobs**
  (`cluster.leader_eligible`); `detections.scheduler` still works in `signalith.yaml`.
- Every server uses the same public address on Add data: the shared one.
- The shared agent tokens of every server (`ingest.tokens`, `SIGNALITH_INGEST_TOKEN`
  and `SIGNALITH_INGEST_TOKEN_FILE`) are accepted by every server, so agents keep
  sending through a load balancer. A changed token file replaces that server's token;
  an unchanged one never brings back a token retired on Add data. **Add data** names
  the server whose files brought each one. Deleting a token's line from
  `signalith.yaml`, or unsetting its variable, no longer stops it being accepted: the
  servers keep it until it is retired on **Add data** (**Stop accepting**), which every
  server follows within seconds.

### Exporting and configuration as code

On servers that share their settings, **Download settings as YAML** has the settings
for all servers as one file in the shape of `signalith.yaml`, which
`signalith cluster apply -f` takes as it is, then each server's own settings as
comments marked "this server only", so pasting the file never turns on a second
server's background jobs. Passwords and keys are left out. `signalith cluster export
-settings` writes the same file (see [signalith cluster](cluster-cli.md#apply)).

### When a server is locked out

`signalith settings reset <setting>` on a member takes a setting for all servers back
to its default for every server (within a few seconds), or one of this server's own
off the page (restart it to apply). Without a setting it resets only this server's own
settings and its `settings.yaml`, never the shared ones. It needs OpenSearch; when
OpenSearch cannot be reached, it changes `settings.yaml` only, and
`signalith settings reset -local <setting>` sets settings aside on this server alone:

```
sudo signalith settings reset -local -c /etc/signalith/signalith.yaml server.listen
sudo systemctl restart signalith
```

The server then starts without them (they are kept in `cluster/setaside.json` in its
state folder), and once OpenSearch takes writes again it records them as refused on
this server, where its Settings page shows them with **Try again**, and deletes the
file. `-local` is only for a member of a cluster; on one server, `settings reset`
already works without OpenSearch.

## Audit log

Every save, test and restart is logged with `audit=true`, who did it and from which
address. Values of settings are logged; passwords and keys never are (they show as
`(changed)` or `(none)`).

| Message | Fields |
| --- | --- |
| `settings saved` | `by`, `client`, `changes` (`key=value` pairs), `reset`, `cleared`, `retried`, `reset_all`, `applied_now`, `after_restart`, `file`, `backup` |
| `settings tested` | `by`, `client`, `what` (`opensearch` or `assistant`), the address, `ok` |
| `restart requested` | `by`, `client`, `pending`, `local_only` |
| `restarted with the saved settings` | `by`, `client`, `settings`, `took_ms` |
| `restart failed` | `by`, `client`, `settings`, `rolled_back`, `set_aside`, `reason` |
| `new web address confirmed` | `by`, `client`, `host` |
| `went back to the previous web address` | `settings`, `reason` |
| `settings saved` on servers that share their settings | also `scope` (`cluster`, `server` or `bootstrap`) and `server` |
| `restart of servers requested` | `by`, `client`, `servers`, `sequential`, `request` |
| `<setting> applied from the environment on siem-b` (or `from signalith.yaml`) | the setting, the server |

Addresses are logged without any password in them.

```
level=INFO msg="settings saved" audit=true by=ann client=10.0.0.12 changes="opensearch.index_prefix=siem2 opensearch.password=(changed) search.max_events=5000" applied_now=search.max_events after_restart=opensearch.password,opensearch.index_prefix
level=ERROR msg="restart failed" audit=true by=ann client=10.0.0.12 settings=server.listen rolled_back=false reason="Signalith cannot listen on 0.0.0.0:443 (bind: permission denied). Signalith kept running with the previous settings. Choose another address or port."
```

## API

Every route is for admins. Requests from a browser that change something must come
from the Signalith page itself.

| Route | What it does |
| --- | --- |
| `GET /api/settings` | Every setting by section, with its value, source, whether it is locked, applies at once or after a restart, and is waiting for one; what is waiting; the last restart; paths and version |
| `PUT /api/settings` | Saves changes: `{"values": {key: value}, "clear": [keys], "reset": [keys], "retry": [keys], "reset_all": false}`. With `"check_only": true` it saves nothing and answers `{"ok": true, "changed": [...], "confirm": [...]}`: what to ask before saving |
| `POST /api/settings/test/opensearch` | Tests OpenSearch with `{"values": {...}}` over the saved settings; one test at a time (`429` `busy` otherwise) |
| `POST /api/settings/test/assistant` | Tests the AI assistant the same way |
| `POST /api/settings/assistant/models` | Lists the AI models the provider in `{"values": {...}}` offers: `{"models": [{"id", "name"}], "live": true}` when read from the provider, or the models Signalith knows of with `live` false and a `message` saying why |
| `POST /api/settings/restart` | Restarts with the saved settings; answers 202 at once. `409` with `code` `restarting`, `awaiting` (a move waits for confirmation), `settings_invalid`, or `local_only` (send `{"local_only": true}` to go ahead) |
| `POST /api/settings/restart/confirm` | From the new address after a move: confirms it (`GET /api/me` by an admin does too) |
| `GET /api/settings/export` | `{"yaml": "...", "filename": "signalith-settings.yaml"}`; `?download=1` downloads the file. On servers that share their settings, `?server=` limits the commented part to one server |
| `POST /api/cluster/restart` | On servers that share their settings: `{"servers": [names or node ids], "sequential": true}` restarts them one at a time; answers 202 with `{"request_id": "..."}`, which `GET /api/requests/{id}` follows (each server's part under `status` and `result`). `409` for an offline server |

On servers that share their settings, `GET /api/settings?server=<name or node id>`
shows another server, and each field also has `scope`, `version` (what `if_version`
names), and, as they apply, `applied_from`, `kept` (a shared value the server shown
could not use, with why) and `servers` (for a shared setting that waits for a restart:
`applied`, `waiting` or `refused` by server name). The view has `servers` (each one's
`restart_needed`, `refused`, `restart` and `offline`), `etag`, `writable` and
`migrated`. `PUT /api/settings` takes `server` and `if_version` (`{key: version}`, as
read): a setting changed since is refused with `412` and `code` `stale`, with
`changed_by`, `changed_on` and `changed_at`; `503` while the shared settings cannot be
changed (connection and folder settings still can). A save answers `notes` when
another server could not check the change first.

One setting in `GET /api/settings`:

```json
{"key": "opensearch.password", "label": "Password", "type": "secret",
 "help": "Only sent to the address it was entered for.",
 "value": null, "set": true, "sent_to": "https://opensearch.corp.example:9200",
 "source": {"kind": "page", "by": "ann", "at": "2026-10-12T18:57:24Z"},
 "env": "SIGNALITH_OPENSEARCH_PASSWORD", "locked": false,
 "apply": "restart", "dangerous": false, "pending": true,
 "reset_to": {"value": null, "set": false, "source": "default"}}
```

A save with problems saves nothing and answers 400 with each problem by setting:

```json
{"error": "Nothing was saved. Fix the settings marked below.",
 "fields": {"server.listen": "Must be host:port, for example 0.0.0.0:9000",
            "server.tls_cert": "Enter the full path of your certificate file."},
 "problems": []}
```

A restart answers at once, then `GET /api/settings` shows how it went under
`restart.last`:

```json
{"restarting": true, "pending": ["server.listen"], "listen_changed": true,
 "new_listen": "0.0.0.0:9443", "go_to": "https://siem.corp.example:9443/"}
```

```json
{"available": true, "in_progress": false, "needed": true,
 "last": {"at": "2026-10-12T18:54:45Z", "by": "ann", "ok": false, "keys": ["opensearch.url"],
          "error": "OpenSearch did not answer with the new settings: Nothing answered at 10.0.0.9:9200. Check that OpenSearch is running, and the address and port. Signalith kept running with the previous settings.",
          "took_ms": 1}}
```

While the components are being switched, a request that waits more than 30 seconds
is answered `503` with `{"code": "restarting"}` and `Retry-After: 5`.
