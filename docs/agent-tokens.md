# Agent tokens

Agents (Fluent Bit, the OpenTelemetry Collector and osquery) prove who they are with an
agent token, sent as `Authorization: Bearer <token>`. Each agent, or each group of agents
that do the same job, gets its own token. You can see which token every event came with,
and you can revoke one group without touching the others.

Tokens are listed on the **Add data** page, under **Agent tokens**. Admins can create,
rename and revoke them there or with `signalith tokens`. Analysts can list their names
through the API; nobody can see a token again after it is created.

## How tokens work

- **Shape.** A token is `sgl_` followed by 52 lowercase letters and digits (`a` to `z`,
  `2` to `7`), 56 characters in all, for example `sgl_7f2kq…`. The 52 characters hold 32
  random bytes. The `sgl_` prefix lets secret scanners (GitHub secret scanning, gitleaks,
  trufflehog and the like) find a token that leaked into a file or a chat. The pattern to
  give them is:

  ```
  \bsgl_[a-z2-7]{52}\b
  ```

- **Shown once.** Signalith shows a new token only when it creates it. It keeps the
  SHA-256 hash of the token, a 12-character ID (the start of that hash) and the last 4
  characters (shown as `sgl_…x7q2`, so you can match a configuration file to a row).
  A plain SHA-256 is enough here: a token holds 256 random bits, so nobody can work it
  out from its hash. Lost a token? Create a new one and revoke the old one.
- **Shared by every server.** Tokens are kept in OpenSearch, in the `<prefix>_runtime`
  index (`signalith_runtime` by default) that the [servers](servers.md) of one Signalith
  share, so a token made on one server works on all of them. Only hashes are stored there.
- **Revocation takes seconds.** Each server keeps the list in memory and checks
  OpenSearch every 2 seconds for a change. A revoked token is refused at once on the
  server where you revoked it, and within a few seconds on the others. No restart is
  needed.
- **When OpenSearch is down.** Servers keep using the list they already have. Nothing
  can be revoked or created until OpenSearch is back, and no events can be stored either,
  so the list being a little old changes nothing. A server that starts while OpenSearch
  is down can't read the list yet: agents with an `sgl_` token are asked to try again
  later (`503`, `Retry-After: 30`). Fluent Bit and the Collector keep their events and
  send them again. Agents with a shared token are asked the same, since you may have
  chosen **Stop accepting** on it: a token you turned away is never let back in.
- **Shared token IDs.** A shared token (see [below](#replace-a-shared-token)) is often
  one a person typed, so its ID is not made from a plain hash of it, which anyone who can
  search events could use to test guesses. It is an HMAC-SHA256 of the token under a
  random key kept in the `<prefix>_runtime` index, made the first time a server with a
  shared token reads the tokens.
- **Not a password.** An agent token can't be used to sign in to the web UI or the API,
  and a user's password or session can't be used to send events.

## Create a token

**On the Add data page (the usual way).** Pick the source (Linux, Windows,
OpenTelemetry or osquery) and type a name under **Token for these agents**, such as
`Linux web servers`. The name is recorded on every event those agents send. The setup
shows where the token goes. When you choose **Copy** or **Download** for the
configuration, or copy a command that holds the token, Signalith creates the token, puts
it in the configuration and the steps, and shows **Created token "Linux web servers"**.
Copy or download the configuration before you leave the page: the token is not shown
again. Copying again reuses the same token; changing the name or the source makes a new
one on the next copy.

Already have a token for these agents? Choose **Use a token I already have** and paste it.

**Without a configuration.** Under **Agent tokens**, choose **New token**, type a name and
choose **Create token**. Copy the token from the next screen into the agent's
configuration. When you choose **Done**, it is gone from the page.

**From the command line:** `sudo signalith tokens create "Linux web servers"`
(see [Commands](#commands)).

Names are 1 to 64 letters, digits, spaces or `. _ - ( ) / : # @`, and no two active tokens
can have the same name (capitals don't count). There can be up to 1,000 active tokens.

### Token purposes

A token made on **Add data** is made for the agent on screen, its purpose: `linux`,
`windows`, `sensor` (a [network sensor](network-sensor.md)) and `agent` (the
[Signalith Agent](signalith-agent.md)) for Fluent Bit, `otel` for an OpenTelemetry
Collector, `osquery` for osquery. From the release after 0.4.6, a token made for the [Vigil](vulnerabilities.md#results-from-vigil)
vulnerability scanner has purpose `vigil`. A token is taken only where its agent sends, so a token
copied from one kind of agent can't send as another:

| Route | Takes |
|---|---|
| `POST /api/ingest` (Fluent Bit) | `linux`, `windows`, `sensor`, `agent` |
| `POST /api/otlp/v1/logs` (OpenTelemetry) | `otel` |
| [Splunk HEC](hec.md) | `otel`, `vigil` |

A token made with no purpose (**New token** under **Agent tokens**, or
`signalith tokens create` without `-purpose`) and a shared token are taken on every
route. Anything else is refused with `403` and `purpose_mismatch`, logged, and named on
the **Health** page; senders drop what is refused this way. If an agent was set up with a
token made for another kind of agent, get its configuration again from **Add data**, or
give it a token with no purpose.

## Revoke a token

On **Add data**, under **Agent tokens**, open the token's **⋯** menu and choose
**Revoke**, or run `sudo signalith tokens revoke <id or name>`.

- Agents that send with it are refused within a few seconds on every server, with
  `401` and `this agent token was revoked; give the agent a new configuration from the
  Add data page`. The **Health** page names them.
- osquery hosts enrolled with it are removed (see [osquery hosts](#osquery-hosts)).
- Events already stored stay, and keep the token's name.
- It can't be undone. To bring those agents back, give them a new configuration from
  **Add data**.

Revoked tokens stay in the list under **Show revoked**, so old events still explain
themselves. **Rename** in the same menu changes the name on new events only; events
already stored keep the old name.

## What each event records

Signalith adds four fields to every event agents send:

| Field | Holds |
|---|---|
| `signalith_intake` | How it came in: `agent` (Fluent Bit, `POST /api/ingest`), `otlp` (OpenTelemetry), `osquery`, `syslog`, `scanner` (Signalith's own vulnerability scans) or `signalith` (what Signalith notices itself, such as a [network sensor gone silent](network-sensor.md#settings-network-sensors)) |
| `signalith_token` | The token's name when the event arrived, such as `Linux web servers` (never the token itself). A shared token shows as `Shared token 3f9c0a`. An event sent with a [computer's own key](#computer-keys) names that computer too: `Linux web servers @ web-01`. See [Host names a sender can't prove](#host-names-a-sender-cant-prove) |
| `signalith_token_id` | The token's 12-character ID, which stays the same when the token is renamed |
| `signalith_sender` | The address that sent it, without the port. Behind a [trusted proxy](https.md), the real client's address |

Syslog has no token, so syslog events record only `signalith_intake` and
`signalith_sender`.

For example, to see which agents sent with a token in the last day:

```
signalith_token="Linux web servers" | stats count by signalith_sender, host
```

### Host names a sender can't prove

An event's `host` is what the sender wrote, on every route: a token taken from one
computer could send events in another's name. Where Signalith can tell, it marks such
events by ending `signalith_token` with ` (host mismatch)`:

- an event sent with a computer's own key whose `host` is another computer
  (`Linux web servers @ web-01 (host mismatch)`); `web-01` and `web-01.corp.example`
  count as the same computer, unless the other name has a key of its own;
- an event sent with a token, not a key, whose `host` is a computer that has a key of its
  own (`Linux web servers (host mismatch)`), by its full name or its short name
  (`dc01` for `dc01.corp.example`);
- an event whose `host` holds a control or invisible character, such as a zero-width
  space, which makes a name look like another's.

Names are compared in lower case, without a trailing dot or a port (`dc01.corp.example.`
and `web-01:22` count as `dc01.corp.example` and `web-01`). Besides `host`, the check
reads `dvc` and `Computer`, and `dest` and `dest_host` on events with no `host`.
Addresses in these fields are not compared.

The events are stored as sent. A forwarder that sends other computers' events (a Windows
Event Collector, say) marks them too, so to find events in a computer's name that it didn't
send itself:

```
signalith_token="*(host mismatch)" | stats count by signalith_token, host, signalith_sender
```

From 0.4.3, the built-in detection `sender-host-mismatch` (low) raises a finding for them, at most
once a day for each token and sending address. For a forwarder that is meant to send
other computers' events, add an exception for its token.

Search by `signalith_token_id` to find all of a line's events, its computers' included.

**Names a sender can't set.** These fields are Signalith's own. Whatever a sender puts
in an event, Signalith drops (and counts in `dropped_fields`, with a warning in the
server log). The event itself is kept:

- `@timestamp`, `datamodel`, `device_time` and `dropped_fields`;
- `signalith`, and every name that starts with `signalith_` or `signalith.`;
- any name whose part before the first `.` is one of those, such as `datamodel.x`.

Capitals don't count (`Signalith_Sample` is dropped too). This covers OpenTelemetry
attributes named `signalith.*` and `signalith_sample`, which marks
[sample data](sample-data.md).

## Replace a shared token

Before per-agent tokens, every agent used the same token, from `ingest.tokens` in
signalith.yaml or from `SIGNALITH_INGEST_TOKEN` or `SIGNALITH_INGEST_TOKEN_FILE`. The
Docker quick start makes one too (`ingest-token`, made by its setup step). These **shared
tokens** still work, so nothing breaks when you update. They are shown under **Agent
tokens** as **Shared tokens**, with a warning: a copy taken from any one agent works for
all of them, and you can't turn one agent away without turning all of them away. The
[Security page](security.md#agent-tokens) flags them too.

To replace a shared token:

1. Open **Add data** and, for each group of agents, copy or download a new configuration.
   Each group gets its own token. Put the configuration on the agents and restart them.
2. Under **Agent tokens**, watch the shared token's **Last used**. It covers every server.
   Once it is older than the last agent you updated, nothing uses it any more.
3. Choose **Stop accepting** on the shared token. Every server refuses it within a few
   seconds, with no restart. Fluent Bit and the Collector drop the batches refused this
   way, so update the agents first. Changed your mind? **Accept again** undoes it.
That's all. A token that is no longer accepted can't be used, and the Security page
counts it as retired. It stays listed as **No longer accepted**.

- **Docker quick start:** stop here. Leave `docker-compose.yml` as it is, so `git pull`
  keeps updating it cleanly. On a new install no agent has the shared token, so you can
  choose **Stop accepting** on it straight away.
- **signalith.yaml (optional):** to tidy up, delete its line under `ingest.tokens`, then
  restart Signalith.
- **Environment (optional):** remove `SIGNALITH_INGEST_TOKEN` (or `_FILE`) from the
  service's environment and restart it.

Once servers that share one OpenSearch share their settings (see
[Settings](settings.md)), every server accepts the shared tokens of every server, and
**Add data** names the server whose `signalith.yaml` or environment brought each one.
Removing a token from a file or the environment then no longer stops it being
accepted: **Stop accepting** on **Add data** is the only way to retire it, and every
server follows it within seconds.

The example token `change-this-ingest-token` from older Docker quick starts is handled
on its own; see
[The Docker quick start's old example token](https.md#the-docker-quick-starts-old-example-token).

## Commands

Run these on a Signalith server, as the user that can read signalith.yaml (usually with
`sudo`). They use the OpenSearch in the configuration, so they work from any server of a
cluster. Add `-c <file>` for another configuration file. In Docker, run them in the container:
`docker compose -f deploy/docker/docker-compose.yml exec signalith signalith tokens list`.

```sh
signalith tokens list                      # active tokens and shared tokens; -all adds revoked ones, -json for scripts
signalith tokens create "Linux web servers"            # prints the token once, on its own line
signalith tokens create -purpose windows "Domain controllers"
signalith tokens rename 3f9c0a1b2c4d "Web servers (Leeds)"
signalith tokens revoke 3f9c0a1b2c4d       # or the exact name; asks first, -yes skips the question
signalith tokens legacy refuse a1b2c3d4e5f6   # stop accepting a shared token
signalith tokens legacy accept a1b2c3d4e5f6   # accept it again
signalith tokens hosts list                # computers with keys of their own (see Computer keys)
signalith tokens hosts revoke web-01       # refuse one computer's key; the name stays taken
signalith tokens hosts release web-01      # free the name for a computer installed again
```

`create` prints only the token on standard output, so `TOKEN=$(signalith tokens create
"Build agents")` works; what it did goes to standard error. Changes made here are logged
as audit lines (`audit=true`, `by=cli:<your user>`), as the same changes on the page are.

`signalith secrets set ingest.tokens` still adds a shared token, for setups that need one
fixed token in the configuration. New agents should get their own token instead.

### API

| Route | Role | Does |
|---|---|---|
| `GET /api/agent-tokens` | Analyst | Lists tokens and shared tokens: name, status, created, last used, events in the last hour. Never a token |
| `POST /api/agent-tokens` | Admin | `{"name": "Linux servers", "purpose": "linux"}` creates a token. `purpose` is `linux`, `windows`, `otel`, `osquery`, `sensor` (a network sensor), `agent` (the Signalith Agent, [Signalith Agent](signalith-agent.md)), `vigil` (the [Vigil](vulnerabilities.md#results-from-vigil) scanner) or empty. The `201` answer is the only one that holds the token, in `secret` |
| `PATCH /api/agent-tokens/{id}` | Admin | `{"name": "New name"}` renames it |
| `POST /api/agent-tokens/{id}/revoke` | Admin | Revokes it; answers `hosts_removed`, the osquery hosts removed with it |
| `POST /api/agent-tokens/legacy/{id}/refuse` | Admin | Stops accepting a shared token |
| `POST /api/agent-tokens/legacy/{id}/accept` | Admin | Accepts it again |
| `GET /api/agent-hosts` | Analyst | Lists the computers with keys of their own: name, status, line, when and from where it enrolled, and `refused`, the last agent refused a key because this one holds the name (when, from where, which line). Never a key |
| `POST /api/agent-hosts/{host}/revoke` | Admin | Revokes one computer's key; its name stays taken. Answers `hosts_removed`, its osquery hosts |
| `POST /api/agent-hosts/{host}/release` | Admin | Revokes the key if it is active and frees the name |

Errors carry `error` (a sentence), `code` and, for the name, `field: "name"`:
`name_invalid`, `name_taken`, `purpose_invalid`, `not_found`, `revoked`, `too_many`,
`rate_limited` (more than 10 tokens a minute; wait for `Retry-After`),
`store_unavailable` (OpenSearch can't be reached) and `tokens_loading`. Create, rename,
revoke, stop accepting and accept again are written to the audit log, never with the token.

## Computer keys

The [Signalith Agent](signalith-agent.md) does not keep sending with its install line's
token, which every computer of the line shares. The first time it talks to Signalith it
trades that token for a key of the computer's own (`POST /api/agent/enroll`) and keeps the
key in the `hostkey` file next to `token` (and, in `hostkey.line`, the ID of the line's
token it got it for). From then on the agent, its Fluent Bit and its
osquery send with the key.

- **Shape.** A key is `sgh_` and 52 characters, kept as a SHA-256 like a token. The
  pattern for secret scanners is `\bsgh_[a-z2-7]{52}\b`.
- **One computer, one key.** A key holds only for the computer name it was made for:
  Signalith refuses it with any other name (`403`, `host_mismatch`). A name has one key at
  a time. Once a computer has a key, a status sent with the line's token in its name is
  refused (`409`, `host_enrolled`), and events sent that way are kept but don't change the
  computer's row on the **Endpoints** page or keep its "silent" alert from firing. That
  holds however the events name the computer: the `X-Signalith-Agent` header, an
  OpenTelemetry resource's `host.name` or an HEC event's `host`. So a
  computer that holds the line's token can't report as another computer of the line.
  The host name written inside the events themselves is still the sender's word, but such
  events are marked (see [Host names a sender can't prove](#host-names-a-sender-cant-prove)).
- **Cut off one computer.** `signalith tokens hosts revoke <name>` (or
  `POST /api/agent-hosts/{host}/revoke`) refuses that computer's key within a few seconds
  on every server and removes its osquery host. Its name stays taken, so nothing can enroll
  with it again. Revoking the line's token cuts off its computers' keys too, and deletes
  them, so their names are free again and no longer count towards the limit of 20,000
  keys (if OpenSearch fails part way, the server logs it; revoke the line again to finish).
- **Moving a computer to another line.** Run the other line's install line on it. The
  agent shows the key it has (`X-Signalith-Host-Key`), which proves it is the same
  computer, and gets a key for the new line; its old key stops working.
- **A computer installed from scratch**, or renamed, keeps asking for a key every hour and sends
  with the line's token meanwhile (`--uninstall` deletes the key, and so does a rebuilt
  disk). If the name already has a key, the server refuses (`409`, `host_enrolled`), logs
  it (`an agent asked for the key of a computer that has one`) and notes it on that key:
  when, from which address and with which line (`refused` in `GET /api/agent-hosts`).
  From 0.4.3, the computer's row on the **Endpoints** page shows **Reinstalled? Name held** for
  24 hours after the last refusal; until the name is freed, the row gets no status,
  updates or certificate changes, though its events still arrive. An admin frees the name
  with **Release name** on that row, or `signalith tokens hosts release <name>`; the agent
  then gets a new key within the hour, or at once when it restarts. Signalith never frees
  a name by itself: the refused agent could be another computer of the line passing for
  this one. An agent whose key was released goes back to the line's token and asks for a
  new key at once.
- **At most 20,000 keys**, revoked ones included. From 16,000 on, the server logs a
  warning about once an hour; at 20,000 new computers get no key and keep sending with
  their line's token (`409`, `too_many`).
- **Older servers and agents.** An agent talking to a server older than 0.4.0 keeps
  sending with the line's token, as before. In a [cluster](servers.md), computers get keys
  only once every server runs 0.4.0 or later (cluster level 13, shown on the **Servers**
  page): until then a server answers `409 host_keys_unavailable` and agents keep the
  line's token, so an older server behind the same load balancer never sees a key it
  doesn't know. A server that doesn't know a key yet (one made on another server a moment
  ago) looks whether the keys changed since it last read them, and reads them again if
  so, before it answers; while it can't tell yet it answers `503` (try again), never
  `401`. A key that looks right but that nobody made costs one small request to
  OpenSearch, at most twice a second per server. An agent whose key a server didn't know
  keeps the key and shows it when it asks again, so it gets a new one by itself.
- **At most 1,000 new keys an hour per line** (5,000 per server). More are answered
  `429` and logged, so a leaked line token can't take every computer name at once. Older agents keep working with the line's
  token too, without a key, until they update.
- **What it does not stop.** The line's token stays on each computer, so a computer that
  was taken over can still send events with it, and can enroll names that have no key yet.
  Revoke the line's token to stop that.
- **Volume.** There is no daily limit per token or computer: a token holder can store as
  much as the [ingest limits](sending-data.md#ingest-limits) let each request carry. Watch
  for a token whose volume jumps (`signalith_token_id=<id> | timechart count`) and revoke
  it.

## osquery hosts

Hosts running osquery (see [Endpoints (osquery)](endpoints.md)) enroll with an agent token as their
enroll secret, and each host remembers which token it enrolled with. The setup script Add
data makes for osquery holds a token of its own, named `osquery hosts` unless you choose
another name.

- Revoking that token, or choosing **Stop accepting** on a shared token, removes every
  host enrolled with it, on every server. Their next request is refused, and they must
  enroll again with an active token. The revoke answer and the message after it say how
  many hosts were removed.
- A host enrolled with a shared token that was later deleted from signalith.yaml or the
  environment is refused too, since the token it enrolled with no longer exists.
- Events from osquery record the token and the host's address as above, with
  `signalith_intake=osquery`.
- A computer that has [a key of its own](#computer-keys) enrolls its osquery with
  that key, as the Signalith Agent does. An enrollment in its name with a line's token or
  another computer's key is refused (`403`), and so is one that would replace its osquery
  host by sending the same host identifier.
