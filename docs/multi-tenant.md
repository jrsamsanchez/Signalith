# Multi-tenant mode

Multi-tenant mode lets one Signalith install serve several separate customers, for
example as a managed security provider. Each customer is a **tenant**, with its own
events, findings, investigations, detections, dashboards, hunting notebooks, lists, playbooks,
notifications, retention and agent tokens, and its own users.

An install without tenants works exactly as before. The provider's admins add, rename and
turn off tenants in **Settings > Tenants**; once there is one, the provider's admins, and the
analysts they let work in all tenants, switch between tenants with the tenant picker in the top bar, which is tinted with
the tenant's name while they work in a customer's data. Tenant users see neither, nor any
page about the server itself.

## Who is who

| | Belongs to | Can |
| --- | --- | --- |
| **Provider users** | No tenant: the built-in admin, every user who existed before, and directory and single sign-on users | Work in the default tenant. Admins can switch to any tenant; analysts only once an admin lets them (see below); viewers never. Admins use the pages about the server itself (Settings, Servers, Security, Audit, sign-in setup, tenants). Their role applies in whichever tenant they are in. |
| **Tenant users** | One tenant | Work only in their tenant, with their role there. A tenant admin manages the tenant's detections, dashboards, agent tokens and so on, but never the server itself. |

The **default tenant** is the data an install had before it had tenants. It keeps the
configured index prefix and folders, so nothing moves when you upgrade.

## How tenants are kept apart

- **Indices.** Tenant `acme` of an install whose `opensearch.index_prefix` is `signalith`
  stores its data in indices that start with `signalith.t.acme`, such as
  `signalith.t.acme-authentication-2026.10.16` and `signalith.t.acme_findings`. The default
  tenant's start with `signalith-` and `signalith_`. Tenant IDs are letters and digits only,
  so no index pattern of one tenant can match another tenant's indices, and a search's
  `index=` must start with the tenant's own prefix. `opensearch.index_prefix` may not
  contain `.t.`.
- **Files.** Each tenant's files are in `tenants/<id>/` in the state folder: its lookups,
  detections, dashboards, archives, response scripts and settings files, its ticketing
  connections among them.
- **Its own server.** Signalith runs each tenant's data with a server of its own inside the
  same process, built from the tenant's own settings. Settings saved on the Settings page
  that apply at once (the AI model, search limits and so on) apply to every tenant too. A tenant's request is answered by
  that server only, with that tenant's stores, so nothing can fall back to another
  tenant's data. If it is not running, the request is refused (`503`, code
  `tenant_unavailable`).
- **Agents.** A tenant's agents send with agent tokens made in that tenant (Add data, while
  in the tenant). Their events go to the tenant's indices only. Tokens in `signalith.yaml`
  and the environment are the default tenant's.
- **Sign-in.** Everyone signs in on the same page. A tenant user's session can only ever
  work in their tenant. A provider admin can switch to any tenant. A provider analyst can
  only once a provider admin lets them: on the **Users** page, open the analyst's actions
  and choose **Let work in all tenants** (or **Default tenant only** to take it back). The
  grant and every switch are in the audit log. Viewers never switch. If the tenant a
  provider user switched to is turned off, their role is lowered to viewer, or their grant
  is taken back, their next request is refused
  (`409`, code `tenant_unavailable`) and the session goes back to the default tenant,
  never to another tenant's data silently. A switch moves the whole session, so other
  tabs open on the old tenant are told at once and ask to be reloaded; until they are,
  the server refuses their requests, so nothing is read or saved in the wrong tenant.
- **Audit.** Every change made in a tenant other than the default one is in the audit log
  with `tenant=<id>`, and so is every log line of that tenant's server, searches
  included.
- **Users.** A tenant's admins see and manage only their tenant's users, and the users
  they add belong to their tenant. Only provider users add provider users. A tenant
  user's name always ends in `@` and the tenant ID: typing `alice` in tenant `acme` adds
  `alice@acme`, who signs in as `alice@acme`. So no tenant's admin can take, or find out
  about, a name the provider or another tenant uses. For the same reason, provider users
  (local, directory, single sign-on or SCIM) cannot be added with a name that ends in `@`
  and a word with no dot, like `bob@acme`; full email addresses such as
  `bob@example.com` are fine. A tenant's admins do not count toward the install's last
  admin.

    Users added before this rule keep their names. A tenant user added with a bare name,
    like `ada`, still signs in as `ada`, and no one else can take that name. A provider user
    named like a tenant user, such as `bob@acme`, also keeps working, but tenant `acme`
    cannot then add its own `bob`. To free a name like that, rename the provider user by
    adding them again with a full email address, then delete the old account.
- **File locations.** Pages that name a file on the server, like Response actions and
  Playbooks, show tenant users only the file's name, never where it is on the server.
- **Requests to other addresses.** Threat intel feeds, notification channels, response
  action settings and [Jira and ServiceNow connections](ticketing.md#multi-tenant-installs)
  make the server send requests to addresses someone types in. They are
  kept per tenant, but only provider users can change or test them, so a tenant's users
  can never make the server reach the provider's own network.
- **Pages about the server.** Tenant users get `403` (code `provider_only`) from every
  route about the server itself, whatever their role, and never see how the server runs
  (see [Roles of every route](users.md#roles-of-every-route)). `GET /api/health` gives
  them only the version, not the state of the provider's OpenSearch, ingest or other
  tenants' traffic, and the health dot and Health page are hidden for them.
- **Turning a tenant off.** Its users cannot sign in (they are told their organization's
  access is turned off), its agents are refused, its background jobs stop, and its data
  stays.

Tenant IDs are 2 to 24 lower-case letters and digits, starting with a letter, such as
`acme` or `contoso2`. `default` is the default tenant's.

## Limits of this version

- While servers share their settings in OpenSearch (which a server that runs the
  background jobs sets up by itself, even on its own), tenants need every server on a
  version that supports them: the cluster then moves to level 10, and older versions
  refuse to start. Until it has, tenants cannot be added and provider users cannot
  switch.
- Tenants run on the server that runs the background jobs. Which tenants exist and which
  are turned off is kept in the shared settings (the first server's list moves there when
  the cluster reaches level 10, and `signalith cluster export --to-files` writes it back
  to `tenants.json`), so it is the same on every server, and
  another server that takes the background jobs over runs the tenants from then on. Every
  other server answers tenants' users and provider users switched into a tenant with
  `503` (code `tenant_unavailable`), and tenants' agents with `503` and `Retry-After`, so
  they send their batches again rather than lose them; the tenant's data waits in
  OpenSearch. Point tenants' users and agents at the server that runs the background
  jobs, or at a load balancer that sends them there. A switch shows on the other servers
  within one poll of the shared settings, about 15 seconds at most.
- A tenant's files (its detections, lookups, dashboards and response scripts) are in the
  state folder of the server that runs it: copy `tenants/` to a server before it takes
  the background jobs over. While servers share their settings, tenants' events are not
  archived: retention keeps the days it would archive, and the Retention page says so.
- Directory (LDAP) and single sign-on users are provider users.
- Syslog, Microsoft 365, Okta, vulnerability scans, network sensors, osquery hosts, API tokens and
  compliance notes are the default tenant's. Content updates of the detections go to the
  default tenant; tenants get the detections built into Signalith.
- The buttons in Slack and Teams messages work in the default tenant only: only provider users
  link chat accounts, and a click on a tenant's message is refused.
- Custom log parsers are the provider's: only provider admins change them, and they read every
  tenant's records alike.
- Downgrading to a version without multi-tenant mode is not supported once there are
  tenant users: an older version would read them as provider users.

## API

`GET /api/tenants` lists the tenants a provider user can switch to, the default tenant
first, and the tenant the request works in. For anyone who may not switch (viewers, API
tokens, and analysts no admin let work in all tenants) it lists the default tenant only:

```json
{"tenants": [{"id": "default", "name": "Default", "default": true},
             {"id": "acme", "name": "Acme"}],
 "active": "default", "enabled": true}
```

`POST /api/tenants/switch` with `{"tenant": "acme"}` moves the signed-in session to that
tenant (`404` for a tenant that does not exist or is turned off, `403` with code
`no_tenant_access` for an analyst no admin let work in all tenants). Only a browser session
can switch, as an admin or a granted analyst: API tokens and HTTP Basic sign-ins work in the
default tenant. Both routes are for provider users only.

A provider admin grants or takes back an analyst's work in all tenants with
`PUT /api/users/{username}` and `{"all_tenants": true}` (or `false`). Tenant admins cannot.

Up to 0.4.9, every provider analyst could switch to any tenant. After upgrading, analysts
who need to work in customers' data must be granted it once on the Users page. In a
cluster, upgrade every server first and grant afterwards: a server still on 0.4.9 does not
know the grant and lets every analyst switch, and may drop the grant when it saves a user.

The grant is kept only for analysts: making the user a viewer or an admin, or any other
change of role, takes it back.

From 0.4.3, a request with an `X-Signalith-Tenant` header naming another tenant than the one the
session works in is refused with `409`, code `tenant_changed`, and `active` naming the
tenant the session works in. The web app sends the header with every request, naming the
tenant the page was loaded for, so a tab left open after a switch in another tab cannot
work on the new tenant's data under the old tenant's name. Reads without the header, the
switch itself and the user's own routes (`/api/me`, signing out) are not checked.

Only a browser session can be in a tenant other than the one it started in, since only a
session can switch. API tokens and HTTP Basic sign-ins always work in the default tenant
(and a tenant's users always in their own), so a script that uses them cannot act on the
wrong tenant. A script that drives a signed-in session's cookie instead should send
`X-Signalith-Tenant` with every request, as the web app does: without it, a read works in
whichever tenant the session is in at that moment, which another tab may have changed.
From 0.4.3, a change (any request but `GET` or `HEAD`) to a tenant's data
without the header, from a session switched to another tenant than the user's own, is
refused with `428`, code `tenant_header_required`, and `active` naming the tenant; send the
header with that tenant's ID. In the user's own tenant no header is needed.

`POST /api/tenants` with `{"id": "acme", "name": "Acme Corp"}` adds a tenant and starts its
data. `PATCH /api/tenants/{id}` with `{"name": "..."}` renames it, and with
`{"disabled": true}` turns it off (`false` on again). Both are for the provider's admins,
who confirm their password if they signed in a while ago.

`GET /api/me` says which tenant the user belongs to (`"tenant"`, empty for provider users)
and which they work in now (`"active_tenant"`).
