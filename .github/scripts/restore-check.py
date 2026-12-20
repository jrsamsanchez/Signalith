# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Puts data into a Signalith server before a backup, and checks that it
is all there after a wipe and a restore. Used by the wipe-and-restore
tests (.github/scripts/test-restore-*.sh and test-restore.ps1).

  restore-check.py seed   WEB AGENTS CA STATE
  restore-check.py verify WEB AGENTS CA STATE

WEB is the web address (https://localhost:9000), AGENTS the address
agents send to (https://localhost:7779), CA the server's certificate
authority, saved before the wipe, and STATE a file seed writes and
verify reads (it holds a password and keys: keep it in the runner's
temporary folder). seed reads the first admin password from the
environment variable FIRST_PASSWORD, never from the command line.

seed signs in as the built-in admin, chooses a new password, sets up
two-step sign-in, adds an analyst, creates an agent token, sends an
event with it, opens a case and waits until a search finds the event. verify checks, against
the restored server, with the CA saved before the wipe:
  - the analyst signs in (users came back);
  - the built-in admin signs in with the new password and a code from
    the authenticator key set up before (secrets sealed with the master
    key came back), unless BUILTIN_PASSWORD_KEPT=0;
  - a search finds the event (the events came back);
  - the case is listed (cases came back);
  - the agent token still sends (agent tokens came back).
Needs Python 3 alone.
"""

import base64
import hashlib
import hmac
import http.client
import http.cookiejar
import json
import os
import secrets
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ADMIN = "signalithadmin"


def totp(key, offset=0):
    k = key.replace(" ", "").upper()
    k = base64.b32decode(k + "=" * (-len(k) % 8))
    step = int(time.time()) // 30 + offset
    h = hmac.new(k, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def fresh_code(key):
    # A code from the next step if this one is about to end, so it is
    # still good when the server checks it.
    if 30 - int(time.time()) % 30 < 4:
        time.sleep(5)
    return totp(key)


class Client:
    def __init__(self, web, agents, ca):
        self.web = web.rstrip("/")
        self.agents = agents.rstrip("/")
        self.ctx = ssl.create_default_context(cafile=ca)
        # The server's certificate names the computer, and localhost.
        self.jar = http.cookiejar.CookieJar()
        # login returns the body that signs in again, when set.
        self.login = None
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ctx),
            urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, method, path, body=None, base=None, headers=None):
        # A server that just started answers 503 for a moment while it
        # moves its users to the cluster's store: tried again, for up to
        # two minutes.
        st, out = self.call_retry(method, path, body, base, headers)
        # A new server can drop its sessions once, as it moves its users
        # into the cluster's store: sign in again and try once more.
        if st == 401 and self.login and path != "/api/login" and base is None:
            lst, lout = self.call_retry("POST", "/api/login", self.login(), None, None)
            if lst == 200:
                print("signed in again for %s %s" % (method, path))
                st, out = self.call_retry(method, path, body, base, headers)
            else:
                # Seen twice before two-step setup: say why, for the next
                # failure.
                print("signing in again for %s %s failed: %s %s" % (method, path, lst, lout), file=sys.stderr)
        return st, out

    def call_retry(self, method, path, body, base, headers):
        # A new server also restarts once as it founds the cluster, which
        # can cut a request off: that is tried again too.
        for i in range(40):
            try:
                st, out = self.call_once(method, path, body, base, headers)
            except (http.client.HTTPException, urllib.error.URLError, ConnectionError) as e:
                if i == 39:
                    raise
                print("try again: %s %s: %r" % (method, path, e))
                time.sleep(3)
                continue
            if st != 503 or path == "/readyz":
                break
            time.sleep(3)
        return st, out

    def call_once(self, method, path, body, base, headers):
        url = (base or self.web) + path
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Origin", self.web)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with self.opener.open(req, timeout=60) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"raw": raw.decode(errors="replace")}

    # sensitive sends a call that may ask for the password again.
    def sensitive(self, method, path, body, password):
        st, out = self.call(method, path, body)
        if st == 403 and out.get("code") == "recheck_required":
            st2, out2 = self.call("POST", "/api/me/recheck", {"password": password})
            if st2 != 200:
                fail("recheck: %s %s" % (st2, out2))
            st, out = self.call(method, path, body)
        return st, out


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def until(seconds, what, fn):
    end = time.time() + seconds
    last = None
    while time.time() < end:
        try:
            ok, last = fn()
            if ok:
                print("ok: " + what)
                return
        except (OSError, ValueError) as e:
            last = e
        time.sleep(3)
    fail("%s: not within %ds (last: %s)" % (what, seconds, last))


def send_event(c, token, host, n):
    line = "%s %s sshd[1]: Failed password for restorecheck from 10.9.9.%d port 22 ssh2" % (
        time.strftime("%b %e %H:%M:%S", time.gmtime()), host, n)
    return c.call("POST", "/api/ingest?tag=linux_secure", [{"log": line}], base=c.agents,
                  headers={"Authorization": "Bearer " + token})


def found(c, host, want):
    def check():
        st, out = c.call("POST", "/api/search", {"query": "host=" + host, "earliest": "-24h", "latest": "now"})
        return st == 200 and out.get("matched", 0) >= want, (st, out.get("matched"), out.get("error"))
    return check


def seed(c, state):
    first = os.environ.get("FIRST_PASSWORD", "")
    if not first:
        fail("FIRST_PASSWORD is not set")
    password = "rc-" + secrets.token_urlsafe(18)

    def ready():
        st, out = c.call("GET", "/readyz")
        return st == 200, (st, out)
    until(300, "the server is ready", ready)
    st, out = c.call("POST", "/api/login", {"username": ADMIN, "password": first})
    if st != 200:
        fail("sign-in with the first password: %s %s" % (st, out))
    st, out = c.call("POST", "/api/me/password", {"current_password": first, "new_password": password})
    if st != 200:
        fail("choosing a new password: %s %s" % (st, out))
    c.login = lambda: {"username": ADMIN, "password": password}
    # Admins must use two-step sign-in, and are asked to set it up next.
    st, out = c.sensitive("POST", "/api/me/mfa/setup", {}, password)
    if st != 200:
        fail("two-step setup: %s %s" % (st, out))
    key = out["secret"]
    st, out = c.call("POST", "/api/me/mfa/confirm", {"code": fresh_code(key)})
    if st != 200:
        fail("two-step confirm: %s %s" % (st, out))
    c.login = lambda: {"username": ADMIN, "password": password, "code": fresh_code(key)}
    st, out = c.sensitive("POST", "/api/agent-tokens", {"name": "restore-check", "purpose": "linux"}, password)
    if st != 201:
        fail("creating an agent token: %s %s" % (st, out))
    token = out["secret"]
    host = "restore%d" % int(time.time())
    st, out = send_event(c, token, host, 1)
    if st // 100 != 2:
        fail("sending an event: %s %s" % (st, out))
    analyst = "restore-analyst"
    analyst_password = "rc-" + secrets.token_urlsafe(18)
    st, out = c.sensitive("POST", "/api/users", {"username": analyst, "name": "Restore check", "role": "analyst",
                                                 "password": analyst_password, "must_change_password": False}, password)
    if st // 100 != 2:
        fail("adding a user: %s %s" % (st, out))
    title = "Restore check " + host
    st, out = c.call("POST", "/api/cases", {"title": title, "severity": "low", "description": "Made before the backup."})
    if st // 100 != 2:
        fail("opening a case: %s %s" % (st, out))
    until(180, "a search finds the event", found(c, host, 1))
    with open(state, "w") as f:
        json.dump({"password": password, "mfa": key, "token": token, "host": host, "case": title,
                   "analyst": analyst, "analyst_password": analyst_password}, f)
    print("seeded: host %s, case %r" % (host, title))


def verify(c, s):
    def analyst():
        st, out = c.call("POST", "/api/login", {"username": s["analyst"], "password": s["analyst_password"]})
        return st == 200, (st, out)
    until(120, "the user added before the wipe signs in", analyst)
    if os.environ.get("BUILTIN_PASSWORD_KEPT", "1") == "1":
        builtin(c, s)
    else:
        # The Docker quick start restored on a new install, without its
        # secrets volume: the built-in admin has the new install's first
        # password (docs/backup.md).
        print("skipped: the built-in admin's password is the new install's")
    verify_data(c, s)


def builtin(c, s):
    c.jar.clear()
    # A few tries at most, each with the next code: a code is good once,
    # and more failed tries would lock the account.
    for i in range(4):
        if i:
            time.sleep(31)
        st, out = c.call("POST", "/api/login", {"username": ADMIN, "password": s["password"], "code": fresh_code(s["mfa"])})
        print("sign-in try %d: %s %s" % (i + 1, st, out.get("code", "")))
        if st == 200:
            break
    else:
        fail("the admin does not sign in with the password and two-step key from before the wipe: %s %s" % (st, out))
    print("ok: the admin signs in with the password and two-step key from before the wipe")


def verify_data(c, s):
    until(180, "a search finds the event from before the wipe", found(c, s["host"], 1))

    def case():
        st, out = c.call("GET", "/api/cases")
        return st == 200 and s["case"] in json.dumps(out), st
    until(60, "the case from before the wipe is listed", case)

    def token():
        st, out = send_event(c, s["token"], s["host"], 2)
        return st // 100 == 2, (st, out)
    until(60, "the agent token from before the wipe still sends", token)
    until(180, "a search finds the event sent after the restore", found(c, s["host"], 2))
    print("verified: everything from before the wipe is back")


def main():
    if len(sys.argv) != 6 or sys.argv[1] not in ("seed", "verify"):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    mode, web, agents, ca, state = sys.argv[1:]
    c = Client(web, agents, ca)
    if mode == "seed":
        seed(c, state)
    else:
        with open(state) as f:
            verify(c, json.load(f))


if __name__ == "__main__":
    main()
