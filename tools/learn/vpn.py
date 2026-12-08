# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Writes the module 2 lab export: a week of logs from a fictional VPN gateway.

The file is generated so it is the same on every build. It is large enough that
the lab questions need a parser and a few searches, and it is written the way
real exports are: field names the parser suggester does not know, and times
with no zone. Remote addresses come from documentation ranges; the VPN's own
pool (10.200.0.0/24) is the fictional gateway's, not the sample company's.
"""
import datetime
import random

USERS = ['a.brennan', 'b.osei', 'c.lindqvist', 'd.haddad', 'e.moreau', 'f.tanaka', 'g.alvarez',
         'h.nakamura', 'i.petrov', 'j.walsh', 'k.mensah', 'l.fischer', 'm.chen', 'n.kowalski',
         'o.reyes', 'p.sharma', 'q.dubois', 'r.santos', 's.ivanova', 't.oconnor', 'u.yilmaz',
         'v.costa', 'w.jensen', 'x.romero', 'y.kim', 'z.abara', 'ab.lund', 'ac.novak',
         'ad.ferreira', 'ae.weber', 'af.hughes', 'ag.rossi', 'ah.mwangi', 'ai.berg', 'aj.okoro',
         'ak.silva', 'al.moreno', 'am.hansen']
SPRAYER = '198.51.100.77'
SPRAYED = ['a.brennan', 'd.haddad', 'g.alvarez', 'j.walsh', 'k.mensah', 'm.chen', 'p.sharma',
           'w.jensen']  # eight: past the spray rule's five, two short of brute force's ten
VICTIM = 'm.chen'
VICTIM_TUNNEL = '10.200.0.18'
NEAR_MISS = '203.0.113.140'   # four accounts: below the spray threshold of five
STUCK = '198.51.100.212'      # one account, a saved wrong password, then the right one
#                               (seven tries in all: well below the brute force rules' ten)
ON_CALL = ['c.lindqvist', 'i.petrov', 'u.yilmaz', 'af.hughes']  # sign in at night too


def build():
    rnd = random.Random(20261103)
    lines = []
    home = {u: f'{rnd.choice(["198.51.100", "203.0.113"])}.{rnd.randint(2, 250)}' for u in USERS}
    for u in USERS:
        if home[u] in (SPRAYER, NEAR_MISS, STUCK):
            home[u] = '203.0.113.9'
    pool = iter(f'10.200.0.{n}' for n in range(30, 250))
    day0 = 2  # 2 November 2026, a Monday

    def ts(d, h, m, s):
        return f'2026-11-{day0 + d:02d}T{h:02d}:{m:02d}:{s:02d}'

    def auth(t, u, peer, status, method='password'):
        lines.append((t, f'ts={t} gw=nw-vpn-01 event=auth principal={u} peer={peer} method={method} status={status}'))

    def tunnel(t, u, peer, ip, status='up'):
        lines.append((t, f'ts={t} gw=nw-vpn-01 event=tunnel principal={u} peer={peer} tunnel_ip={ip} status={status}'))

    for d in range(5):
        for u in USERS:
            if rnd.random() < 0.2:
                continue
            h, m, s = rnd.randint(7, 10), rnd.randint(0, 59), rnd.randint(0, 59)
            if rnd.random() < 0.12:
                auth(ts(d, h, m, s), u, home[u], 'failed')
                m = min(m + 1, 59)
            auth(ts(d, h, m, s), u, home[u], 'success', rnd.choice(['password', 'password', 'certificate']))
            tunnel(ts(d, h, m, min(s + 2, 59)), u, home[u], next(pool))
            eh = rnd.randint(15, 18)
            tunnel(ts(d, eh, rnd.randint(0, 59), rnd.randint(0, 59)), u, home[u], '-', 'down')
    # Night shifts: a few users sign in at odd hours every night, so the
    # spray is not the only thing happening after dark.
    night = {u: f'203.0.113.{231 + i}' for i, u in enumerate(ON_CALL)}  # a phone hotspot
    assert not set(night.values()) & set(home.values())
    for d in range(5):
        for u in ON_CALL:
            h = rnd.choice([21, 22, 23, 0, 1, 2, 3, 4])
            dd = d + 1 if h < 5 and d < 4 else d
            m, s = rnd.randint(0, 59), rnd.randint(0, 50)
            if rnd.random() < 0.25:
                auth(ts(dd, h, m, s), u, night[u], 'failed')
                s += 4
            auth(ts(dd, h, m, s + 3), u, night[u], 'success')
            tunnel(ts(dd, h, m, s + 5), u, night[u], next(pool))
            end = datetime.datetime(2026, 11, day0 + dd, h, m, 0) + datetime.timedelta(minutes=rnd.randint(25, 95))
            if end.day - day0 <= 4:
                tunnel(ts(end.day - day0, end.hour, end.minute, rnd.randint(0, 59)), u, night[u], '-', 'down')
    # A user whose laptop kept a wrong saved password: six tries, then it works.
    for i in range(6):
        auth(ts(1, 8, 2 + i, 11), 'l.fischer', STUCK, 'failed')
    auth(ts(1, 8, 14, 40), 'l.fischer', STUCK, 'success')
    tunnel(ts(1, 8, 14, 42), 'l.fischer', STUCK, next(pool))
    # A near miss: four accounts from one address, then nothing.
    for i, u in enumerate(['b.osei', 'e.moreau', 'h.nakamura', 'q.dubois']):
        auth(ts(2, 2, 10 + i, 5), u, NEAR_MISS, 'failed')
    # The spray: one try per account, slowly, over a night, then a way in.
    times = [(2, 22, 7), (2, 22, 51), (2, 23, 34), (3, 0, 18), (3, 0, 59), (3, 1, 46), (3, 2, 38), (3, 3, 33)]
    order = SPRAYED[:]
    rnd.shuffle(order)
    order.remove(VICTIM)
    order.insert(4, VICTIM)  # the account that works was tried, and failed, mid-spray
    for (d, h, m), u in zip(times, order):
        auth(ts(d, h, m, rnd.randint(0, 59)), u, SPRAYER, 'failed')
    auth(ts(3, 3, 47, 30), VICTIM, SPRAYER, 'success')
    tunnel(ts(3, 3, 47, 33), VICTIM, SPRAYER, VICTIM_TUNNEL)
    tunnel(ts(3, 4, 58, 2), VICTIM, SPRAYER, '-', 'down')
    lines.sort(key=lambda x: x[0])
    return [l for _, l in lines]


if __name__ == '__main__':
    print('\n'.join(build()))
