// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Puts the sample company's computers on the Endpoints page for pictures:
// enrolls them through the real osquery routes with an agent token, as
// osquery would, then keeps them checking in. Use it only on a throwaway
// install with sample data.
//   TOKEN=$(signalith tokens create "Sample endpoints") node fake-endpoints.js [minutes]
'use strict';
const fs = require('fs');
const https = require('https');
const URL_ = (process.env.AGENT_URL || 'https://localhost:7779').replace(/\/$/, '');
const TOKEN = process.env.TOKEN;
const MINUTES = Number(process.argv[2] || 60);
if (!TOKEN) { console.error('set TOKEN to an agent token'); process.exit(2); }
// The agent port uses the cluster's own certificate authority: download it
// from Settings > Security ("Download it", or /api/tls/ca.pem) and point
// CA_FILE at it. The connection is checked against it like a real agent's.
const CA_FILE = process.env.CA_FILE;
if (!CA_FILE) { console.error('set CA_FILE to the cluster certificate authority (signalith-ca.pem)'); process.exit(2); }
const CA = fs.readFileSync(CA_FILE);

// SKIP=name,name leaves those computers out, so they show as Stopped on
// Data sources two hours after they last sent.
const SKIP = (process.env.SKIP || '').split(',').filter(Boolean);
const HOSTS = [
  ['app-01', 'debian', 'Debian GNU/Linux', '12 (bookworm)'],
  ['db-01', 'rhel', 'Red Hat Enterprise Linux', '9.4 (Plow)'],
  ['dc-01', 'windows', 'Microsoft Windows Server 2022 Datacenter', '10.0.20348'],
  ['file-01', 'windows', 'Microsoft Windows Server 2019 Standard', '10.0.17763'],
  ['jump-01', 'ubuntu', 'Ubuntu', '24.04.1 LTS (Noble Numbat)'],
  ['mac-design-01', 'darwin', 'macOS', '15.1'],
  ['web-01', 'ubuntu', 'Ubuntu', '22.04.4 LTS (Jammy Jellyfish)'],
  ['ws-fin-07', 'windows', 'Microsoft Windows 11 Pro', '10.0.22631'],
  ['ws-it-02', 'windows', 'Microsoft Windows 11 Enterprise', '10.0.22631'],
].filter((h) => !SKIP.includes(h[0]));

function post(path, body) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body);
    const req = https.request(URL_ + path, { method: 'POST', ca: CA, headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } }, (res) => {
      let s = ''; res.on('data', (c) => (s += c)); res.on('end', () => { try { resolve({ status: res.statusCode, body: JSON.parse(s) }); } catch (_) { resolve({ status: res.statusCode, body: s }); } });
    });
    req.on('error', reject); req.end(data);
  });
}

// Answers the host's configuration checks once: most pass, a fixed few
// fail (the same ones every run), as on a real, imperfect network.
async function sendResults(n, schedule) {
  const now = Math.floor(Date.now() / 1000);
  const ip = '192.0.2.' + (110 + HOSTS.findIndex((h) => h[0] === n.name) * 10);
  const data = [{ name: 'signalith_addresses', unixTime: String(now), action: 'snapshot', snapshot: [{ address: ip }] }];
  let i = 0;
  for (const name of Object.keys(schedule)) {
    if (!name.startsWith('signalith_check_')) continue;
    const h = [...(n.name + name)].reduce((a, ch) => (a * 31 + ch.charCodeAt(0)) >>> 0, 7);
    const fail = h % 100 < 22;
    data.push({ name, unixTime: String(now + i++), action: 'added', columns: { result: fail ? 'fail' : 'pass', detail: fail ? 'not set as the check expects' : '' } });
  }
  const r = await post('/api/osquery/log', { node_key: n.key, log_type: 'result', data });
  console.log('results', n.name, r.status, data.length - 1, 'checks');
}

(async () => {
  const nodes = [];
  for (const [name, platform, os, ver] of HOSTS) {
    const like = platform === 'windows' ? 'windows' : platform === 'darwin' ? 'darwin' : (platform === 'rhel' ? 'rhel fedora' : 'debian');
    const r = await post('/api/osquery/enroll', {
      enroll_secret: TOKEN, host_identifier: 'sample-' + name,
      host_details: {
        os_version: { name: os, version: ver, platform, platform_like: like },
        osquery_info: { version: '5.13.1' },
        system_info: { hostname: name, computer_name: name, hardware_vendor: platform === 'darwin' ? 'Apple Inc.' : 'VMware, Inc.', hardware_model: platform === 'darwin' ? 'Mac14,2' : 'VMware Virtual Platform', cpu_brand: 'Sample CPU', physical_memory: '17179869184', uuid: 'sample-' + name },
      },
    });
    if (!r.body || !r.body.node_key) { console.error(name, r.status, JSON.stringify(r.body)); continue; }
    nodes.push({ name, key: r.body.node_key });
    console.log('enrolled', name);
  }
  const end = Date.now() + MINUTES * 60000;
  for (;;) {
    for (const n of nodes) {
      const c = await post('/api/osquery/config', { node_key: n.key });
      if (!n.seen && c.body && c.body.schedule) { n.seen = true; await sendResults(n, c.body.schedule); }
      await post('/api/osquery/distributed/read', { node_key: n.key });
    }
    if (Date.now() > end) break;
    await new Promise((r) => setTimeout(r, 30000));
  }
})();
