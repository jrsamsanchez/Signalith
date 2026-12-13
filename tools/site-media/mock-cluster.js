// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// For the Servers picture only: shows the one real server as three
// (siem-a runs the background jobs, siem-b and siem-c stand by), by
// rewriting the browser's copy of /api/cluster and /api/cluster/tls.
// Nothing on the server changes. Use with MOCK_CLUSTER=1.
'use strict';
const NAMES = ['siem-a', 'siem-b', 'siem-c'];
const UP = [3 * 86400 + 4000, 3 * 86400 + 1800, 86400 + 900];

function many(list, edit) {
  if (!Array.isArray(list) || !list.length) return list;
  const one = list[0];
  return NAMES.map((name, i) => edit(JSON.parse(JSON.stringify(one)), name, i));
}

async function install(ctx) {
  await ctx.route(/\/api\/cluster(\/tls)?(\?.*)?$/, async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    const tls = /\/tls/.test(route.request().url());
    const id = (i) => 'n_mock' + i;
    if (tls) {
      body.servers = many(body.servers, (s, name, i) => Object.assign(s, { name, node_id: id(i), self: i === 0, names: [name + '.corp.example'] }));
      if (body.ca) { body.ca.subject = 'Signalith Local CA (siem-a)'; body.ca.published_by = 'siem-a'; }
    } else {
      body.servers = many(body.servers, (s, name, i) => Object.assign(s, {
        name, node_id: id(i), self: i === 0, jobs: i === 0 ? 'runs' : 'standby', uptime_seconds: UP[i],
        listen: name + '.corp.example:9000', started_at: new Date(Date.now() - UP[i] * 1000).toISOString(),
      }));
      body.self = id(0);
      if (body.lease) Object.assign(body.lease, { holder: id(0), holder_name: 'siem-a' });
      body.opensearch = Object.assign(body.opensearch || {}, { status: 'green' });
      for (const d of body.detections || []) {
        const h = Object.values(d.health || {})[0];
        if (h) d.health = { [id(0)]: h };
      }
    }
    await route.fulfill({ response: res, json: body });
  });
}
module.exports = { install };
