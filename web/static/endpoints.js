// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Endpoints page (analysts and admins): hosts running osquery that report
// to Signalith, and the log agents (Fluent Bit, OpenTelemetry Collectors)
// that send events, matched to the hosts by computer name. Hosts lists
// them and opens one for its facts and check results; Configuration
// checks shows each check across the hosts; Live query (admins) runs SQL
// on hosts now. "What hosts collect" (admins) sets the watched file paths
// and how often inventory and checks run.
'use strict';

// sensorText words a network sensor's warnings (the codes of its status
// line, and silent, no_status and tuning_failed): what to run on the
// sensor to fix each. Settings > Network sensors uses it too. Logs differ
// when the programs run in containers (layout docker).
window.sensorText = (function () {
  const COMPOSE = 'sudo docker compose -f /etc/signalith-sensor/docker/docker-compose.yml';
  const logsOf = (s, unit, service) => (s.layout === 'docker' ? COMPOSE + ' logs ' + service : 'sudo journalctl -u ' + unit + ' -n 50');
  const SENSOR_WARNING = {
    capture_ip: () => 'The capture port has an IP address: it should only listen. Remove the address in the sensor’s network settings.',
    capture_link: () => 'The capture port’s link is down: check its cable and the mirror port.',
    no_traffic: () => 'No packets reached the capture port since the last check: check the mirror (SPAN) port.',
    drops: () => 'It drops more than 5% of packets: give it more cores or memory, or mirror less traffic.',
    rules_old: () => 'Its Suricata rules are more than 3 days old. On the sensor, run sudo systemctl start signalith-suricata-update, then see why with sudo journalctl -u signalith-suricata-update.',
    rules_failed: () => 'The last Suricata rules update failed. On the sensor, see why with sudo journalctl -u signalith-suricata-update, then run sudo systemctl start signalith-suricata-update.',
    zeek_stopped: (s) => 'Zeek is not running. On the sensor, see why with ' + logsOf(s, 'signalith-zeek', 'zeek') + ', or run the install line again.',
    suricata_stopped: (s) => 'Suricata is not running. On the sensor, see why with ' + logsOf(s, 'signalith-suricata', 'suricata') + ', or run the install line again.',
    disk_low: () => 'Less than 10% of its disk is free: give it a bigger disk.',
    time_not_synced: () => 'Its clock is not synced, so event times may be off. On the sensor, run sudo timedatectl set-ntp true.',
    // Why it failed is on Settings > Network sensors only: it can quote
    // the tuning, which only admins read.
    tuning_failed: () => 'The rule tuning from Signalith failed its test, so the sensor keeps the tuning it had. ' +
      'An admin sees why in Settings > Network sensors, fixes the line in Rule tuning and saves; the sensor tries again within 10 minutes.',
    silent: (s) => 'Signalith has heard nothing from it lately. Check the sensor is on and reaches Signalith, then see why its agent stopped sending with ' + logsOf(s, 'signalith-fluent-bit', 'fluent-bit') + '.',
    no_status: () => 'It sends no status line, so only whether it sends can be checked: sensors you set up yourself send none. Install it with the line from Add data > Network sensor to see the rest.',
  };
  return { logsOf, warning: (w, s) => (SENSOR_WARNING[w] ? SENSOR_WARNING[w](s || {}) : w) };
}());

(function () {
  const PLATFORM = { windows: 'Windows', linux: 'Linux', darwin: 'macOS' };
  const PLATFORM_ICON = { windows: 'monitor', linux: 'square-terminal', darwin: 'laptop' };
  const RESULT = { pass: 'Pass', fail: 'Fail', 'n/a': 'Not applicable', error: 'Error', pending: 'Not reported yet' };
  const RESULT_TONE = { pass: 'success', fail: 'danger', error: 'warning' };
  const EXAMPLES = [
    ['Installed software', "SELECT name, version FROM programs\nUNION ALL SELECT name, version FROM deb_packages\nUNION ALL SELECT name, version FROM rpm_packages\nUNION ALL SELECT name, bundle_short_version FROM apps;"],
    ['Listening ports', 'SELECT DISTINCT p.name, lp.port, lp.address FROM listening_ports lp JOIN processes p USING (pid) WHERE lp.port != 0;'],
    ['Logged-in users', 'SELECT user, host, time, tty FROM logged_in_users;'],
    ['Running processes', 'SELECT pid, name, path, cmdline FROM processes ORDER BY start_time DESC LIMIT 50;'],
    ['Find a file', "SELECT path, size, datetime(mtime, 'unixepoch') AS modified FROM file WHERE path LIKE '/tmp/%%';"],
  ];
  const S = { tab: 'hosts', hosts: null, agents: null, agentFilter: '', checks: null, platform: '', find: '', checkPlatform: '', checkFail: true, query: null, poll: null, loading: false };
  // Why a log agent needs a new configuration, in plain words.
  const AGENT_REASON = {
    ca: 'It trusts a different certificate authority than this server uses, so its connections fail.',
    retired_ca: 'It trusts only a certificate authority a server retired when it took the cluster’s, so its connections fail. Give it a new configuration from Add data.',
    unknown_ca: 'Its ca.pem holds a certificate authority the servers don’t know (not the cluster’s, in use, next, previous or retired, nor one a server uses), or more than 8. Someone may have put it there: check the computer, then give it a new configuration from Add data.',
    plain: 'It sends without encryption.',
    revoked: 'Its agent token was revoked.',
    old: 'It was set up before Signalith could tell agents apart; give it a new configuration to see its computer name.',
  };
  const NO_HOSTS = { endpoints: [], summary: { total: 0, online: 0, windows: 0, linux: 0, darwin: 0 } };

  pageHooks.push((name) => {
    if (name !== 'endpoints') {
      stopPoll();
      return;
    }
    showTab(S.tab);
  });

  const tabs = { hosts: $('ep-tab-hosts'), checks: $('ep-tab-checks'), query: $('ep-tab-query') };
  const panels = { hosts: $('ep-panel-hosts'), checks: $('ep-panel-checks'), query: $('ep-panel-query') };
  Object.entries(tabs).forEach(([k, t]) => t.addEventListener('click', () => showTab(k)));
  document.querySelector('.ep-tabs').addEventListener('keydown', (ev) => {
    if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
    const keys = Object.keys(tabs).filter((k) => getComputedStyle(tabs[k]).display !== 'none');
    const i = keys.indexOf(S.tab) + (ev.key === 'ArrowRight' ? 1 : -1);
    const next = keys[(i + keys.length) % keys.length];
    showTab(next);
    tabs[next].focus();
  });
  $('ep-add').addEventListener('click', () => openOsquerySetup());
  $('ep-settings').addEventListener('click', openSettings);

  function showTab(name) {
    if (name === 'query' && !can('admin')) name = 'hosts';
    S.tab = name;
    for (const [k, t] of Object.entries(tabs)) {
      t.setAttribute('aria-selected', String(k === name));
      t.tabIndex = k === name ? 0 : -1;
      panels[k].hidden = k !== name;
    }
    if (name !== 'query') stopPoll();
    if (name === 'hosts') loadHosts();
    if (name === 'checks') loadChecks();
    if (name === 'query') renderQuery();
  }

  // openOsquerySetup opens Add data on the osquery option.
  function openOsquerySetup() {
    const r = document.querySelector('input[name=os][value=osquery]');
    showPage('data');
    if (r && !r.checked) {
      r.checked = true;
      r.dispatchEvent(new Event('change'));
    }
  }

  // ---------- hosts ----------
  // The osquery hosts and the log agents load side by side: when one
  // fails the other still shows. osquery management may be off (503),
  // which leaves no hosts but the agents.
  async function loadHosts() {
    if (!S.hosts) panels.hosts.replaceChildren(skeleton());
    const [hosts, agents] = await Promise.allSettled([api('api/endpoints'), api('api/agents')]);
    if (agents.status === 'fulfilled') S.agents = agents.value;
    if (hosts.status === 'fulfilled') {
      S.hosts = hosts.value;
    } else if (hosts.reason && hosts.reason.status === 503) {
      S.hosts = NO_HOSTS;
    } else if (!S.hosts && agents.status === 'fulfilled') {
      S.hosts = NO_HOSTS;
      S.hostsError = hosts.reason;
    }
    if (S.hosts) {
      if (hosts.status === 'fulfilled') S.hostsError = null;
      renderHosts();
    } else {
      panels.hosts.replaceChildren(failed(hosts.reason, loadHosts));
    }
    // the failing count on the checks tab
    if (!S.checks) api('api/endpoints/checks').then((c) => { S.checks = c; countFails(); }).catch(() => {});
  }

  function skeleton() {
    const bar = (w) => el('span', { class: 'skeleton', style: 'width:' + w });
    return el('div', { class: 'card ep-skel' }, ...['40%', '62%', '50%', '56%'].map((w) => el('div', { class: 'ep-skel__row' }, bar(w))));
  }

  function failed(e, retry) {
    return el('div', { class: 'card' }, el('div', { class: 'empty', 'data-tone': 'danger', role: 'alert' },
      el('span', { class: 'empty__icon' }, icon('circle-alert')),
      el('div', { class: 'empty__title' }, 'Couldn’t load the endpoints'),
      el('p', { class: 'empty__text' }, e.message || 'The Signalith server did not respond.'),
      el('div', { class: 'empty__actions' }, el('button', { class: 'btn btn--secondary btn--sm', type: 'button', onclick: retry }, icon('refresh-cw'), 'Try again'))));
  }

  function emptyHosts() {
    return el('div', { class: 'card' }, el('div', { class: 'empty' },
      el('span', { class: 'empty__icon' }, icon('laptop')),
      el('div', { class: 'empty__title' }, 'No endpoints yet'),
      // Add data is for admins, so the others are told who can do it (UI-ACC-15).
      el('p', { class: 'empty__text' }, can('admin')
        ? 'Install osquery on a Windows, Linux or Mac host and run the setup script from Add data. The host shows up here within a minute.'
        : 'Hosts show up here once an admin sets up osquery on them from Add data. Ask a Signalith admin.'),
      can('admin') ? el('div', { class: 'empty__actions' }, el('button', { class: 'btn btn--primary btn--sm', type: 'button', onclick: openOsquerySetup }, icon('plus'), 'Add endpoints')) : null));
  }

  function seg(options, value, onPick, label) {
    const g = el('div', { class: 'seg seg--sm', role: 'group', 'aria-label': label });
    for (const [v, text] of options) {
      g.append(el('button', { type: 'button', 'aria-pressed': String(v === value), onclick: () => onPick(v) }, text));
    }
    return g;
  }

  // ---------- log agents ----------
  // hostKey is the first part of a computer name, in lower case: osquery
  // may report web-01.corp.example where the agent says WEB-01.
  const hostKey = (name) => (name || '').split('.')[0].toLowerCase();

  // agentsByHost maps hostKey to the most recently heard agent of that name.
  function agentsByHost() {
    const m = new Map();
    for (const a of (S.agents && S.agents.agents) || []) {
      if (a.name && !m.has(hostKey(a.name))) m.set(hostKey(a.name), a);
    }
    return m;
  }

  // agentOnly lists the agents with no osquery host of the same name.
  function agentOnly() {
    const hosts = new Set(S.hosts.endpoints.map((h) => hostKey(h.hostname)));
    return ((S.agents && S.agents.agents) || []).filter((a) => !a.name || !hosts.has(hostKey(a.name)));
  }

  const needsConfig = (a) => a.needs_config.length > 0;

  // agentPlatform guesses the agent's system from its tag and how it sends.
  function agentPlatform(a) {
    if (a.managed) return { os: 'agent', label: 'Signalith Agent' + (PLATFORM[a.managed.os] ? ' on ' + PLATFORM[a.managed.os] : '') };
    if (a.intake === 'otlp') return { os: 'otel', label: 'OpenTelemetry Collector' };
    if (a.intake === 'hec') return { os: 'otel', label: 'Splunk HEC sender' };
    if ((a.tag || '').startsWith('win')) return { os: 'windows', label: 'Windows' };
    // Agents made from the Antivirus option need its ClamAV configuration.
    if ((a.tag || '').startsWith('linux.clamav')) return { os: 'antivirus', label: 'Antivirus (ClamAV)' };
    // Fluent Bit on a network sensor, sending Zeek's or Suricata's logs,
    // or the status line of a sensor the install script built.
    if (a.sensor || /^(zeek|suricata|sensor)(\.|$)/.test(a.tag || '')) return { os: 'sensor', label: 'Network sensor' };
    if ((a.tag || '').startsWith('linux') || a.tag === 'wazuh') return { os: a.tag === 'wazuh' ? 'wazuh' : 'linux', label: a.tag === 'wazuh' ? 'Wazuh manager' : 'Linux' };
    return { os: '', label: '' };
  }

  function agentStatus(a) {
    if (a.name_held) return el('span', { class: 'badge badge--warning' }, icon('circle-alert'), 'Reinstalled? Name held');
    if (managedTrouble(a.managed) && !a.silent) return el('span', { class: 'badge badge--warning' }, icon('circle-alert'), managedTrouble(a.managed));
    if (needsConfig(a)) return el('span', { class: 'badge badge--warning' }, icon('circle-alert'), 'Needs a new configuration');
    if (a.silent) {
      const t = new Date(a.last_seen);
      const when = Date.now() - t.getTime() < 86400000 ? t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }) : fmtDay(t);
      return el('span', { class: 'ep-online' }, el('span', { class: 'pulse', 'data-state': 'idle' }), 'Silent since ' + when);
    }
    return el('span', { class: 'ep-online' }, el('span', { class: 'pulse' }), 'Sending, ' + ago(a.last_seen));
  }

  // ---------- the Signalith Agent ----------
  // A computer the Signalith Agent runs reports every 5 minutes
  // (a.managed): its version, its system, whether it got its
  // configuration, and each collector it runs with its state.
  // "update" is a signed update the agent is installing, or one that
  // failed and was undone.
  const COLLECTOR = { fluentbit: 'Fluent Bit', osquery: 'osquery', update: 'Update' };
  const STATE = { running: 'running', starting: 'starting', failed: 'stopped', missing: 'not installed', off: 'off' };
  const UPDATE_STATE = { starting: 'installing', failed: 'failed' };
  const collectorName = (c) => COLLECTOR[c.name] || c.name;
  const stateOf = (c) => (c.name === 'update' && UPDATE_STATE[c.state]) || STATE[c.state] || c.state;

  // bufferFull: a collector's buffer on disk is nearly at its limit,
  // past which the oldest events are dropped.
  const bufferFull = (c) => c.buffer_limit > 0 && c.buffer_bytes >= 0.9 * c.buffer_limit;
  const bufferSize = (b) => (b >= 1073741824 ? (b / 1073741824).toFixed(1) + ' GB' : Math.max(1, Math.round(b / 1048576)).toLocaleString() + ' MB');

  // managedTrouble is the short word for what is wrong, or ''.
  function managedTrouble(m) {
    if (!m) return '';
    const bad = (m.components || []).find((c) => c.state === 'failed' || c.state === 'missing');
    if (bad) return collectorName(bad) + ' ' + stateOf(bad);
    if ((m.components || []).some((c) => c.dropped)) return 'Lost events';
    if ((m.components || []).some(bufferFull)) return 'Buffer nearly full';
    if (m.config_error) return 'Can’t get its configuration';
    return '';
  }

  // managedLine is the row's second line: "Agent 0.4.0 · Fluent Bit
  // 4.0.3 running · Ubuntu 24.04 LTS".
  function managedLine(m) {
    const parts = ['Agent ' + (m.version || '')].concat((m.components || []).map((c) => [collectorName(c), c.version, stateOf(c)].filter(Boolean).join(' ')));
    if (m.system) parts.push(m.system);
    return parts.join(' · ');
  }

  function managedFacts(m) {
    const fact = (k, v) => (v ? [el('dt', {}, k), el('dd', {}, v)] : []);
    const trouble = managedTrouble(m);
    // Where to read a collector's last lines on the computer: osquery and
    // the updater have their own services on Linux; on Windows and macOS
    // the updater writes updater.log and the rest agent.log.
    const logFile = (c) => (c.name === 'update' ? 'updater' : 'agent') + '.log';
    const logCommand = (c) => m.os === 'windows'
      ? 'Get-Content \'C:\\ProgramData\\Signalith Agent\\' + logFile(c) + '\' -Tail 50'
      : m.os === 'darwin' ? 'sudo tail -n 50 /var/lib/signalith-agent/' + logFile(c)
        : 'sudo journalctl -u ' + ({ osquery: 'signalith-osquery', update: 'signalith-agent-update' }[c.name] || 'signalith-agent') + ' -n 50';
    const why = [];
    if (m.config_error) why.push('It could not get a new configuration from Signalith, so it keeps the one it has: ' + m.config_error);
    for (const c of m.components || []) {
      if (c.name === 'update') {
        if (c.state === 'failed') why.push(['The update to ' + c.version + ' did not go in, and the agent kept the version it has. See why on the computer with ', el('code', {}, logCommand(c)), '.']);
      } else if (c.state === 'missing') why.push(collectorName(c) + ' is not installed. Run the line from Add data > Signalith Agent again on the computer.');
      else if (c.state === 'failed') why.push([collectorName(c) + ' stopped' + (c.restarts ? ' (' + c.restarts + (c.restarts === 1 ? ' restart' : ' restarts') + ')' : '') + '. The agent starts it again; see why on the computer with ', el('code', {}, logCommand(c)), '.']);
      if (c.dropped) why.push([collectorName(c) + ' said ' + (c.dropped === 1 ? 'once' : c.dropped.toLocaleString() + ' times') + ' since the agent started that it lost events it could not buffer, because the disk or its buffer was full. Free space on the computer’s disk and check it can reach Signalith; see more with ', el('code', {}, logCommand(c)), '.']);
      else if (bufferFull(c)) why.push(collectorName(c) + '’s buffer holds ' + bufferSize(c.buffer_bytes) + ' of the ' + bufferSize(c.buffer_limit) + ' it may keep while it can’t send to Signalith; past that the oldest events are dropped. Check the computer can reach Signalith.');
    }
    return [
      el('h4', { class: 'ep-h4' }, 'Signalith Agent', trouble ? el('span', { class: 'badge badge--warning' }, trouble) : null),
      el('dl', { class: 'ep-facts' },
        ...fact('Version', m.version),
        ...fact('System', [m.system, m.arch].filter(Boolean).join(', ')),
        ...(m.components || []).flatMap((c) => fact(collectorName(c), [c.version, stateOf(c) + (c.since ? ' since ' + fmtTime(c.since) : '')].filter(Boolean).join(', '))),
        ...fact('Configuration', m.config_error ? 'Could not get a new one' : m.revision ? 'Up to date (' + m.revision.slice(0, 8) + ')' : 'None yet'),
        ...fact('Started', m.started ? fmtTime(m.started) : ''),
        ...fact('Status sent', m.received ? fmtTime(m.received) + ' (' + ago(m.received) + ')' : '')),
      why.length ? el('ul', { class: 'ep-agent__why', role: 'list' }, ...why.map((w) => el('li', { 'data-tone': 'warning' }, icon('circle-alert'), el('span', {}, ...[].concat(w))))) : null,
      ...(m.components || []).filter((c) => c.error && c.state !== 'running').map((c) => el('pre', { class: 'ep-agent__log', 'aria-label': collectorName(c) + '’s last lines' }, c.error)),
    ];
  }

  // ---------- network sensors ----------
  // A sensor the install script built sends a status line every 5
  // minutes (a.sensor): versions, the rules' age, the capture port and
  // its drops, and free disk.
  // Each warning says what to run on the sensor to fix it; logs differ
  // when the programs run in containers (layout docker).
  const sensorWarning = window.sensorText.warning;

  // rulesAge is how old the rules are, as "1 day old", or why there are none.
  function rulesAge(s) {
    if (s.rules_update === 'failed') return 'rules update failed';
    const t = Date.parse(s.rules_updated || '');
    if (!isFinite(t)) return 'no rules yet';
    const h = Math.max(0, Math.floor(((Date.parse(s.at) || Date.now()) - t) / 3600000));
    return 'rules ' + (h < 1 ? 'less than an hour' : h < 24 ? h + (h === 1 ? ' hour' : ' hours') : Math.floor(h / 24) + (h < 48 ? ' day' : ' days')) + ' old';
  }

  const toolText = (name, t) => (t ? [name, t.version].filter(Boolean).join(' ') + (t.running ? '' : ' stopped') : '');

  // sensorLine is a sensor's row's second line: "Zeek 7.0.5, Suricata
  // 8.0.1 · rules 1 day old · ens192 up · 0.1% dropped".
  function sensorLine(s) {
    const tools = [toolText('Zeek', s.zeek), toolText('Suricata', s.suricata)].filter(Boolean).join(', ');
    return [tools, s.suricata ? rulesAge(s) : '', [s.interface, s.link].filter(Boolean).join(' '), (s.drop_percent || 0) + '% dropped'].filter(Boolean).join(' · ');
  }

  function sensorFacts(s) {
    const fact = (k, v) => (v ? [el('dt', {}, k), el('dd', {}, v)] : []);
    const gb = (b) => (b >= 1073741824 ? Math.round(b / 1073741824).toLocaleString() + ' GB' : Math.round(b / 1048576).toLocaleString() + ' MB');
    const warnings = (s.warnings || []).map((w) => sensorWarning(w, s));
    const tool = (t) => (t ? [t.version, t.running ? 'running' : 'stopped'].filter(Boolean).join(', ') : '');
    const updated = Date.parse(s.rules_updated || '');
    const rules = [s.rules_count ? s.rules_count.toLocaleString() + ' rules' : 'No rules yet',
      isFinite(updated) ? 'updated ' + fmtTime(updated) : '', s.rules_update === 'failed' ? 'the last update failed' : ''].filter(Boolean).join(', ');
    return [
      el('h4', { class: 'ep-h4' }, 'Network sensor', warnings.length ? el('span', { class: 'badge badge--warning' }, warnings.length === 1 ? '1 warning' : warnings.length + ' warnings') : null),
      el('dl', { class: 'ep-facts' },
        ...fact('Capture port', [s.interface, s.link].filter(Boolean).join(', link ')),
        ...fact('Packets', s.packets ? s.packets.toLocaleString() + ' received, ' + (s.dropped || 0).toLocaleString() + ' dropped' : ''),
        ...fact('Dropped lately', (s.drop_percent || 0) + '% of packets, over the last 5 minutes'),
        ...fact('Zeek', tool(s.zeek)),
        ...fact('Suricata', tool(s.suricata)),
        ...fact('Suricata rules', s.suricata ? rules : ''),
        ...fact('Agent', s.fluentbit ? 'Fluent Bit ' + s.fluentbit : ''),
        ...fact('Installed with', [s.layout === 'docker' ? 'Docker' : s.layout === 'packages' ? 'Packages' : s.layout, s.version ? 'sensor script ' + s.version : ''].filter(Boolean).join(', ')),
        ...fact('Disk free', (s.disk_free_percent || 0) + '%' + (s.disk_free_bytes ? ' (' + gb(s.disk_free_bytes) + ')' : '')),
        ...fact('Disk encrypted', s.disk_encrypted ? 'Yes' : 'No'),
        ...fact('Clock synced', s.time_synced ? 'Yes' : 'No'),
        ...fact('Status sent', s.at ? fmtTime(s.at) + ' (' + ago(s.at) + ')' : '')),
      warnings.length ? el('ul', { class: 'ep-agent__why', role: 'list' }, ...warnings.map((w) => el('li', { 'data-tone': 'warning' }, icon('circle-alert'), w))) : null,
      el('p', { class: 'ep-sensor__more', 'data-min-role': 'admin' }, el('a', { href: '#sensors', 'data-page': 'sensors' }, 'Open in Settings > Network sensors'), ' for its checklist and the rule tuning.'),
    ];
  }

  // agentFacts are what a log agent's dialog says about it.
  function agentFacts(a) {
    const fact = (k, v) => (v ? [el('dt', {}, k), el('dd', {}, v)] : []);
    const reasons = a.needs_config.concat(a.notes);
    return [
      el('dl', { class: 'ep-facts' },
        ...fact('Status', a.refusing ? 'Refuses this server’s certificate' : a.silent ? 'Silent since ' + fmtTime(a.last_seen) : 'Sending'),
        ...fact('Addresses', a.addresses.join(', ')),
        ...fact('Sends to', a.servers.join(', ')),
        ...fact('Connection', a.refusing ? '' : a.transports.map((t) => (t === 'tls' ? 'HTTPS' : 'Plain HTTP')).join(', ')),
        ...fact('Agent token', a.token_name),
        ...fact('Events in the last hour', a.refusing ? '' : a.events_1h.toLocaleString()),
        ...fact('Refused the certificate', a.refused_1h ? a.refused_1h.toLocaleString() + ' times in the last hour' : ''),
        ...fact('Last seen', fmtTime(a.last_seen) + ' (' + ago(a.last_seen) + ')'),
        ...fact('First seen', fmtTime(a.first_seen)),
        ...fact('Set up with', a.config_version ? 'Signalith ' + a.config_version : '')),
      reasons.length ? el('ul', { class: 'ep-agent__why', role: 'list' }, ...reasons.map((r) =>
        el('li', { 'data-tone': r === 'old' ? 'info' : 'warning' }, icon(r === 'old' ? 'info' : 'circle-alert'), AGENT_REASON[r] || r))) : null,
    ];
  }

  // newConfig opens Add data on the agent's kind, where an admin makes a
  // new agent token and the configuration that goes with it.
  function newConfig(a) {
    const os = agentPlatform(a).os || 'linux';
    const r = document.querySelector('input[name=os][value=' + os + ']');
    showPage('data');
    if (r && !r.checked) {
      r.checked = true;
      r.dispatchEvent(new Event('change'));
    }
  }

  function agentSection(a, dlg) {
    return [
      el('h4', { class: 'ep-h4' }, 'Log agent', needsConfig(a) ? el('span', { class: 'badge badge--warning' }, 'Needs a new configuration') : null),
      ...agentFacts(a),
      can('admin') && (needsConfig(a) || a.notes.length) ? el('div', { class: 'ep-host__links' },
        el('a', { href: '#data', onclick: (ev) => { ev.preventDefault(); dlg.close(); newConfig(a); } }, icon('file-plus'), 'Get a new configuration')) : null,
      ...nameHeldSection(a, dlg),
    ];
  }

  // nameHeldSection: a Signalith Agent of this name was refused a key
  // lately because the computer's old key holds the name, most often a
  // new install of the computer. The server never frees the name by
  // itself (another computer of the line could be passing for this one);
  // an admin releases it here.
  function nameHeldSection(a, dlg) {
    const f = a.name_held;
    if (!f) return [];
    return [
      el('ul', { class: 'ep-agent__why', role: 'list' }, el('li', { 'data-tone': 'warning' }, icon('circle-alert'), el('span', {},
        'Reinstalled? A new install of this computer was refused a key ' + ago(f.at) + ' (' + fmtTime(f.at) + ', from ' + (f.from || 'an unknown address') +
        (f.token_name ? ', line “' + f.token_name + '”' : '') + ') because its name is held by the key it had before. Until the name is released, this row gets no status, updates or certificate changes. ' +
        'If the computer was installed again, release the name: the agent gets a new key within the hour. If it was not, another computer is using this name; leave it held and check that computer.'))),
      f.key_from && f.from && f.key_from !== f.from
        ? el('ul', { class: 'ep-agent__why', role: 'list' }, el('li', { 'data-tone': 'danger' }, icon('circle-alert'), el('span', {},
          'Different address: the held key enrolled from ' + f.key_from + '; this request came from ' + f.from + '. A reinstall usually keeps its address. Check the computer at ' + f.from + ' before you release the name.')))
        : null,
      can('admin') ? el('div', { class: 'ep-host__links' },
        el('a', { href: '#', onclick: (ev) => { ev.preventDefault(); releaseName(a.name, dlg); } }, icon('key-round'), 'Release name')) : null,
    ];
  }

  async function releaseName(name, dlg) {
    dlg.close();
    const ok = await caseConfirm({
      title: 'Release the name ' + name + '?',
      text: 'Its old key stops working at once, and the next Signalith Agent that asks for a key with this name gets one. Do this only for a computer that was installed again or renamed. The release is written to the audit log.',
      confirm: 'Release name',
    });
    if (!ok) return;
    try {
      await api('api/agent-hosts/' + encodeURIComponent(name) + '/release', {});
      toast('Released ' + name + '. Its agent gets a new key within the hour, or at once when it restarts.');
    } catch (e) {
      toast(e.message, null, { tone: 'danger', title: 'Couldn’t release the name' });
    }
    loadHosts();
  }

  function openAgent(a) {
    const dlg = $('ep-host');
    const plat = agentPlatform(a);
    dlg.replaceChildren(
      head(a.name || a.addresses[0] || 'Log agent', a.refusing ? 'A computer that refuses this server’s certificate' : ['Log agent', plat.label].filter(Boolean).join(' · ')),
      el('div', { class: 'modal__body ep-host__body' }, ...agentSection(a, dlg).slice(1), ...(a.managed ? managedFacts(a.managed) : []), ...(a.sensor ? sensorFacts(a.sensor) : [])),
      el('div', { class: 'modal__foot' }, el('span', { class: 'spacer' }),
        el('button', { class: 'btn btn--secondary', type: 'button', onclick: () => dlg.close() }, 'Close')));
    if (!dlg.open) dlg.showModal();
  }

  function renderHosts() {
    const d = S.hosts;
    const only = agentOnly();
    const total = d.summary.total + only.length;
    const count = $('ep-count');
    count.textContent = total;
    count.classList.toggle('hidden', !total);
    if (!total) {
      panels.hosts.replaceChildren(emptyHosts());
      return;
    }
    const sum = d.summary;
    const ag = S.agents ? S.agents.summary : null;
    const findEl = el('input', { class: 'input', type: 'search', placeholder: 'Find a host', 'aria-label': 'Find a host', autocomplete: 'off', spellcheck: 'false' });
    findEl.value = S.find;
    const listEl = el('div', { class: 'card ep-hosts' });
    findEl.addEventListener('input', () => { S.find = findEl.value; drawList(listEl); });
    const plats = [['', 'All']].concat(['windows', 'linux', 'darwin'].filter((p) => sum[p]).map((p) => [p, PLATFORM[p] + ' ' + sum[p]]));
    const offline = sum.total - sum.online;
    const agentFilters = [['', 'All'], ['silent', 'Silent'], ['needs', 'Needs a new configuration']];
    // replaceChildren, unlike el, would show a null as the text "null".
    panels.hosts.replaceChildren(...[
      el('div', { class: 'ep-summary' },
        sum.total ? el('span', { class: 'ep-stat' }, el('b', {}, sum.total.toLocaleString()), sum.total === 1 ? ' host' : ' hosts') : null,
        sum.total ? el('span', { class: 'ep-stat' }, el('span', { class: 'pulse' }), el('b', {}, sum.online.toLocaleString()), ' online') : null,
        offline ? el('span', { class: 'ep-stat' }, el('span', { class: 'pulse', 'data-state': 'idle' }), el('b', {}, offline.toLocaleString()), ' offline') : null,
        only.length ? el('span', { class: 'ep-stat' }, icon('file-text'), el('b', {}, only.length.toLocaleString()), only.length === 1 ? ' log agent' : ' log agents') : null,
        ag && ag.needs_config ? el('span', { class: 'ep-stat' }, el('span', { class: 'badge badge--warning' }, ag.needs_config.toLocaleString() + ' need a new configuration')) : null),
      S.hostsError ? el('p', { class: 'field-error', role: 'alert' }, icon('circle-alert'), 'The osquery hosts could not be loaded: ' + (S.hostsError.message || 'the server did not respond.')) : null,
      S.agents && S.agents.partial ? el('p', { class: 'ep-muted' }, icon('info'), 'Only the log agents this server heard from are listed: the others could not be read from OpenSearch.') : null,
      el('div', { class: 'toolbar ep-toolbar', role: 'search' },
        el('div', { class: 'input-wrap' }, icon('search'), findEl),
        plats.length > 2 ? seg(plats, S.platform, (v) => { S.platform = v; renderHosts(); }, 'Platform') : null,
        S.agents && S.agents.agents.length ? seg(agentFilters, S.agentFilter, (v) => { S.agentFilter = v; renderHosts(); }, 'Log agents') : null),
      listEl].filter(Boolean));
    drawList(listEl);
  }

  function drawList(listEl) {
    const q = S.find.trim().toLowerCase();
    const byHost = agentsByHost();
    const agentOK = (a) => !S.agentFilter || (a && (S.agentFilter === 'silent' ? a.silent : needsConfig(a)));
    const rows = S.hosts.endpoints.filter((h) => (!S.platform || h.platform === S.platform) &&
      agentOK(byHost.get(hostKey(h.hostname))) &&
      (!q || [h.hostname, h.os_name, h.address, ...(h.ips || [])].some((v) => v && v.toLowerCase().includes(q))));
    // Agents with no osquery host of their name, after the hosts. A
    // platform filter is about osquery hosts, so it leaves them out.
    const agentRows = S.platform ? [] : agentOnly().filter((a) => agentOK(a) &&
      (!q || [a.name, ...a.addresses].some((v) => v && v.toLowerCase().includes(q))));
    if (!rows.length && !agentRows.length) {
      listEl.replaceChildren(el('div', { class: 'empty empty--compact' }, el('div', { class: 'empty__title' }, 'No host matches')));
      return;
    }
    const fails = failsByHost();
    const hasAgents = !!(S.agents && S.agents.agents.length);
    const agentCell = (a) => (hasAgents ? el('td', { 'data-label': 'Log agent', class: 'ep-c-agent' }, a ? agentStatus(a) : el('span', { class: 'ep-muted' }, '—')) : null);
    const agentTrs = agentRows.map((a) => {
      const plat = agentPlatform(a);
      const label = a.name || a.addresses[0] || 'Log agent';
      const tr = el('tr', { tabindex: '0', class: 'ep-row', 'aria-label': 'Open ' + label },
        el('td', { 'data-label': 'Host' }, el('div', { class: 'ep-host-cell' },
          el('span', { class: 'ep-plat', title: 'Log agent' }, icon('file-text')),
          el('div', {}, el('div', { class: 'ep-name' }, label),
            el('div', { class: 'ep-sub' }, a.refusing ? 'Refuses this server’s certificate' : ['Log agent only', plat.label].filter(Boolean).join(' · ')),
            a.managed && !a.refusing ? el('div', { class: 'ep-sub ep-sensor' }, managedLine(a.managed)) : null,
            a.sensor && !a.refusing ? el('div', { class: 'ep-sub ep-sensor' }, sensorLine(a.sensor),
              (a.sensor.warnings || []).length ? el('span', { class: 'ep-sensor__warn', title: a.sensor.warnings.map((w) => sensorWarning(w, a.sensor)).join(' ') }, icon('triangle-alert', 'icon--xs'),
                a.sensor.warnings.length === 1 ? '1 warning' : a.sensor.warnings.length + ' warnings') : null) : null))),
        el('td', { 'data-label': 'Status' }, agentStatus(a)),
        el('td', { 'data-label': 'Checks', class: 'ep-c-checks' }, el('span', { class: 'ep-muted' }, '—')),
        el('td', { 'data-label': 'Address', class: 'mono ep-c-addr' }, a.addresses[0] || ''),
        el('td', { 'data-label': 'osquery', class: 'ep-c-ver ep-muted' }, ''),
        agentCell(null));
      tr.addEventListener('click', () => openAgent(a));
      tr.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') openAgent(a); });
      return tr;
    });
    const tbody = el('tbody', {}, ...rows.map((h) => {
      const tr = el('tr', { tabindex: '0', class: 'ep-row', 'aria-label': 'Open ' + h.hostname },
        el('td', { 'data-label': 'Host' }, el('div', { class: 'ep-host-cell' },
          el('span', { class: 'ep-plat', title: PLATFORM[h.platform] || h.platform }, icon(PLATFORM_ICON[h.platform] || 'monitor')),
          el('div', {}, el('div', { class: 'ep-name' }, h.hostname), el('div', { class: 'ep-sub' }, [h.os_name, h.os_version].filter(Boolean).join(' '))))),
        el('td', { 'data-label': 'Status' }, el('span', { class: 'ep-online' }, el('span', { class: 'pulse', 'data-state': h.online ? '' : 'idle' }),
          h.online ? 'Online' : 'Last seen ' + ago(h.last_seen))),
        el('td', { 'data-label': 'Checks', class: 'ep-c-checks' }, fails.has(h.id)
          ? el('span', { class: 'badge badge--danger' }, fails.get(h.id) + ' failing')
          : el('span', { class: 'ep-muted' }, '—')),
        el('td', { 'data-label': 'Address', class: 'mono ep-c-addr' }, (h.ips && h.ips[0]) || h.address || ''),
        el('td', { 'data-label': 'osquery', class: 'ep-c-ver ep-muted' }, h.osquery_version || ''),
        agentCell(byHost.get(hostKey(h.hostname))));
      tr.addEventListener('click', () => openHost(h.id));
      tr.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') openHost(h.id); });
      return tr;
    }), ...agentTrs);
    listEl.replaceChildren(el('div', { class: 'table-wrap' }, el('table', { class: 'table ep-table' },
      el('thead', {}, el('tr', {}, el('th', {}, 'Host'), el('th', {}, 'Status'), el('th', { class: 'ep-c-checks' }, 'Checks'),
        el('th', { class: 'ep-c-addr' }, 'Address'), el('th', { class: 'ep-c-ver' }, 'osquery'),
        hasAgents ? el('th', { class: 'ep-c-agent' }, 'Log agent') : null)),
      tbody)));
  }

  function failsByHost() {
    const m = new Map();
    if (!S.checks) return m;
    for (const c of S.checks.checks) for (const f of c.failing) m.set(f.id, (m.get(f.id) || 0) + 1);
    return m;
  }

  function countFails() {
    const n = S.checks ? S.checks.totals.fail : 0;
    const c = $('ep-fail-count');
    c.textContent = n;
    c.classList.toggle('hidden', !n);
    if (S.tab === 'hosts' && S.hosts && S.hosts.endpoints.length) {
      const list = panels.hosts.querySelector('.ep-hosts');
      if (list) drawList(list);
    }
  }

  // ---------- one host ----------
  // The Compliance page opens a host that fails a check. The dialog moves
  // out of this page's section, which is hidden while another page shows.
  window.openEndpointHost = (id) => {
    const dlg = $('ep-host');
    if (dlg.parentElement !== document.body) document.body.append(dlg);
    return openHost(id);
  };

  async function openHost(id) {
    const dlg = $('ep-host');
    dlg.replaceChildren(el('div', { class: 'modal__body' }, skeleton()));
    if (!dlg.open) dlg.showModal();
    let d;
    try {
      d = await api('api/endpoints/' + encodeURIComponent(id));
    } catch (e) {
      dlg.replaceChildren(head('Host', ''), el('div', { class: 'modal__body' }, el('p', { class: 'field-error' }, icon('circle-alert'), e.message)));
      return;
    }
    const h = d.endpoint;
    const fact = (k, v) => (v ? [el('dt', {}, k), el('dd', {}, v)] : []);
    const mem = h.memory_bytes ? Math.round(h.memory_bytes / 1073741824) + ' GB memory' : '';
    const order = { fail: 0, error: 1, pending: 2, pass: 3, 'n/a': 4 };
    const checks = (d.checks || []).slice().sort((a, b) => order[a.result] - order[b.result] || a.check.title.localeCompare(b.check.title));
    const failing = checks.filter((c) => c.result === 'fail').length;
    const agent = agentsByHost().get(hostKey(h.hostname));
    dlg.replaceChildren(
      head(h.hostname, [PLATFORM[h.platform], h.os_name, h.os_version].filter(Boolean).join(' · ')),
      el('div', { class: 'modal__body ep-host__body' },
        el('dl', { class: 'ep-facts' },
          ...fact('Status', h.online ? 'Online' : 'Offline, last seen ' + ago(h.last_seen)),
          ...fact('Addresses', (h.ips && h.ips.length ? h.ips : [h.address]).join(', ')),
          ...fact('Hardware', [h.hardware_vendor, h.hardware_model].filter(Boolean).join(' ')),
          ...fact('Processor', [h.cpu, mem].filter(Boolean).join(', ')),
          ...fact('Serial', h.serial),
          ...fact('osquery', h.osquery_version),
          ...fact('Enrolled', fmtTime(h.enrolled_at)),
          ...fact('Configuration', h.config_at ? 'Fetched ' + ago(h.config_at) : 'Not fetched yet'),
          ...fact('Last osquery error', h.last_error ? h.last_error + ' (' + ago(h.last_error_at) + ')' : '')),
        el('div', { class: 'ep-host__links' },
          el('a', { href: '#search', onclick: (ev) => { ev.preventDefault(); dlg.close(); searchHost(h.hostname, 'Filesystem'); } }, icon('folder'), 'File changes'),
          el('a', { href: '#search', onclick: (ev) => { ev.preventDefault(); dlg.close(); searchHost(h.hostname, 'Inventory'); } }, icon('list'), 'Inventory changes'),
          can('admin') ? el('a', { href: '#', onclick: (ev) => { ev.preventDefault(); dlg.close(); S.query = { targets: [h.id], label: h.hostname }; showTab('query'); } }, icon('terminal'), 'Live query') : null),
        ...(agent ? agentSection(agent, dlg) : []),
        ...(agent && agent.managed ? managedFacts(agent.managed) : []),
        ...(agent && agent.sensor ? sensorFacts(agent.sensor) : []),
        el('h4', { class: 'ep-h4' }, 'Configuration checks', failing ? el('span', { class: 'badge badge--danger' }, failing + ' failing') : null),
        checks.length ? el('ul', { class: 'ep-checks', role: 'list' }, ...checks.map(checkItem)) : el('p', { class: 'ep-muted' }, 'No checks for this platform.')),
      el('div', { class: 'modal__foot' },
        can('admin') ? el('button', { class: 'btn btn--ghost ep-danger', type: 'button', onclick: () => confirmRemove(h) }, icon('trash-2'), 'Remove') : null,
        el('span', { class: 'spacer' }),
        el('button', { class: 'btn btn--secondary', type: 'button', onclick: () => dlg.close() }, 'Close')));
  }

  function head(title, sub) {
    return el('div', { class: 'modal__head' },
      el('div', {}, el('h3', { class: 'modal__title', id: 'ep-host-title' }, title), sub ? el('p', { class: 'modal__desc' }, sub) : null),
      el('button', { class: 'btn btn--ghost btn--icon btn--sm modal__close', type: 'button', 'aria-label': 'Close', onclick: (ev) => ev.target.closest('dialog').close() }, icon('x')));
  }

  function checkItem(c) {
    const r = c.result;
    return el('li', { class: 'ep-check' },
      el('details', {},
        el('summary', {}, el('span', { class: 'ep-result', 'data-result': r }, RESULT[r] || r), el('span', { class: 'ep-check__title' }, c.check.title),
          el('span', { class: 'sev', 'data-sev': c.check.severity }, cap(c.check.severity)), icon('chevron-down', 'icon--sm chev')),
        el('div', { class: 'ep-check__more' },
          c.detail ? el('p', { class: 'ep-check__detail' }, c.detail) : null,
          el('p', {}, c.check.description),
          el('p', {}, el('b', {}, 'How to fix: '), c.check.remediation),
          refsLine(c.check))));
  }

  function refsLine(c) {
    const parts = [];
    if (c.rule_id) parts.push('SCAP Security Guide rule ' + c.rule_id);
    if (c.references && c.references.length) parts.push('NIST SP 800-53 ' + c.references.join(', '));
    return parts.length ? el('p', { class: 'ep-muted ep-refs' }, parts.join(' · ')) : null;
  }

  const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s);

  function searchHost(host, model) {
    const quoted = /^[\w.-]+$/.test(host) ? host : '"' + host.replace(/["\\]/g, '\\$&') + '"';
    openSearch(`datamodel=${model} dest=${quoted}`, '-7d');
  }

  function confirmRemove(h) {
    const dlg = $('ep-remove');
    const block = el('input', { type: 'checkbox', id: 'ep-block' });
    dlg.replaceChildren(
      el('form', { method: 'dialog' },
        el('div', { class: 'modal__head' }, el('div', {},
          el('h3', { class: 'modal__title', id: 'ep-remove-title' }, 'Remove ' + h.hostname + '?'),
          el('p', { class: 'modal__desc' }, 'Its key stops working at once. Events it already sent stay in Search.'))),
        el('div', { class: 'modal__body' },
          el('label', { class: 'switch' }, block, 'Block it from enrolling again'),
          el('p', { class: 'hint' }, 'Without this, a host that still runs osquery with the setup script enrolls again at its next contact. Blocked hosts can be let back in from this page.')),
        el('div', { class: 'modal__foot' },
          el('button', { class: 'btn btn--ghost', type: 'button', onclick: () => dlg.close() }, 'Cancel'),
          el('button', { class: 'btn btn--danger', type: 'submit', onclick: async (ev) => {
            ev.preventDefault();
            try {
              await api('api/endpoints/' + encodeURIComponent(h.id) + (block.checked ? '?block=true' : ''), undefined, 'DELETE');
              dlg.close();
              $('ep-host').close();
              toast(h.hostname + (block.checked ? ' was removed and blocked.' : ' was removed.'));
              S.hosts = null;
              loadHosts();
            } catch (e) {
              toast(e.message, null, { tone: 'danger', title: 'Couldn’t remove the host' });
            }
          } }, icon('trash-2'), 'Remove'))));
    dlg.showModal();
  }

  // ---------- configuration checks ----------
  async function loadChecks() {
    if (!S.checks) panels.checks.replaceChildren(skeleton());
    try {
      S.checks = await api('api/endpoints/checks');
      countFails();
      renderChecks();
    } catch (e) {
      if (!S.checks) panels.checks.replaceChildren(failed(e, loadChecks));
    }
  }

  function renderChecks() {
    const d = S.checks;
    if (!d.hosts) {
      panels.checks.replaceChildren(emptyHosts());
      return;
    }
    const plats = [...new Set(d.checks.filter((c) => Object.values(c.counts).some((n) => n)).map((c) => c.platform))];
    const t = d.totals;
    const shown = d.checks.filter((c) => (!S.checkPlatform || c.platform === S.checkPlatform) && plats.includes(c.platform) &&
      (!S.checkFail || c.counts.fail || c.counts.error));
    shown.sort((a, b) => b.counts.fail - a.counts.fail || sevRank(a.severity) - sevRank(b.severity) || a.title.localeCompare(b.title));
    const failOnly = el('input', { type: 'checkbox' });
    failOnly.checked = S.checkFail;
    failOnly.addEventListener('change', () => { S.checkFail = failOnly.checked; renderChecks(); });
    panels.checks.replaceChildren(...[
      d.enabled ? null : el('div', { class: 'alert', 'data-tone': 'warning' }, icon('triangle-alert'), el('div', {}, el('b', {}, 'Configuration checks are off.'),
        el('p', {}, 'Hosts keep their last results. Turn the checks on under What hosts collect.'))),
      el('div', { class: 'ep-summary' },
        el('span', { class: 'ep-stat' }, el('b', {}, t.fail.toLocaleString()), ' failing'),
        el('span', { class: 'ep-stat' }, el('b', {}, t.pass.toLocaleString()), ' passing'),
        t.pending ? el('span', { class: 'ep-stat ep-muted' }, t.pending.toLocaleString() + ' not reported yet') : null,
        el('span', { class: 'ep-muted ep-stat' }, 'Based on the SCAP Security Guide for Linux; Windows and macOS checks follow vendor hardening guidance.')),
      el('div', { class: 'toolbar ep-toolbar' },
        plats.length > 1 ? seg([['', 'All']].concat(plats.map((p) => [p, PLATFORM[p]])), S.checkPlatform, (v) => { S.checkPlatform = v; renderChecks(); }, 'Platform') : null,
        el('label', { class: 'switch' }, failOnly, 'Only checks that fail')),
      shown.length
        ? el('div', { class: 'card' }, el('ul', { class: 'ep-checks ep-checks--fleet', role: 'list' }, ...shown.map(fleetCheck)))
        : el('div', { class: 'card' }, el('div', { class: 'empty empty--compact' },
          el('span', { class: 'empty__icon' }, icon('circle-check')),
          el('div', { class: 'empty__title' }, S.checkFail ? (t.pass || t.fail ? 'No check fails' : 'No results yet') : 'No checks'),
          el('p', { class: 'empty__text' }, t.pass || t.fail ? '' : 'Hosts run the checks within the hour after they enroll.')))].filter(Boolean));
  }

  const sevRank = (s) => ({ high: 0, medium: 1, low: 2 }[s] ?? 3);

  function fleetCheck(c) {
    const n = c.counts;
    const total = n.pass + n.fail + n['n/a'] + n.error + n.pending;
    return el('li', { class: 'ep-check' },
      el('details', {},
        el('summary', {},
          el('span', { class: 'ep-plat ep-plat--sm', title: PLATFORM[c.platform] }, icon(PLATFORM_ICON[c.platform])),
          el('span', { class: 'ep-check__title' }, c.title),
          el('span', { class: 'sev', 'data-sev': c.severity }, cap(c.severity)),
          el('span', { class: 'ep-bar', title: `${n.fail} fail, ${n.pass} pass, ${n['n/a']} not applicable, ${n.pending} not reported yet` },
            el('span', { class: 'ep-bar__fail', style: `flex:${n.fail}` }), el('span', { class: 'ep-bar__pass', style: `flex:${n.pass}` }),
            el('span', { class: 'ep-bar__rest', style: `flex:${total - n.fail - n.pass}` })),
          el('span', { class: 'ep-check__count' }, n.fail ? n.fail + ' of ' + total + ' fail' : n.pass + ' of ' + total + ' pass'),
          icon('chevron-down', 'icon--sm chev')),
        el('div', { class: 'ep-check__more' },
          el('p', {}, c.description),
          el('p', {}, el('b', {}, 'How to fix: '), c.remediation),
          refsLine(c),
          c.failing.length ? el('div', { class: 'ep-failing' }, el('b', {}, 'Failing hosts'),
            el('ul', { role: 'list' }, ...c.failing.map((f) => el('li', {},
              el('a', { href: '#', onclick: (ev) => { ev.preventDefault(); openHost(f.id); } }, f.hostname),
              f.detail ? el('span', { class: 'ep-muted' }, ' · ' + f.detail) : null)))) : null)));
  }

  // ---------- live query ----------
  function renderQuery() {
    const hosts = S.hosts ? S.hosts.endpoints : null;
    if (!hosts) {
      panels.query.replaceChildren(skeleton());
      api('api/endpoints').then((d) => { S.hosts = d; if (S.tab === 'query') renderQuery(); }).catch((e) => panels.query.replaceChildren(failed(e, renderQuery)));
      return;
    }
    if (!hosts.length) {
      panels.query.replaceChildren(emptyHosts());
      return;
    }
    const sql = el('textarea', { class: 'textarea mono ep-sql', rows: '6', spellcheck: 'false', 'aria-label': 'SQL', placeholder: 'SELECT name, version FROM os_version;' });
    sql.value = (S.query && S.query.sql) || '';
    const target = el('select', { class: 'select', 'aria-label': 'Hosts' },
      el('option', { value: 'all' }, 'All hosts'),
      ...['windows', 'linux', 'darwin'].filter((p) => S.hosts.summary[p]).map((p) => el('option', { value: 'p:' + p }, 'All ' + PLATFORM[p] + ' hosts')),
      ...hosts.map((h) => el('option', { value: 'h:' + h.id }, h.hostname)));
    if (S.query && S.query.targets && S.query.targets.length === 1) target.value = 'h:' + S.query.targets[0];
    const online = el('input', { type: 'checkbox', checked: '' });
    const run = el('button', { class: 'btn btn--primary', type: 'button' }, icon('play'), 'Run');
    const out = el('div', { class: 'ep-results' });
    run.addEventListener('click', async () => {
      const body = { sql: sql.value, online: online.checked };
      const v = target.value;
      if (v === 'all') body.all = true;
      else if (v.startsWith('p:')) { body.all = true; body.platform = v.slice(2); } else body.targets = [v.slice(2)];
      run.disabled = true;
      try {
        const q = await api('api/endpoints/queries', body);
        S.query = { sql: sql.value, targets: body.targets, id: q.id };
        startPoll(q.id, out);
      } catch (e) {
        out.replaceChildren(el('p', { class: 'field-error', role: 'alert' }, icon('circle-alert'), e.message));
      } finally {
        run.disabled = false;
      }
    });
    sql.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey)) run.click(); });
    panels.query.replaceChildren(el('div', { class: 'card ep-query' },
      el('div', { class: 'card__body' },
        el('p', { class: 'ep-muted ep-query__lead' }, 'Run osquery SQL on hosts now. Online hosts answer within about 10 seconds. Every query is recorded in the audit log.'),
        el('div', { class: 'ep-examples' }, el('span', { class: 'ep-muted' }, 'Examples'),
          ...EXAMPLES.map(([label, text]) => el('button', { type: 'button', onclick: () => { sql.value = text; sql.focus(); } }, label))),
        sql,
        el('div', { class: 'ep-query__bar' }, target, el('label', { class: 'switch' }, online, 'Only hosts online now'), el('span', { class: 'spacer' }),
          el('a', { href: 'https://osquery.io/schema/', target: '_blank', rel: 'noopener noreferrer', class: 'ep-muted' }, 'Tables', icon('external-link', 'icon--xs')), run))),
      out);
    if (S.query && S.query.id) startPoll(S.query.id, out);
  }

  function stopPoll() {
    clearTimeout(S.poll);
    S.poll = null;
  }

  async function startPoll(id, out) {
    stopPoll();
    let d;
    try {
      d = await api('api/endpoints/queries/' + encodeURIComponent(id));
    } catch (e) {
      out.replaceChildren(el('p', { class: 'field-error' }, icon('circle-alert'), e.message));
      return;
    }
    if (S.tab !== 'query' || currentPage !== 'endpoints') return;
    renderResults(d, out);
    const waiting = d.query.targets.length - d.results.filter((r) => r.state !== 'sent').length;
    if (waiting > 0 && !d.expired) S.poll = setTimeout(() => startPoll(id, out), 2000);
  }

  function renderResults(d, out) {
    const names = new Map((S.hosts ? S.hosts.endpoints : []).map((h) => [h.id, h.hostname]));
    const byNode = new Map(d.results.map((r) => [r.node_id, r]));
    const done = d.results.filter((r) => r.state === 'done');
    const errors = d.results.filter((r) => r.state === 'error');
    const waiting = d.query.targets.filter((t) => !byNode.has(t) || byNode.get(t).state === 'sent');
    const cols = [];
    for (const r of done) for (const row of r.rows || []) for (const k of Object.keys(row)) if (!cols.includes(k)) cols.push(k);
    const rows = done.flatMap((r) => (r.rows || []).map((row) => [r.hostname, row]));
    const status = [
      `${done.length} of ${d.query.targets.length} ${d.query.targets.length === 1 ? 'host' : 'hosts'} answered`,
      rows.length + (rows.length === 1 ? ' row' : ' rows'),
    ];
    if (waiting.length) status.push(d.expired ? waiting.length + ' never answered' : 'waiting for ' + waiting.length);
    const truncated = done.some((r) => r.truncated);
    out.replaceChildren(...[
      el('div', { class: 'ep-summary' }, el('span', { class: 'ep-stat' }, status.join(' · ')),
        !d.expired && waiting.length ? el('span', { class: 'pulse', 'data-state': 'warn' }) : null,
        rows.length ? el('button', { class: 'btn btn--ghost btn--sm', type: 'button', onclick: () => downloadCSV(cols, rows) }, icon('download'), 'CSV') : null),
      errors.length ? el('div', { class: 'alert', 'data-tone': 'danger' }, icon('circle-alert'), el('div', {},
        ...errors.map((r) => el('p', {}, el('b', {}, r.hostname + ': '), r.error)))) : null,
      truncated ? el('p', { class: 'hint' }, icon('info'), 'Some hosts returned more than 1,000 rows or very long values; those were cut.') : null,
      rows.length ? el('div', { class: 'card' }, el('div', { class: 'table-wrap ep-results__wrap' }, el('table', { class: 'table ep-rtable' },
        el('thead', {}, el('tr', {}, el('th', {}, 'host'), ...cols.map((c) => el('th', {}, c)))),
        el('tbody', {}, ...rows.slice(0, 2000).map(([host, row]) => el('tr', {}, el('td', {}, host), ...cols.map((c) => el('td', { class: 'mono' }, row[c] ?? '')))))))) : null,
      waiting.length && d.expired ? el('p', { class: 'hint' }, 'Not answered: ' + waiting.map((t) => names.get(t) || t).join(', ')) : null].filter(Boolean));
  }

  function downloadCSV(cols, rows) {
    const esc = (v) => {
      let s = String(v ?? '');
      if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // keep spreadsheets from running it
      return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    const text = [['host', ...cols].map(esc).join(',')].concat(rows.map(([h, r]) => [h, ...cols.map((c) => r[c])].map(esc).join(','))).join('\r\n');
    const url = URL.createObjectURL(new Blob([text], { type: 'text/csv' }));
    const a = el('a', { href: url, download: 'live-query.csv', class: 'hidden' });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ---------- what hosts collect ----------
  // What the Signalith Agents of each install line collect: each switch is
  // on by default ("" stored), off is "off". The agents pick a change up
  // the next time they fetch their configuration.
  const AGENT_COLLECT = [
    ['osquery', 'osquery', 'Where it is installed: inventory, file changes and checks'],
    ['sysmon', 'Sysmon', 'Where it runs, on Windows and Linux'],
    ['powershell', 'PowerShell logs', 'Windows: the scripts and commands that run'],
    ['web_logs', 'Web server logs', 'Linux: Apache and Nginx access logs'],
    ['audit_log', 'Audit log', 'Linux: auditd’s records'],
  ];

  // updatesSwitch pauses automatic updates for one install line, or rolls
  // a new version out to a share of its computers first.
  function updatesSwitch(c, change) {
    const sw = el('input', { type: 'checkbox', onchange: () => change('updates', sw.checked ? '' : 'off') });
    sw.checked = c.updates !== 'off';
    return el('div', { class: 'ep-set__switches ep-set__updates' },
      el('label', { class: 'switch ep-set__switch' }, sw, el('span', {}, el('b', {}, 'Automatic updates'),
        el('span', { class: 'hint' }, 'Install new versions this server has, signed by the Signalith release key. Turn off to keep these computers where they are, for example to try a release on another line first.'))),
      c.updates !== 'off' ? el('div', { class: 'ep-set__row' }, el('span', { class: 'label' }, 'Update first'),
        seg([['10', '1 in 10'], ['25', 'A quarter'], ['50', 'Half'], ['', 'All']], c.update_share || '', (v) => change('update_share', v), 'Update first'),
        el('span', { class: 'hint' }, 'A new version goes to this share of the line’s computers, always the same ones. Raise it once they look good.')) : null);
  }

  function agentCollectSection(lines, edits) {
    const sec = el('section', { class: 'ep-set__group' },
      el('div', {}, el('h4', { class: 'ep-set__title' }, 'Signalith Agent'),
        el('p', { class: 'hint' }, 'For the computers installed with each line from Add endpoints. Everything is on by default.')));
    if (!lines.length) {
      sec.append(el('p', { class: 'hint' }, 'No Signalith Agent is installed yet. Add one with Add endpoints, then choose what it collects here.'));
      return sec;
    }
    let cur = lines[0].id;
    const pick = el('select', { class: 'select', id: 'ep-agent-line' }, ...lines.map((l) => el('option', { value: l.id }, l.name)));
    const body = el('div', { class: 'ep-set__agent' });
    const draw = () => {
      const c = edits.get(cur) || { ...(lines.find((l) => l.id === cur).collect || {}) };
      const change = (k, v) => {
        const n = { ...c, [k]: v };
        if (!v) delete n[k];
        edits.set(cur, n);
        draw();
      };
      body.replaceChildren(
        el('div', { class: 'ep-set__switches' }, ...AGENT_COLLECT.map(([k, label, hint]) => {
          const sw = el('input', { type: 'checkbox', onchange: () => change(k, sw.checked ? '' : 'off') });
          sw.checked = c[k] !== 'off';
          return el('label', { class: 'switch ep-set__switch' }, sw, el('span', {}, el('b', {}, label), el('span', { class: 'hint' }, hint)));
        })),
        el('div', { class: 'ep-set__row' }, el('span', { class: 'label' }, 'Linux sign-ins'),
          seg([['', 'Where the computer writes them'], ['file', 'auth.log or secure'], ['journal', 'systemd journal']], c.linux_log || '', (v) => change('linux_log', v), 'Linux sign-ins')),
        el('div', { class: 'ep-set__row' }, el('span', { class: 'label' }, 'Alert when silent'),
          seg([['', 'After 1 hour'], ['4h', '4 hours'], ['24h', '1 day'], ['off', 'Off']], c.silent_alert || '', (v) => change('silent_alert', v), 'Alert when silent'),
          el('span', { class: 'hint' }, 'The detection Signalith Agent silent fires when one of these computers sends nothing for this long.')),
        updatesSwitch(c, change));
    };
    pick.addEventListener('change', () => { cur = pick.value; draw(); });
    draw();
    sec.append(el('div', { class: 'field' }, el('label', { class: 'label', for: 'ep-agent-line' }, 'Install line'), pick), body);
    return sec;
  }

  async function openSettings() {
    const dlg = $('ep-settings-dialog');
    let d;
    let lines = [];
    try {
      const [set, toks] = await Promise.all([api('api/endpoints/settings'), api('api/agent-tokens').catch(() => null)]);
      d = set;
      lines = ((toks && toks.tokens) || []).filter((t) => t.purpose === 'agent' && t.status === 'active');
    } catch (e) {
      toast(e.message, null, { tone: 'danger', title: 'Couldn’t load the settings' });
      return;
    }
    // edits maps a line's token ID to what it should collect, once changed.
    const edits = new Map();
    const s = d.settings;
    let plat = 'windows';
    const paths = { windows: (s.file_paths.windows || []).join('\n'), linux: (s.file_paths.linux || []).join('\n'), darwin: (s.file_paths.darwin || []).join('\n') };
    const excl = { windows: ((s.exclude_paths || {}).windows || []).join('\n'), linux: ((s.exclude_paths || {}).linux || []).join('\n'), darwin: ((s.exclude_paths || {}).darwin || []).join('\n') };
    const fim = el('input', { type: 'checkbox' });
    fim.checked = s.fim;
    const chk = el('input', { type: 'checkbox' });
    chk.checked = s.checks;
    const pathsEl = el('textarea', { class: 'textarea mono', rows: '7', spellcheck: 'false', id: 'ep-paths' });
    const exclEl = el('textarea', { class: 'textarea mono', rows: '2', spellcheck: 'false', id: 'ep-excl' });
    const every = (v, id) => {
      const sel = el('select', { class: 'select', id }, ...[[15, 'Every 15 minutes'], [30, 'Every 30 minutes'], [60, 'Every hour'], [240, 'Every 4 hours'], [1440, 'Once a day']]
        .map(([m, t]) => el('option', { value: String(m) }, t)));
      if (![15, 30, 60, 240, 1440].includes(v)) sel.append(el('option', { value: String(v) }, `Every ${v} minutes`));
      sel.value = String(v);
      return sel;
    };
    const inv = every(s.inventory_minutes, 'ep-inv');
    const chkEvery = every(s.check_minutes, 'ep-chk-every');
    const err = el('p', { class: 'field-error hidden', role: 'alert' });
    const platSeg = el('div', { class: 'ep-set__seg' });
    const showPlat = () => {
      pathsEl.value = paths[plat];
      exclEl.value = excl[plat];
      platSeg.replaceChildren(seg(['windows', 'linux', 'darwin'].map((p) => [p, PLATFORM[p]]), plat, (v) => {
        paths[plat] = pathsEl.value;
        excl[plat] = exclEl.value;
        plat = v;
        showPlat();
      }, 'Platform'));
    };
    showPlat();
    const restore = el('button', { class: 'btn btn--ghost btn--sm', type: 'button', onclick: () => {
      paths[plat] = d.defaults.file_paths[plat].join('\n');
      excl[plat] = ((d.defaults.exclude_paths || {})[plat] || []).join('\n');
      showPlat();
    } }, icon('rotate-ccw'), 'Use the defaults');
    const save = el('button', { class: 'btn btn--primary', type: 'submit' }, 'Save');
    dlg.replaceChildren(el('form', { method: 'dialog', novalidate: '' },
      el('div', { class: 'modal__head' }, el('div', {},
        el('h3', { class: 'modal__title', id: 'ep-set-title' }, 'What hosts collect'),
        el('p', { class: 'modal__desc' }, 'Computers pick up changes within 5 minutes.')),
      el('button', { class: 'btn btn--ghost btn--icon btn--sm modal__close', type: 'button', 'aria-label': 'Close', onclick: () => dlg.close() }, icon('x'))),
      el('div', { class: 'modal__body' },
        agentCollectSection(lines, edits),
        el('section', { class: 'ep-set__group' },
          el('div', {}, el('h4', { class: 'ep-set__title' }, 'osquery'),
            el('p', { class: 'hint' }, 'For every host running osquery, with the agent or on its own.')),
          el('label', { class: 'switch' }, fim, el('b', {}, 'Watch files for changes')),
          el('div', { class: 'ep-set__row' }, platSeg, restore),
          el('div', { class: 'field' }, el('label', { class: 'label', for: 'ep-paths' }, 'Watched paths, one per line'),
            pathsEl, el('p', { class: 'hint' }, '% matches names in one folder, %% matches everything below it, as in /etc/%%.')),
          el('div', { class: 'field' }, el('label', { class: 'label', for: 'ep-excl' }, 'Left out'), exclEl)),
        el('section', { class: 'ep-set__group ep-set__grid' },
          el('div', { class: 'field' }, el('label', { class: 'label', for: 'ep-inv' }, 'Look for software, account, port and service changes'), inv),
          el('div', { class: 'field' }, el('label', { class: 'switch' }, chk, 'Run configuration checks'), chkEvery)),
        err),
      el('div', { class: 'modal__foot' },
        el('button', { class: 'btn btn--ghost', type: 'button', onclick: () => dlg.close() }, 'Cancel'), save)));
    dlg.querySelector('form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      paths[plat] = pathsEl.value;
      excl[plat] = exclEl.value;
      const lines = (t) => t.split('\n').map((x) => x.trim()).filter(Boolean);
      const body = {
        version: d.version,
        settings: {
          fim: fim.checked, checks: chk.checked, inventory_minutes: +inv.value, check_minutes: +chkEvery.value,
          file_paths: Object.fromEntries(Object.entries(paths).map(([k, v]) => [k, lines(v)])),
          exclude_paths: Object.fromEntries(Object.entries(excl).map(([k, v]) => [k, lines(v)])),
        },
      };
      save.disabled = true;
      try {
        for (const [id, c] of edits) {
          const r = await api('api/agent-tokens/' + encodeURIComponent(id) + '/collect', c, 'PUT');
          const l = lines.find((x) => x.id === id);
          if (l && r && r.token) l.collect = r.token.collect;
          edits.delete(id);
        }
        await api('api/endpoints/settings', body, 'PUT');
        dlg.close();
        toast('Hosts pick up the new settings within 5 minutes.', null, { title: 'Saved' });
        S.checks = null;
      } catch (e) {
        err.replaceChildren(icon('circle-alert'), e.message);
        err.classList.remove('hidden');
      } finally {
        save.disabled = false;
      }
    });
    dlg.showModal();
  }
})();
