# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Module 2: Bring in your data."""
from learnlib import code, make_module, note, p, shot, steps, table, ul, why

SEND_SH = ('(\n'
           'umask 077\n'
           'trap \'rm -f auth.txt\' EXIT\n'
           'printf \'Authorization: Bearer %s\\n\' "$(head -n1)" &gt; auth.txt\n'
           'curl -fsS --cacert ~/Downloads/signalith-ca.crt -H @auth.txt \\\n'
           '  -H "X-Signalith-Tag: custom.northwind-vpn" \\\n'
           '  --data-binary @northwind-vpn.jsonl https://localhost:7779/api/ingest\n'
           ')')

SEND_PS = ('&amp; {\n'
           '$t = Read-Host -AsSecureString "Token"\n'
           '$b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($t)\n'
           'try {\n'
           '[IO.File]::WriteAllText("$PWD\\auth.txt", "Authorization: Bearer " +\n'
           '  [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) + "`n")\n'
           '[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b)\n'
           'curl.exe -fsS --ssl-no-revoke --cacert "$env:USERPROFILE\\Downloads\\signalith-ca.crt" -H "@auth.txt" `\n'
           '  -H "X-Signalith-Tag: custom.northwind-vpn" `\n'
           '  --data-binary "@northwind-vpn.jsonl" https://localhost:7779/api/ingest\n'
           '} finally { Remove-Item auth.txt -ErrorAction SilentlyContinue }\n'
           '}')

L1 = '\n'.join([
    p('Signalith takes events from several kinds of senders and sorts each into a <b>data model</b>, so one search or detection covers every source of the same kind. Senders differ in the port they use and, more importantly, in how they prove who they are:'),
    table(['Sender', 'Port', 'How it proves who it is'], [
        ['<b>The Signalith Agent</b> on Windows, Linux or a Mac', '7779, HTTPS', 'An install token, swapped on first contact for a key of its own. One computer can be cut off alone.'],
        ['<b>Scripts and other tools</b>: OpenTelemetry, tools built for an HTTP event collector, network sensors', '7779, HTTPS', 'An agent token you make for that sender.'],
        ['<b>Syslog over TLS</b> from firewalls, switches and appliances', '6514', 'Only its source address. The connection is encrypted, but the device shows no certificate and no token.'],
        ['<b>Plain syslog</b>', '514, UDP or TCP', 'Only its source address, which over UDP is trivial to fake. Off until you turn it on.'],
    ]),
    p('Port 7779, the <b>agent port</b>, serves no web page and no API, only what senders need. That lets you open 7779 to every computer while keeping 9000, where people sign in and change settings, open only to the people who need it. Cloud audit logs are the exception to all of this: Signalith fetches them itself, so nothing sends to it.'),
    why('A SIEM trusts its senders. An agent with a key of its own can be cut off by itself, and an event that claims to come from another computer is marked as a mismatch. A syslog sender is trusted on its address alone, so on a network where addresses can be spoofed, syslog is evidence to weigh, not proof.'),
    '      <h3>What to collect first</h3>',
    p('You cannot collect everything on day one, and you should not try. Start where attacks start and where they must pass: sign-ins (domain controllers, VPN, cloud identity), the endpoints people use, and the edge (firewall and DNS). Add servers that hold what matters most next. For each source, ask which detections it feeds: a log nothing reads only costs disk.'),
])

L2 = '\n'.join([
    p('The agent is one install line per computer. It runs two well-known open-source collectors for you: <b>Fluent Bit</b>, which reads logs (the Windows event logs, the Linux journal and auth log) and sends them on, and <b>osquery</b>, which reports what is installed, which files change and answers live questions about the computer. On Windows you can also tick <b>Also install Sysmon</b>, Microsoft&rsquo;s tool that records every program start and network connection in detail; many endpoint detections need it.'),
    p('It runs on Ubuntu 22.04 and 24.04, Debian 12 and 13, Red Hat Enterprise Linux and its rebuilds 8 and 9, Amazon Linux 2023, Windows 10 and 11, Windows Server 2016 or later, and macOS 12 or later (osquery only). Other systems, such as Fedora or WSL, are not supported. Use a second computer or a virtual machine if you have one: it is closer to the real thing.'),
    steps([
        '<p>Open <b>Add data</b> and pick <b>Signalith Agent</b>. Under <b>Agents send to</b>, enter the address the other computer reaches Signalith at, such as <code>https://192.168.1.20:7779</code>. Not <code>localhost</code>: on the other computer, localhost is that computer, and the line would fail at once. Signalith adds the address to its certificate, so the agent can check it.</p>',
        '<p>Let port 7779 through this computer&rsquo;s firewall. On Windows, in PowerShell opened with <b>Run as administrator</b>:</p>\n'
        + code('New-NetFirewallRule -DisplayName "Signalith agents" -Direction Inbound -Protocol TCP -LocalPort 7779 -RemoteAddress LocalSubnet -Action Allow', 'Copy the Windows firewall command')
        + '<p><code>LocalSubnet</code> lets in only computers on the same network as this one, whatever Windows calls that network. On public Wi-Fi that is still everyone on it, so remove the rule (<code>Remove-NetFirewallRule -DisplayName "Signalith agents"</code>) when you no longer need it.</p>'
        + '<p>On a Mac, if the firewall is on (<b>System Settings &gt; Network &gt; Firewall</b>), allow incoming connections for Docker. On Linux with Docker Engine there is nothing to open: Docker publishes 7779 past <code>ufw</code> and <code>firewall-cmd</code>, which is also why those cannot close it (lesson 1.4). On a Linux package install, <code>sudo ufw allow 7779/tcp</code> (Ubuntu, Debian) or <code>sudo firewall-cmd --add-port=7779/tcp --permanent</code> then <code>sudo firewall-cmd --reload</code> (Red Hat family).</p>',
        '<p>Pick the system, keep <b>Also install osquery</b> ticked, and select <b>Copy</b>. The line holds a token, so treat it as a secret: do not paste it in a chat or a ticket. Run it on the other computer: in a terminal with <code>sudo</code> on Linux, or in PowerShell opened with <b>Run as administrator</b> on Windows. It ends with a plain message saying it is sending, or stops at the first problem and says which.</p>',
        '<p>Within a minute the computer shows on <b>Endpoints</b>, and its events in <b>Search</b>.</p>',
    ]),
    p('Read the line before you run it. It downloads the install script and checks its SHA-256 before running it. It checks Signalith&rsquo;s certificate authority against a hash in the line before it sends the token. And it hands the token over on standard input, never as a command-line argument, so other users cannot see it in the process list.'),
    shot('agent-install', 'The Add data page for the Signalith Agent: the address agents send to, options for Sysmon and osquery, and the install line to copy.', 'Add data builds the install line for the Signalith Agent.'),
])

L3 = '\n'.join([
    p('Many devices cannot run an agent and send syslog instead. A new Signalith takes syslog <b>over TLS on port 6514 only</b>, and only from private addresses until you list your devices under <b>Allowed senders</b>. Plain syslog over UDP and TCP 514 is off, because it is unencrypted and anyone who can reach the port can send fake events.'),
    p('<b>Add data &gt; Syslog</b> has copy-ready setups for rsyslog, syslog-ng and common firewalls, and a test command to run and watch arrive. The test deliberately skips checking Signalith&rsquo;s certificate, so it tests the path, not the trust; a real device setup should check it.'),
    p('When a device can only send plain syslog, turn it on knowingly: the same card has <b>Turn on plain syslog</b>, which warns you first and takes effect when Signalith restarts. Then narrow who may send.'),
    note('<b>On Docker Desktop</b>, every sender appears as the same private address, so <b>Allowed senders</b> cannot tell your firewall from anything else that reaches the port. Limit 6514 (and 514, if you turn it on) with this computer&rsquo;s firewall instead. On Linux with Docker Engine, and on a package install, Allowed senders sees real addresses.'),
])

L4 = '\n'.join([
    p('Sooner or later you will meet a log with no built-in parser: an in-house application, an odd appliance, a CSV export. <b>Add data &gt; Any other log</b> reads a sample and suggests a <b>parser</b>: the format, the event time, a data model, and which fields mean a data model field. Every change previews at once, and <b>Detections that can use it</b> shows which detections could run on it.'),
    p('Here is what a parser does to one line. The raw line on the left becomes the fields on the right, and only the right-hand names are what detections look for:'),
    table(['In the log', 'Stored as', 'Why'], [
        ['<code>usr=j.doe</code>', '<code>user=j.doe</code>', 'Every Authentication detection reads <code>user</code>.'],
        ['<code>from=203.0.113.9</code>', '<code>src=203.0.113.9</code>', 'Password spray and brute force rules count by <code>src</code>.'],
        ['<code>result=FAILED</code>', '<code>action=failure</code>, with <code>vendor_action=FAILED</code>', '<b>Use the data model&rsquo;s action words</b> turns known words into the model&rsquo;s own.'],
        ['<code>when=2026-11-03 09:14:22</code>', 'the event time', 'A time with no zone is read as UTC.'],
    ]),
    p('Read the suggestion critically, however confident it says it is. A parser decides what the detections see: a field mapped to the wrong name, an action word left untranslated, or the wrong data model, and a detection that should fire stays silent with no error anywhere. If you ask an AI model to improve it, Signalith masks credentials in the sample first, but you still check every mapping before you save.'),
    '      <h3>Time: when it happened, and when it arrived</h3>',
    p('Every event has an <b>event time</b>, from the log, and an arrival. They differ more than you would think: an agent that was offline sends a day late, a device clock drifts, a log is exported weeks later. Three rules to know:'),
    ul(['A time with no zone is read as UTC. A device writing local time without saying so shifts every event by hours, silently.',
        'A line with no time at all takes the time it arrives.',
        'An event that says it is older than <b>Oldest event time</b> (7 days by default) is filed under the time it arrived, with its own time kept in a field of its own, so a wrong clock or a forged date cannot scatter events across the past. Open such an event to see which field.']),
    p('Once events are stored, they keep the fields they had: fixing the parser later does not change them. And Signalith de-duplicates: send the same batch twice and the reply counts the second copy under <code>duplicates</code>, storing nothing new, so a sender that retries after a network error never doubles your data. That holds while the copy goes to the same daily index: a batch filed under its arrival time and sent again on a later day is stored again. Save the parser <b>before</b> you send.'),
])

L5 = '\n'.join([
    p('A detection cannot fire on data that never arrives, and attackers know it: stopping a log agent is a classic first move. The <b>Data sources</b> page (under <b>Data</b>) lists every host and source type that sent in the last seven days, one row each, with its status: <b>Sending</b> in the last 15 minutes, <b>Quiet</b> after that, and <b>Stopped</b> once nothing has arrived for <b>Quiet data source after</b> (2 hours by default, under <b>Settings &gt; Search</b>).'),
    shot('data-sources', 'The Data sources page: one row per source with its last event, its usual rate, and whether it is sending, quiet or stopped.', 'Data sources shows what is sending, quiet or stopped.'),
    p('For a source first seen more than a day ago, it also compares the last hour with a usual hour and flags a sharp rise or drop. <b>Needs a look</b> shows only the sources that stopped or changed sharply. And the built-in detection <b>Data source stopped sending</b> raises a finding when a host and source type that sent all day goes quiet. Silence is a signal too.'),
    p('One computer is several rows. The agent and osquery are separate services that send separately, so a computer can be half blind: its logs stopped while osquery still reports, or the other way round. Watch each row, not just the host.'),
])

QUIZ = [
    ('q1', 'You install the agent on a laptop with <code>https://localhost:7779</code> under <b>Agents send to</b>. The install line stops with a connection error. Why?',
     ['On the laptop, localhost is the laptop itself, so nothing answers there.',
      'The agent port only answers the computer Signalith runs on, until you add the laptop as an endpoint first.',
      'Port 7779 is for syslog; agents use 9000.',
      'The laptop&rsquo;s firewall blocks the install line.'], 0,
     'Every computer reads <code>localhost</code> as itself. Agents need the server&rsquo;s address as they see it, such as its network IP or name, and Signalith adds that address to its certificate so the agent can check it. The Add data page warns when you enter localhost.'),
    ('q2', 'Your firewall sends syslog over TLS to 6514, and you have listed it under <b>Allowed senders</b>. An attacker on the same network wants to plant fake firewall events. What stands in the way?',
     ['Only the source address check: TLS encrypts the stream, but the device proves itself with no certificate or token at all.',
      'The firewall&rsquo;s own certificate, which Signalith checks before it accepts a single line on port 6514.',
      'An agent token, which every syslog device has to send in the first line of each TLS connection.',
      'TLS itself, because only a device holding Signalith&rsquo;s private key can open a TLS connection.'], 0,
     'Syslog over TLS gives privacy, not identity. Allowed senders narrows who may send, by address, and the host firewall is the other control. Without an Allowed senders list, any private address may send. A SIEM analyst should weigh syslog with that in mind.'),
    ('q3', 'Fifty web servers were set up from one install line, and one is compromised. What can you do about it?',
     ['Cut off that one alone: each has its own key.',
      'Only revoke the line&rsquo;s token, which cuts off all fifty.',
      'Nothing about its fake events: those in another server&rsquo;s name are stored as that server&rsquo;s, with nothing to show it.',
      'Nothing: one token means one identity.'], 0,
     'On first contact the agent swaps the shared install token for a key of its own. One computer can then be cut off alone. An event it sends claiming a different host is stored, but marked <code>(host mismatch)</code>.'),
    ('q4', 'A VPN gateway that logs in New York time writes <code>ts=09:14:22</code> with today&rsquo;s date and no zone, and it sends as it logs. What does Signalith store?',
     ['09:14:22 UTC, so every event sits five hours early.',
      '09:14:22 New York time, because Signalith reads the zone from the server&rsquo;s own settings.',
      '09:14:22 in the zone of the browser that saved the parser, which the parser remembers.',
      'The time each line arrived, because Signalith never uses a time that has no zone in it.'], 0,
     'A time with no zone is read as UTC. A real gateway should be set to write UTC or an offset; until it is, every event from it is off by hours, which breaks timelines and any rule about working hours.'),
    ('q5', 'You sent an export, then noticed the parser mapped <code>peer</code> to nothing. You fix the parser and send the same file again the same day. The reply says <code>duplicates</code> for every line. What happened?',
     ['Nothing new was stored; the old events keep their old fields.',
      'The second send replaced the first.',
      'Signalith stored a second copy with the new fields, so every count is now doubled until retention.',
      'The parser change failed to save.'], 0,
     'Each record&rsquo;s ID comes from the sender, the tag and the batch, so a re-sent batch is recognised and skipped while it goes to the same daily index. Stored events keep the fields they had. That protects against retries; it is also why the parser must be right before the first send.'),
    ('q6', 'On Data sources, a domain controller&rsquo;s Windows events show <b>Stopped</b> while its osquery row still says <b>Sending</b>. Most useful first step?',
     ['Find out who stopped logging on a server that is clearly up.',
      'Nothing: osquery still covers it.',
      'Raise <b>Quiet data source after</b> on Settings, so a quiet log source is not marked Stopped so soon.',
      'Reinstall the agent there.'], 0,
     'A host can be half blind. On a domain controller, Windows logs stopping while the machine is up is exactly what an attacker covering their tracks looks like, and every sign-in detection for the domain goes quiet with it.'),
]

make_module(
    2, 'bring-in-data', 'Bring in your data',
    'A SIEM only sees what reaches it. Install the Signalith Agent, send syslog the safe way, teach Signalith a log it has never seen and catch the parser&rsquo;s mistakes, and learn to notice when a source goes quiet.',
    '2 to 3 hours',
    [('ways', 'How events get in', L1), ('agent', 'Install the Signalith Agent', L2), ('syslog', 'Syslog, safely', L3),
     ('custom', 'A log Signalith does not know', L4), ('health', 'Is it still sending?', L5)],
    'three ways in, a bad parser, and a blind spot',
    'Tick each task as you finish it. Keep the sample data from module 1 loaded.',
    [
        ('Agents send to an address other computers can reach', 'Not localhost. Port 7779 is open in this computer&rsquo;s firewall.'),
        ('One computer runs the Signalith Agent', 'The install line finished without an error, the computer shows on Endpoints, and its events are in Search.'),
        ('A syslog test message arrived over TLS', 'Run the test command the Syslog card on Add data gives you, on the Signalith computer, with plain syslog still off, and watch it arrive on the card. If you bound 6514 to <code>127.0.0.1</code> in module 1, change the address in the command to <code>localhost</code> first; the card warns about localhost because a real device needs the network address, which does not matter for this test.'),
        ('You made and saved a parser named <code>northwind-vpn</code>, and caught what the suggestion got wrong',
         'Download <a href="../files/northwind-vpn.log" download>northwind-vpn.log</a>, five days of logs from a fictional VPN gateway (its own address pool, 10.200.0.0/24, has nothing to do with the sample company), and give it to <b>Any other log</b>. The suggestion is confident and wrong in several places. Before you save, every field that means a user, a source address, an outcome or a sign-in method must be stored under the data model&rsquo;s name, in the right data model.'),
        ('You sent the export into Signalith with a token of its own',
         'Make an agent token named <code>course-script</code> under <b>Add data &gt; Agent tokens</b>. Download <a href="../files/northwind-vpn.jsonl" download>northwind-vpn.jsonl</a> (the same lines, one per JSON record), then in that folder run one of these and paste the token when it waits. They use the certificate you checked in module 1 and never put the token on a command line. On Windows, <code>--ssl-no-revoke</code> tells <code>curl.exe</code> not to look for a revocation list, which a private certificate authority such as Signalith&rsquo;s does not publish; the certificate itself is still checked. The reply counts what was stored; <code>duplicates</code> means a batch was already there.',
         '<p class="task__sub">Windows PowerShell:</p>' + code(SEND_PS, 'Copy the PowerShell commands that send the export')
         + '<p class="task__sub">macOS, Linux or Git Bash:</p>' + code(SEND_SH, 'Copy the shell commands that send the export')),
        ('You blinded Signalith on purpose, and saw it notice',
         'Stop the agent for a while and watch Data sources mark it, then start it again.',
         '<p>On <b>Settings &gt; Search</b>, set <b>Quiet data source after</b> to <code>10m</code>. Stop the agent: <code>sudo systemctl stop signalith-agent signalith-osquery</code> on Linux, <code>Stop-Service SignalithAgent</code> in PowerShell as administrator on Windows, or <code>sudo launchctl bootout system/io.signalith.agent</code> on a Mac. A row shows <b>Sending</b> for 15 minutes after its last event whatever the setting, so after about 15 minutes the computer&rsquo;s rows show <b>Stopped</b> under <b>Needs a look</b>. (The detection <b>Data source stopped sending</b> fires only for a source that sent all day, so a computer added today will not raise it.) Then start them again with <code>sudo systemctl start signalith-agent signalith-osquery</code>, <code>Start-Service SignalithAgent</code> or <code>sudo launchctl bootstrap system /Library/LaunchDaemons/io.signalith.agent.plist</code>, and clear the setting.</p>'),

        ('You revoked the <code>course-script</code> token', 'Do this once you have answered the lab questions below. A token you no longer need is a key left in a door. Revoke it under Agent tokens and check the security check agrees.'),
    ],
    'the Northwind VPN export',
    'Answer from what Signalith shows you once the export is in. You will need <b>Search</b>: search <code>sourcetype=custom:northwind-vpn</code> (or the sourcetype your parser shows), set the range to <b>Last 30 days</b>, and use the field list beside the results. Module 3 goes deeper. If your parser was wrong when you sent, these cannot be answered: fix it, delete the file&rsquo;s last line (no question uses it) so it is a new batch, and send it again with the same token.',
    [
        ('One address tried many different accounts, one sign-in each. Which address?', 'ip', ['198.51.100.77'], 'an IP address'),
        ('Another address tried a few accounts and gave up before the spray rule&rsquo;s threshold. How many different accounts did it try?', 'number', ['4'], 'a number'),
        ('Which account did the address from question 1 get into?', 'account', ['m.chen'], 'an account name'),
        ('Which address inside the VPN was that session given?', 'ip', ['10.200.0.18'], 'an IP address'),
        ('Your parsed export raised a high-severity finding within minutes. What is the ID of the detection that raised it?', 'text', ['auth-password-spray'], 'a detection ID, such as auth-example-rule'),
        ('The export is from early November, yet its events sit at the time you sent them. In which field did Signalith keep the gateway&rsquo;s own time?', 'word', ['device_time'], 'a field name'),
    ],
    QUIZ,
    ('search', 'Module 3: Search like an analyst', 'Ask in plain English, then read and rewrite the query it makes.'),
    'Install the Signalith Agent, send syslog over TLS, write a parser for a log Signalith does not know and catch its mistakes, and notice when a source goes quiet. Module 2 of the free Signalith Fundamentals course.',
    hint='Check that the parser maps the fields you need, then look at the events again.')
