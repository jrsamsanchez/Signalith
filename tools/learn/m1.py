# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Module 1: Get Signalith running."""
from learnlib import MIN_VERSION, DC, code, icon, make_module, note, p, steps, table, ul, why

FLOW = f'''      <div class="flow" aria-label="Events flow from your computers and devices to Signalith, which stores them in OpenSearch">
        <div class="flow__col">
          <div class="node"><b>Your computers and devices</b><span>The Signalith Agent, syslog devices and other sources send events</span></div>
        </div>
        <div class="flow__arrow" aria-hidden="true"><span>TLS</span></div>
        <div class="node node--core">
          <svg class="node__mark" viewBox="6 2 20 28" aria-hidden="true"><path fill="currentColor" d="M6 4.5A2.5 2.5 0 0 1 8.5 2H22A4 4 0 0 1 26 6V6H16A6 6 0 0 0 10 12A6 6 0 0 0 16 18A2 2 0 0 1 18 20A2 2 0 0 1 16 22H6Z"/><path style="fill:var(--brand-signal)" d="M26 27.5A2.5 2.5 0 0 1 23.5 30H10A4 4 0 0 1 6 26V26H16A6 6 0 0 0 22 20A6 6 0 0 0 16 14A2 2 0 0 1 14 12A2 2 0 0 1 16 10H26Z"/></svg>
          <b>Signalith</b>
          <span>Parsing · detections · findings · cases · web app</span>
        </div>
        <div class="flow__arrow" aria-hidden="true"><span>TLS</span></div>
        <div class="flow__col">
          <div class="node"><b>OpenSearch</b><span>Stores and searches every event</span></div>
        </div>
      </div>'''

L1 = '\n'.join([
    note('<b>Before you start: the whole of this module.</b> You install two free programs, Docker Desktop and Git, then download Signalith and start it (lesson 1.2, step by step, nothing to type before then). You sign in and secure it (1.3 and 1.4) and load the sample data (1.5). You need a computer running Windows, macOS or Linux with at least 8&nbsp;GB of memory and an internet connection, plus an authenticator app on your phone or a passkey. Allow one to two hours.', 'i-flag'),
    p('A SIEM (security information and event management system) collects events from your computers and devices, keeps them in one place, and looks through them for signs of attack. Signalith does that with two parts that run side by side:'),
    ul(['<b>The Signalith server</b>, one program with the web app built in. It receives events, parses them into common fields, runs detections, keeps findings and cases, and serves the web app on port 9000 over HTTPS.',
        '<b>OpenSearch</b>, an open-source search engine, where every event, finding and case is stored and searched.']),
    FLOW,
    p('Everything travels encrypted: agents and devices send over TLS (HTTPS for agents, syslog over TLS for devices), and Signalith signs in to OpenSearch with a certificate that may use only Signalith&rsquo;s own data. When something goes wrong later, the first question is usually which of the three boxes it is in.'),
    '      <h3>The words this course uses</h3>',
    table(['Word', 'What it means'], [
        ['<b>Event</b>', 'One thing that happened, as a computer recorded it: a sign-in, a program starting, a DNS lookup.'],
        ['<b>Data model</b>', 'A family of events with the same field names, such as Authentication or Network_Traffic, so a failed sign-in is <code>action=failure</code> whatever sent it.'],
        ['<b>Detection</b>', 'A saved search that runs on a schedule and looks for something worth a person&rsquo;s attention.'],
        ['<b>Finding</b>', 'What a detection raises when it matches: one item in the queue for an analyst to look at.'],
        ['<b>Risk</b>', 'Points a detection adds to a user or host instead of, or as well as, a finding. Many small signals about one account add up.'],
        ['<b>Case</b>', 'The findings of one incident with the notes, searches and evidence gathered on them. Cases live on the <b>Investigations</b> page.'],
        ['<b>ATT&amp;CK technique</b>', 'An ID from MITRE ATT&amp;CK, a public catalogue of how attackers work. Tactics are their goals (such as credential access); techniques are ways to reach them, such as T1059 Command and Scripting Interpreter; sub-techniques narrow that, such as T1059.001, PowerShell.'],
    ]),
])

L2 = '\n'.join([
    p('The course uses the Docker quick start, because it runs the same way on Windows, macOS and Linux and comes out again cleanly. Here is the whole of it: install two free programs, Docker Desktop and Git (steps 1 and 2; skip either if you already have it), download Signalith with Git, start it with Docker, and read the first admin password. You need a computer with at least 8&nbsp;GB of memory; give Docker at least 4&nbsp;GB of it, because OpenSearch alone uses about 1.5&nbsp;GB. On Windows, the commands in this course work in Windows PowerShell unless a step says otherwise.'),
    steps([
        '<p><b>Install Docker Desktop.</b> Download it from <a href="https://www.docker.com/products/docker-desktop/">docker.com</a> for Windows or Mac and run the installer with its default choices. Restart the computer if it asks. Then open <b>Docker Desktop</b> from the Start menu (or Applications on a Mac), accept its terms (signing in to Docker is optional), and leave it open until it says the engine is running. On Linux, install <a href="https://docs.docker.com/engine/install/">Docker Engine</a> with the Compose plugin (2.20 or newer) instead.</p>',
        '<p><b>Install Git</b>, the program that downloads Signalith&rsquo;s code. On Windows, get it from <a href="https://git-scm.com/install/windows">git-scm.com</a> and keep the default choices. On a Mac, typing <code>git</code> in Terminal offers to install it. On Linux, use <code>sudo apt install git</code> or <code>sudo dnf install git</code>.</p>',
        '<p><b>Open a new terminal</b>, after both installs so it can find them: on Windows, open the Start menu, type <b>PowerShell</b> and press Enter; on a Mac or Linux, open <b>Terminal</b>. Check that both answer with a version number:</p>\n' + code('git --version\ndocker compose version', 'Copy the version check commands'),
        '<p>Get the code, and stay in that folder for every command after this:</p>\n' + code('git clone https://github.com/jrsamsanchez/Signalith.git\ncd Signalith', 'Copy the commands that get the code'),
        '<p>Start OpenSearch and Signalith. The first start downloads the images and makes the passwords and certificates, so it takes a few minutes, longer on a slow connection.</p>\n' + code(DC + ' up -d', 'Copy the start command') + '\n<p>If it says it cannot connect to Docker, Docker Desktop is not running: open it, wait until the engine is running, and run the line again.</p>',
        f'<p>Check that both are running. You should see two lines, <code>opensearch</code> and <code>signalith</code>, both <b>Up</b> and later <b>(healthy)</b>. The one-time setup steps have finished and are not listed; add <code>-a</code> to see them too.</p>\n' + code(DC + ' ps', 'Copy the status command'),
        '<p>Show the first admin password. You will replace it in the next lesson.</p>\n' + code(DC + ' exec signalith signalith initial-password', 'Copy the password command'),
    ]),
    '      <h3>Between sittings, and at the end</h3>',
    table(['To', 'Run', 'What it keeps'], [
        ['Stop for now', f'<code>{DC} stop</code>', 'Everything. Start again with the <code>up -d</code> line above.'],
        ['Start again', f'<code>{DC} up -d</code>', 'Everything.'],
        ['Remove it at the end', f'<code>{DC} down -v</code>', 'Nothing: <code>-v</code> deletes the data volumes, your events, users and keys included.'],
    ]),
    note('<b>If the first start fails.</b> If it ends with <code>service "opensearch-security" didn\'t complete successfully</code>, see <a href="../../docs/opensearch-security/#if-opensearchs-security-settings-arent-loaded">If OpenSearch&rsquo;s security settings aren&rsquo;t loaded</a>. If OpenSearch stops with <code>error setting rlimits</code>, see <a href="../../docs/docker/#if-opensearchs-container-does-not-start">If OpenSearch&rsquo;s container does not start</a>.'),
    note('<b>Prefer a package?</b> The <a href="../../#start">Linux and Windows installs</a> work for the course too; the labs need an admin account on a Signalith of your own. Where a lab gives a Docker command such as <code>' + DC + ' exec signalith signalith passwd</code>, run the <code>signalith</code> part yourself: <code>sudo signalith passwd</code> on Linux, or <code>&amp; "$env:ProgramFiles\\Signalith\\signalith.exe" passwd</code> in PowerShell opened with <b>Run as administrator</b> on Windows.'),
])

L3 = '\n'.join([
    p('Open <code>https://localhost:9000</code>. The browser warns that the connection is not private. That is expected: Signalith made its own certificate authority, and your browser has never seen it. Do not click through. Fix it for the right reason, in three steps:'),
    steps([
        '<p><b>Get the certificate.</b> On the sign-in page, choose <b>Download the server certificate</b>. It saves <code>signalith-ca.crt</code> to your Downloads folder.</p>',
        '<p><b>Check it is the right one.</b> The warning means the download itself came over a connection nobody has checked, so compare its fingerprint with the one the server writes in its own log. On the server, in the Signalith folder:</p>\n'
        + code(DC + ' logs signalith | grep ca_sha256', 'Copy the fingerprint command')
        + '<p>In PowerShell, use <code>Select-String ca_sha256</code> in place of <code>grep ca_sha256</code>. Then read the fingerprint of the file you downloaded, with <code>openssl x509 -in ~/Downloads/signalith-ca.crt -noout -fingerprint -sha256</code> on macOS or Linux, or <code>certutil -dump "$env:USERPROFILE\\Downloads\\signalith-ca.crt"</code> on Windows (the line <code>Cert Hash(sha256)</code>, the same digits in lower case without colons). They must match.</p>',
        '<p><b>Trust it.</b> <a href="../../docs/https/#trust-the-certificate">Trust the certificate</a> gives the commands for each system. Restart the browser and the warning is gone, because the browser now checks Signalith&rsquo;s certificate instead of you skipping the check.</p>',
    ]),
    p('Sign in as <code>signalithadmin</code> with the password from the last lesson. Before anything else, Signalith asks you to choose your own: at least 15 characters, and not a common one. Once you do, the first password stops working and <code>initial-password</code> no longer shows it.'),
    p('Then turn on <b>two-step sign-in</b> for your account, with an authenticator app or a passkey, and save the recovery codes it gives you somewhere other than this computer. The quick start already requires it for admins, so Signalith asks at the first sign-in.'),
    why('A SIEM holds a record of everything that happens on your network, which makes it one of the first things an attacker wants to read, or to blind. A password generated at install time ends up in terminal histories and screenshots; a second factor means a leaked password alone is not enough. And a certificate you checked once is one you never have to click past again, so a real warning later will stand out.'),
])

L4 = '\n'.join([
    p('The first time you sign in, a short <b>setup guide</b> opens. Each step says why it matters, opens the page that does it, and ticks itself off once Signalith sees it done, so it doubles as a list of what an install still lacks. Nothing in it changes a setting by itself.'),
    p('One step points at the <b>security check</b> on <b>Settings &gt; Security</b>. It looks at HTTPS, encryption, how OpenSearch is secured, tokens and more, and says in plain words what is fine, what to tighten and how. A quick-start install will not be perfect. The point is to read every line, know why it says what it says, and fix what matters even on a practice install. Two items you will meet, and should fix now:'),
    ul([
        '<b>The legacy shared token.</b> The quick start makes one ingest token that every old-style agent would share. Nothing uses it on a new install, so retire it: <b>Add data &gt; Agent tokens</b>, then <b>Stop accepting</b> on the shared token. From module 2 on, every sender gets a token of its own.',
        '<b>Ports open on every network.</b> The quick start publishes 9000 (the web app), 7779 (agents), 6514 (syslog over TLS) and 514 (plain syslog, which answers nothing until you turn it on) on every network this computer joins, coffee-shop Wi-Fi included. Close what you do not need from other computers: in <code>deploy/docker/docker-compose.yml</code>, put <code>127.0.0.1:</code> in front of the ports for 9000, 6514 and 514, such as <code>"127.0.0.1:9000:9000"</code>, and run the <code>up -d</code> line again. Leave 7779 as it is: module 2 sends to it from a second computer, and from this one as <code>localhost</code>. Limit who reaches 7779 with this computer&rsquo;s firewall on Windows and macOS. On Linux with Docker Engine, a <code>ufw</code> or <code>firewall-cmd</code> rule does not reach ports Docker publishes, because Docker puts its own rules first; there, keep the laptop off networks you do not trust while 7779 is published, or bind 7779 too and skip the second computer in module 2. Do not bind a port to your home network&rsquo;s address, though the comment above the port lines suggests it: that advice is for a server whose address never changes, and on a laptop the address is gone on another network, so Docker refuses to start the container. Your edit stays when you upgrade only if you carry it over: module 6 shows how.',
    ]),
    '      <figure>\n        <img src="../../assets/shots/security-720.webp" srcset="../../assets/shots/security-720.webp 720w, ../../assets/shots/security.webp 1440w" sizes="(max-width: 760px) 100vw, 720px" width="1440" height="900" loading="lazy" alt="The Signalith security check: a list of checks, each marked as fine or as something to tighten, with how to fix it.">\n        <figcaption>The security check on Settings &gt; Security.</figcaption>\n      </figure>',
])

L5 = '\n'.join([
    p('A new SIEM is empty, and an empty SIEM teaches nothing. The <b>sample data</b> fills Signalith with six days at a fictional company: about 50 users and 40 hosts, ordinary background noise, and sixteen stories woven through it, eight of them intrusions. Detections fire, the findings queue fills, risk builds up and the dashboards come alive.'),
    p('It is safe to load anywhere. The company&rsquo;s domain is <code>corp.example</code>, reserved for documentation, and every outside address comes from ranges set aside for documentation, so none can be a real machine on the internet. Every document it writes carries a hidden marker, and removing the sample deletes exactly those documents and nothing else.'),
    p('Open <b>Add data</b> (under <b>Data</b>) and choose <b>Load sample data</b>, or from the Signalith folder:'),
    code(DC + ' exec signalith signalith sample-data load', 'Copy the sample data command'),
    note(f'<b>Version.</b> The labs need Signalith {MIN_VERSION} or later: the sample data of older versions tells module 5&rsquo;s story out of order. The version is in the menu under your name, next to <b>About Signalith</b>. The pictures in this course show version 1.0. On an older version the pages have the same names, listed in a sidebar on the left; from 1.0 you pick a group in the narrow menu on the left (Monitor, Hunt, Detect &amp; respond, Data, Settings) and its pages are tabs across the top, and <b>All pages</b> lists everything. If you loaded the sample on an older version, upgrade (module 6 shows how), then remove the sample data and load it again, before you start module 4.', 'i-info'),
    note('<b>The sample ages.</b> Its six days end the moment you load it, and Signalith&rsquo;s screens count back from now. Every few days you spend on the course, the start of the week slides out of a &ldquo;last 7 days&rdquo; view. So for every lab in this course, set the time range to <b>Last 30 days</b> (on Findings, <b>30d</b>). Last 30 days covers the sample for about three weeks after you load it. Reloading it later starts a fresh six days, but it also removes the sample&rsquo;s findings with your triage on them and empties your own cases of their sample findings, so reload only if you have to.', 'i-clock'),
    '      <h3>Where to look</h3>',
    p('When it finishes, open <b>Findings</b> and set it to <b>30d</b>. The queue is sorted by urgency. Investigating is mostly moving between three places:'),
    ul([
        '<b>The finding itself.</b> Click it: what the detection looked for, its ATT&amp;CK technique, and on the <b>Evidence</b> tab the events that made it fire, with every field, such as the full command line and the parent program.',
        '<b>The entity.</b> Click a host or user name in the finding to see everything else it did that week, and its <b>risk</b>: detections that add points without raising a finding, which often hold the quieter half of the story.',
        '<b>The case.</b> The sample comes with one case already open on the <b>Investigations</b> page, <i>Sample: phishing intrusion on ws-fin-07</i>, holding that story&rsquo;s findings in the order they fired.',
    ]),
    p('Keep one thing in mind: a computer has a <b>name</b> and an <b>address</b>, and different sources know it by different ones. Windows logs say <code>ws-fin-07</code>; a network sensor or a firewall sees only its IP address. When the trail goes cold on a name, look for the address, and the other way round. To find a computer&rsquo;s address, open <b>Assets &amp; identities</b> and look it up, or open one of its own events and read <code>src</code>. Risk is kept per entity, so the risk of a computer known by its address sits under that address.'),
    '      <figure>\n        <img src="../../assets/shots/findings-course-720.webp" srcset="../../assets/shots/findings-course-720.webp 720w, ../../assets/shots/findings-course.webp 1440w" sizes="(max-width: 760px) 100vw, 720px" width="1440" height="900" loading="lazy" alt="The Signalith Findings page: a queue of findings with severity, status and owner, and a side panel for the selected finding.">\n        <figcaption>The findings queue with the sample data loaded.</figcaption>\n      </figure>',
    note('<b>Explore first in the live demo.</b> The <a href="https://demo.signalith.io">live demo</a> runs the same sample data, read-only, with nothing to install: choose <b>Explore the demo</b> on its sign-in page. It is a good place to look around, but do the lab on your own Signalith.', 'i-play'),
])

QUIZ = [
    ('q1', 'A week after setup, a colleague runs <code>signalith initial-password</code> on your server and signs in with what it prints. What happens?',
     ['It fails: the first password stopped working once you chose your own, and the command no longer shows it.',
      'They get in, because the generated password keeps working until it expires 30 days after the install.',
      'They get in, but Signalith then makes them choose a new password before they can open any page.',
      'It fails, but only because two-step sign-in is on; without it the generated password would still work.'], 0,
     'Signalith makes you replace the password it generated before anything else. From then on the first one no longer works, and the command stops showing it, so a password left in a terminal history or a screenshot is useless.'),
    ('q2', 'Your browser warns that https://localhost:9000 is not private. You download the certificate from the sign-in page. What should you do before trusting it?',
     ['Compare its SHA-256 fingerprint with the <code>ca_sha256</code> in the server&rsquo;s own log.',
      'Nothing: it came from your own server, so it must be right.',
      'Open the page over plain <code>http://</code> as well, and check that the same certificate is offered there.',
      'Check that the file is named <code>signalith-ca.crt</code>.'], 0,
     'The warning means the connection you downloaded over is unchecked, so the file could be anyone&rsquo;s. The server&rsquo;s log is read on the server itself, not over that connection, so a matching fingerprint proves the file is Signalith&rsquo;s.'),
    ('q3', 'The security check lists the legacy shared ingest token as accepted. On a new install, what is the right move?',
     ['<b>Stop accepting</b> it: nothing uses it, and each sender gets its own token.',
      'Leave it on: the agents you install in module 2 use it to connect for the first time, before they get keys.',
      'Leave it on, and keep a copy in a password manager.',
      'Leave it on until the first agent connects, then stop accepting it, so the agent can enrol with it.'], 0,
     'The shared token exists so agents set up before per-agent tokens keep working. A new install has none of those, so retiring it removes a secret every old-style sender would share, at no cost. Agents enrol with a token of their own from Add data.'),
    ('q4', 'You load the sample data on a server that also receives real events from your own computers, then remove it. What is removed?',
     ['Only documents carrying the sample&rsquo;s marker, which your own senders can never carry.',
      'Every event from the six days the sample covers, real ones included, because they share the same indices.',
      'The sample&rsquo;s events, and also any of your own events that mention a <code>corp.example</code> name.',
      'Only the findings the sample raised; its events stay where they are until retention deletes them.'], 0,
     'The sample marks every document it writes, and Signalith strips that marker from everything agents and syslog senders send. So nobody can hide real events from detections, or get them deleted, by adding the marker, and removal touches the sample alone.'),
    ('q5', 'Ten days after loading the sample, Findings shows far fewer findings than you remember, though you deleted nothing. Most likely?',
     ['The view counts back from now, and part of the sample is older than its range.',
      'Retention has already deleted most of the sample, because sample events are kept for seven days only.',
      'Somebody closed them without telling you.',
      'An update to the detections withdrew them.'], 0,
     'The sample ends when you load it. A 7-day view ten days later covers only a sliver of it. Widen the range to 30 days. Reloading would lose the sample&rsquo;s findings and your triage on them.'),
    ('q6', 'A network sensor event shows 192.0.2.57 sending 1.4&nbsp;GB out. No finding names a host. What is the next step?',
     ['Find which computer has that address, from its own events or the asset list, and follow it.',
      'Nothing: without a host name it cannot be traced.',
      'Look up who owns 192.0.2.57 on the internet, since a sensor event shows the destination, not the source.',
      'Search for the biggest file transfers on file servers that day, since 1.4&nbsp;GB must have come from one.'], 0,
     'Network sensors and firewalls know computers by address; Windows logs know them by name. Turning one into the other is a basic move in every investigation.'),
]

make_module(
    1, 'get-running', 'Get Signalith running',
    'Install Signalith on your own computer, lock it down the way you would a real one, and fill it with a week of data that has attacks hidden in it. This install is your practice range for the rest of the course.',
    '1 to 2 hours',
    [('what', 'What you are installing', L1), ('install', 'Install it', L2), ('sign-in', 'Sign in safely', L3),
     ('check', 'The setup guide and security check', L4), ('sample', 'Load the sample data, and where to look', L5)],
    'your practice range',
    'Tick each task as you finish it. Your progress is kept in this browser only.',
    [
        ('Signalith and OpenSearch are running', 'The status command shows both Up.'),
        ('You signed in and replaced the first password', 'And <code>initial-password</code> no longer shows a working one.'),
        ('Your browser trusts the certificate you checked', 'The two fingerprints matched, and https://localhost:9000 opens with no warning.'),
        ('Two-step sign-in is on for your account', 'Sign out and back in to prove it asks for the second step. Your recovery codes are saved off this computer.'),
        ('You read every line of the security check and fixed two', 'The shared token shows <b>No longer accepted</b>, and you limited the ports (or decided, in writing, why not on this computer).'),
        ('The sample data is loaded', 'Findings, set to 30d, shows a queue sorted by urgency.'),
    ],
    'the finance workstation',
    'One of the critical findings is a credential dumping tool on <code>ws-fin-07</code>. Answer from what Signalith shows you, with the time range at 30 days. The first three are on the finding and its Evidence tab; for the last two, follow the host through the sample case and its risk. The live demo has the same data, but work it out on your own install first.',
    [
        ('Which ATT&amp;CK technique, down to the sub-technique, is the finding mapped to?', 'technique', ['T1003.001'], 'a technique ID, like T1234.567'),
        ('Which program started the credential dumping tool?', 'file', ['powershell.exe', 'powershell'], 'a program name'),
        ('Which account ran it?', 'account', ['alice.nguyen'], 'an account name'),
        ('From which IP address did the workstation download the file <code>update.exe</code>?', 'ip', ['203.0.113.77'], 'an IP address'),
        ('The workstation later sent about 1.4&nbsp;GB out. To which IP address? (The detection for it adds risk to the workstation&rsquo;s address rather than raising a finding.)', 'ip', ['198.51.100.50'], 'an IP address'),
    ],
    QUIZ,
    ('bring-in-data', 'Module 2: Bring in your data', 'Keep the sample data loaded; every later module uses it.'),
    'Install Signalith, sign in safely, check its certificate, work through the security check and load sample data with attacks hidden in it. Module 1 of the free Signalith Fundamentals course.',
    hint='Check that the time range is Last 30 days (on Findings, 30d), then go back to the evidence.')
