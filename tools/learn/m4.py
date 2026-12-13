# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Module 4: Detections that hold up."""
from learnlib import code, make_module, note, p, shot, table, ul, why

CORRELATE = ('datamodel=Change (object_category=user action=created)\n'
             '  OR (object_category=group action=modified\n'
             '      object IN ("Domain Admins", "Enterprise Admins", Administrators))\n'
             '| eval account=if(object_category="user", object,\n'
             '    replace(member, "^CN=([^,]+),.*$", "\\1"))\n'
             '| transaction dest, account maxspan=10m startswith=(object_category="user")\n'
             '| where eventcount &gt;= 2')

L1 = '\n'.join([
    p('Every detection is a query plus a few settings:'),
    table(['Setting', 'What it decides'], [
        ['<b>Schedule</b>', 'How often it runs, such as every 5 minutes.'],
        ['<b>Lookback</b>', 'How far back each run searches. Signalith refuses a lookback shorter than the schedule, because the events between runs would never be searched.'],
        ['<b>Severity</b>', 'Informational, low, medium, high or critical: how bad it is if the rule is right. Ask what an attacker who did this could do next, not how scary the name sounds.'],
        ['<b>ATT&amp;CK</b>', 'The techniques it looks for, which feed the coverage map.'],
        ['<b>Throttle</b>', 'Fields and a window, so one ongoing problem raises one finding: <code>[src, dest]</code> for an hour is at most one finding per source and destination pair per hour.'],
        ['<b>Risk</b>', 'Points it adds to the users and hosts in its result. <b>Risk only</b> adds the points and raises no finding.'],
    ]),
    p('A <code>$field$</code> in the title is filled from the result, so a finding reads <i>Shadow copies deleted on file-01</i>. Each finding also gets an <b>urgency</b>: its severity, one level higher when a critical asset or watchlisted user is involved, and one lower when every known entity is low priority. Priorities come from the <b>Assets &amp; identities</b> page, two CSV files that say which hosts and people matter most: one row per host (with its addresses) or person, and a <code>priority</code> column of <code>low</code>, <code>medium</code>, <code>high</code> or <code>critical</code>. Upload or edit them there; risk scores are multiplied by the same priority (critical &times;2, high &times;1.5, low &times;0.5).'),
    p('One rule of thumb the product cannot enforce for you: a rule that <b>counts</b>, such as ten failures in five minutes, should look back the window plus the schedule (<code>10m</code> every <code>5m</code>), so a burst that spans two runs is counted whole in one instead of half in each. In the detection editor the schedule is the field <b>Run every</b> and the lookback is <b>Search back</b>.'),
])

L2 = '\n'.join([
    p('<b>Detections</b> lists every rule with its last run: Signalith&rsquo;s own built-in detections, and content packs of community rules converted from <a href="https://github.com/SigmaHQ/sigma">Sigma</a> (a shared, vendor-neutral format for detection rules) and from Splunk Security Content. Pack rules are converted and checked, then left off until you turn them on.'),
    shot('detections', 'The Detections page: a list of rules with severity, schedule, last run and whether each is on.', 'The detections list.'),
    p('Start with the pack card&rsquo;s <b>Turn on N starter rules</b>: about 140 high and critical rules that read only what hosts send as installed. <b>Browse rules</b> lists the rest, each tagged with what it needs, such as <b>Needs Sysmon</b> or <b>Needs PowerShell logging</b>. A rule whose data you do not collect is not protection; it is a line on a report.'),
    p('<b>ATT&amp;CK coverage</b> shows the techniques covered by enabled detections, those covered only by disabled ones, and the gaps. Read it honestly: covered means at least one rule looks for one way of doing it, if the data arrives. It is a map of intent, not proof.'),
    '      <h3>Bring in a rule from outside</h3>',
    p('<b>Import rule</b> reads a Sigma rule and converts it to a Signalith query, listing anything it had to approximate. Read those warnings: a rule that converted with a caveat may not mean what its author meant. Imported rules start turned off, so you can test them first.'),
])

L3 = '\n'.join([
    p('Some activity is worth noting but not worth waking someone for: IT running <code>certutil</code> to fetch a tool, one large upload. A detection with risk adds a score to the users and hosts in its result, multiplied by their priority: critical &times;2, high &times;1.5, medium &times;1, low &times;0.5, and a watchlisted user at least &times;1.5.'),
    p('Two <b>risk incident</b> detections then raise findings: one when an object collects 100 or more risk in 24 hours, and one when it shows three or more ATT&amp;CK tactics from three or more detections in seven days. Many small signals about one account add up to one finding worth reading.'),
    p('The <b>Risk</b> page lists who has been collecting risk and from which detections. Risk is stored as events too, in the Risk data model, so <code>datamodel=Risk risk_object=ws-it-02</code> shows every point a host was given and why, including from risk-only rules that never raised a finding.'),
])

L4 = '\n'.join([
    p('A noisy rule trains people to ignore it. The fix is an <b>exception</b>, not switching it off. Decide first, then quiet: open the finding, read the evidence, and only once you are sure it is benign choose <b>More actions &gt; Don&rsquo;t alert on this again</b>.'),
    p('The dialog lists the finding&rsquo;s fields with their values, entities first; it ticks the first one for you, and <b>More fields from the result</b> holds the rest, such as the full command line. Tick exactly what makes this case harmless. Pick how long (24 hours, 7 days, 30 days, or until removed), whether it applies to this detection or more, and write why. It also closes the finding, with the disposition you choose.'),
    '      <h3>Dispositions</h3>',
    table(['Disposition', 'Means', 'Example'], [
        ['<b>True positive</b>', 'It happened, and it is bad.', 'Mimikatz on a finance workstation.'],
        ['<b>Benign true positive</b>', 'It happened as the rule says, and it is fine.', 'A backup job that really does run encoded PowerShell.'],
        ['<b>False positive</b>', 'The rule was wrong: what it describes did not happen.', 'A rule for encoded PowerShell matching the word <i>-enc</i> in a file name.'],
        ['<b>Undetermined</b>', 'You could not tell, and say so.', 'The evidence aged out before anyone looked.'],
    ]),
    p('The exception dialog starts on <b>False positive</b>. For a backup job, change it: the rule was right, and calling it wrong teaches the next person to distrust a rule that works.'),
    why('An exception that is too broad is how real attacks hide. <i>Encoded PowerShell by svc-backup on file-01</i> also silences an attacker who steals that service account, on the file server attackers love most. Match the exact command as well, and that same attacker running anything else still alerts. Give every exception a time limit unless you are sure, and a comment someone else can understand a year later.'),
])

L5 = '\n'.join([
    p('Any search can become a detection with <b>Save as detection</b> on the Search page. Three things happen that are easy to miss: the time picker&rsquo;s range becomes the rule&rsquo;s lookback (Last 30 days makes a 30-day lookback, far too long for a rule that runs every few minutes); <code>earliest=</code> and <code>latest=</code> are taken out of the query, since a detection sets its own time; and the rule is created turned off.'),
    p('Then prove it. <b>Test</b> and <b>Backtest</b> are in the detection editor; <b>Run now</b> is on the detection&rsquo;s panel, beside <b>Edit</b>. They do different things:'),
    table(['Button', 'Searches', 'Raises findings?'], [
        ['<b>Test</b>', 'The lookback only, ending now: the last 10 or 15 minutes for most rules.', 'No'],
        ['<b>Backtest</b>', 'The past 7, 30 or 90 days, with the throttle and exceptions applied. It runs at most 60 searches, so over 30 days each covers 12 hours, far more than the lookback: it shows whether the rule can match, not whether its lookback is right. Shows a count, a bar per search and the newest titles; a counting rule may be marked approximate.', 'No'],
        ['<b>Run now</b>', 'One real run, now.', 'Yes, but never from sample data'],
    ]),
    p('So on the sample, <b>Backtest over 30 days</b> is how you prove a rule. Test will look at the last few minutes and find nothing; Run now and the schedule deliberately leave sample events out, so a rule you turn on today never raises a real finding from the sample. A good rule fires on the attack in a backtest, and stays quiet on the look-alikes: test that too.'),
    shot('detection-backtest', 'The detection editor after a backtest over 30 days: a line saying how many findings it would have raised, a bar for each search, and below it the title, query and schedule of the rule.', 'A backtest shows what a detection would have raised.'),
    '      <h3>When one event is not enough</h3>',
    p('Some behaviour is two events together: an account created, then added to an admin group minutes later. Either alone is routine; together they are a classic way to keep access. <code>transaction</code> groups events that share field values within a time span:'),
    code(CORRELATE, 'Copy the correlation query'),
    p('The two events name the account differently (<code>object</code> on the creation, a directory path in <code>member</code> on the group change), so <code>eval</code> makes one <code>account</code> field from both. Each transaction carries <code>duration</code>, the seconds from first event to last, and <code>eventcount</code>. <code>startswith</code> makes a transaction begin with the creation, so an old account added to two admin groups does not read as a new one. The group list keeps it to admin groups, and is a start, not a complete list: the built-in rule <b>Account added to a privileged group</b> watches more, such as Schema Admins, Backup Operators, <code>sudo</code> and <code>wheel</code>. Without the list, every new hire added to an ordinary group inside ten minutes would raise it, and the sample would never show you, because its new hires join no group. Never fix a rule like this by naming last week&rsquo;s account: a rule that matches <code>svc-helpdesk</code> catches one attacker, once.'),
    note('<b>Late events and missed runs.</b> Signalith re-runs a slot whose events arrived late (up to a day) and catches up after an outage, so a rule is not blind for the minutes a server was down. Events more than a day late are stored but raise nothing; Backtest shows what they would have raised. See <a href="../../docs/detections/#schedules-and-missed-runs">Schedules and missed runs</a>.'),
    '      <h3>Who gets told</h3>',
    p('A finding nobody sees at 3 a.m. is a finding nobody acts on. <b>Settings &gt; Notifications</b> sends findings to Slack, Teams, e-mail or a webhook by rule: from which detections, from what urgency up, and again if nobody picks one up in time. Rules skip sample data unless you tick <b>Include sample data</b>. See <a href="../../docs/notifications/">Notifications</a>.'),
])

QUIZ = [
    ('q1', 'Signalith refuses to save a detection that runs every 15 minutes with a 5-minute lookback. Why is that the right call?',
     ['Ten minutes of every quarter-hour would never be searched by any run.',
      'A short lookback with a long schedule makes the same event raise three findings, one for each run.',
      'OpenSearch cannot run a search over a shorter span of time than the schedule between two runs.',
      'The throttle would never apply.'], 0,
     'Each run only looks back as far as its lookback. With a gap between runs, events in the gap are never looked at, and nothing tells you. Signalith makes that a save error rather than a silent hole.'),
    ('q2', 'A rule counts 10 failures in 5 minutes, runs every 5 minutes and looks back 5 minutes. Failures come at 09:03 to 09:07, two a minute. The runs are at 09:05 and 09:10. What happens?',
     ['No finding: the runs count 4 and 6.',
      'One finding at 09:10, since that run sees all ten of the failures from 09:03 onward.',
      'Two findings, one from each run, because the burst falls on both sides of the 09:05 run.',
      'Signalith refuses to save the rule, since its lookback is not longer than its schedule.'], 0,
     'The burst straddles the run at 09:05, so each run sees only part of it. A lookback of the window plus the schedule (10 minutes) counts it whole in the 09:10 run. Signalith allows the equal lookback, so this one is on you.'),
    ('q3', 'You turn on a pack rule for shadow copy deletion and press <b>Test</b>. The sample&rsquo;s deletion was two days ago. What does Test show, and how do you prove the rule?',
     ['Nothing; a Backtest over 30 days is what proves it.',
      'The deletion: Test searches everything.',
      'Nothing: pack rules skip sample data.',
      'A real finding, because turning a rule on runs it over the past week once before its schedule starts.'], 0,
     'Test searches only the lookback ending now. Backtest replays the schedule over 7, 30 or 90 days without raising anything, and it does include sample data; live runs and Run now leave sample data out.'),
    ('q4', 'A rule with risk 50 fires on <code>dc-01</code>, whose asset priority is critical, and on <code>lab-07</code>, priority low. How much risk does each get?',
     ['<code>dc-01</code> 100, <code>lab-07</code> 25.', '<code>dc-01</code> 50, <code>lab-07</code> 50: priority only sorts.',
      '<code>dc-01</code> 75, <code>lab-07</code> 50.', '<code>dc-01</code> 100, <code>lab-07</code> 50.'], 0,
     'Critical multiplies by two and low by a half, so the same behaviour on the domain controller counts four times as much as on a lab box.'),
    ('q5', 'A vulnerability scanner at 192.0.2.250 keeps tripping the brute force rule every Tuesday night. What is the best fix?',
     ['An exception on this detection for <code>src</code> 192.0.2.250, with a comment and a time limit you will review.',
      'An exception on <b>All detections</b> for 192.0.2.250, so the scanner never raises anything again.',
      'Raise the rule&rsquo;s threshold from 10 failures to 500, above anything the scanner ever reaches.',
      'An exception on this rule for <code>user</code> values the scanner tries, so real users still alert.'], 0,
     'An exception for exactly the scanner on exactly this rule, with a comment and a time limit, keeps the rule watching everything else. Silencing the address everywhere also hides it if it is ever compromised; raising the bar blinds you to real brute force; the scanner tries the same names an attacker would.'),
    ('q6', 'The encoded PowerShell on <code>file-01</code> decodes to a backup command, run by <code>svc-backup</code> from the task scheduler every night. How do you close it?',
     ['Benign true positive, with an exception for that host, account and exact command.',
      'False positive, with an exception for that host and account, as the dialog suggests by default.',
      'True positive, then open a case, since encoded commands from service accounts are how attackers hide.',
      'Benign true positive; except <code>svc-backup</code> everywhere.'], 0,
     'The rule was right: encoded PowerShell did run. It is expected and harmless, which is a benign true positive. Pinning the command line means the same account running anything else still alerts.'),
]

make_module(
    4, 'detections', 'Detections that hold up',
    'A detection is a search that runs on a schedule and raises a finding. Learn how they are built, which to turn on, how risk adds up, how to quiet a noisy rule without blinding it, and how to write one of your own and prove it with a backtest.',
    '2 to 3 hours',
    [('anatomy', 'What a detection is', L1), ('choose', 'Choose what to turn on', L2), ('risk', 'Risk, not just alerts', L3),
     ('tune', 'Quiet a rule without blinding it', L4), ('write', 'Write your own, and prove it', L5)],
    'prove, tune, then write',
    'You will need admin rights. Keep the sample data loaded: its stories are what your rules should catch. Backtest over <b>30 days</b> so it covers the whole sample.',
    [
        ('You read the ATT&amp;CK coverage map', 'And can name three techniques that no enabled rule covers on your install, and say whether you collect the data a rule for each would need.'),
        ('You imported a Sigma rule and backtested it',
         'Download <a href="../files/shadow-copies.yml" download>shadow-copies.yml</a>, a Sigma rule for deleting shadow copies, and bring it in with <b>Import rule</b>. Read the warnings it lists. Open it in the editor and <b>Backtest</b> over 30 days: it should find the deletion on <code>file-01</code>. Leave it off; the built-in rule already covers this.'),
        ('You decided about the encoded PowerShell on <code>file-01</code>, then quieted it narrowly',
         'Decode the command first (below), check its parent program and the account, and only then add the exception: that host, that account and the exact command line, for 7 days, with a comment saying why. Close it as <b>Benign true positive</b>, not the dialog&rsquo;s default.'),
        ('You wrote a detection for a new admin account, and proved it',
         'The behaviour: an account is created and added to an admin group within 10 minutes. The built-in rules <code>change-account-created</code> and <code>change-admin-group-add</code> each see one half; yours joins them. Start from the correlation query in lesson 4.5, save it as a detection, and set its lookback to at least the 10-minute span plus the schedule (15 minutes on a 5-minute schedule), or a pair that straddles two runs is missed. A Backtest cannot show that mistake, so get it right by the numbers, then <b>Backtest</b> over 30 days. It should raise exactly one finding, on <code>dc-01</code>, though that domain controller creates new accounts all week.'),
        ('You sent findings somewhere a person would see them', 'Add a notification rule for high urgency and up to a channel you can read (an e-mail address or a webhook of your own), and send it a test.'),
    ],
    'read the rules and their findings',
    'Some answers are on the detections, some on findings or the Risk page, one comes from your own rule&rsquo;s query, and one needs you to decode something. Decode on your own computer, never on a website: evidence pasted into an online tool has left your hands. In PowerShell, <code>[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String(\'...\'))</code>; on Linux or macOS, <code>echo \'...\' | base64 -d | iconv -f UTF-16LE</code>. PowerShell&rsquo;s <code>-enc</code> is base64 of UTF-16LE text.',
    [
        ('What severity does the built-in shadow copy detection have? (Not the Sigma file&rsquo;s level.)', 'word', ['critical'], 'a severity'),
        ('The password spray detection fires when one source fails against at least how many different accounts?', 'number', ['5'], 'a number'),
        ('On how many hosts does the trojan outbreak finding say the malware was found?', 'number', ['4'], 'a number'),
        ('The encoded PowerShell on <code>file-01</code> is benign. Decode it: which command does it run?', 'word', ['Get-BackupJob'], 'a command'),
        ('IT downloaded a tool with certutil on <code>ws-it-02</code>. It raised no finding, but one detection added risk for it. What is that detection&rsquo;s ID?', 'text', ['endpoint-lolbin-download'], 'a detection ID'),
        ('Run your rule&rsquo;s query in Search over the last 30 days. What is <code>duration</code>, the seconds between the account&rsquo;s creation and its addition to Domain Admins?', 'number', ['90'], 'a number of seconds'),
    ],
    QUIZ,
    ('investigate', 'Module 5: Investigate and respond', 'From one finding to the whole incident.'),
    'How detections work, which to turn on, Sigma import, risk, exceptions that do not blind you, and writing a correlation rule you prove with a backtest. Module 4 of the free Signalith Fundamentals course.',
    hint='Check that the time range covers the whole sample (Last 30 days), then go back to the evidence.')
