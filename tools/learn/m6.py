# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Module 6: Run it safely."""
from learnlib import DC, code, make_module, note, p, steps, table, ul, why

BACKUP = (f'{DC} exec opensearch sh snapshot.sh create\n'
          f'{DC} exec signalith signalith backup -o /var/lib/signalith/signalith-backup.zip\n'
          f'{DC} cp signalith:/var/lib/signalith/signalith-backup.zip .\n'
          f'{DC} cp signalith:/var/lib/signalith/signalith-backup.master-key.zip .\n'
          f'{DC} exec signalith rm /var/lib/signalith/signalith-backup.zip /var/lib/signalith/signalith-backup.master-key.zip\n'
          f'{DC} cp opensearch:/usr/share/opensearch/snapshots ./opensearch-snapshots')

RESTORE = (f'{DC} stop signalith\n'
           f'{DC} cp ./opensearch-snapshots/. opensearch:/usr/share/opensearch/snapshots/\n'
           f'{DC} exec -u 0 opensearch chown -R 1000:1000 /usr/share/opensearch/snapshots\n'
           f'{DC} exec opensearch sh snapshot.sh list\n'
           f'{DC} exec opensearch sh snapshot.sh restore &lt;name&gt;\n'
           f'{DC} run --rm --no-deps --user 0 --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER -v "${{PWD}}:/backup" signalith restore -yes -master-key /backup/signalith-backup.master-key.zip /backup/signalith-backup.zip\n'
           f'{DC} up -d\n'
           f'{DC} exec signalith signalith cluster accept-restore -yes')

L1 = '\n'.join([
    p('Signalith has three roles, each able to do everything the one before can:'),
    table(['Role', 'Can'], [
        ['<b>Viewer</b>', 'Search, read findings, cases and dashboards. Changes nothing.'],
        ['<b>Analyst</b>', 'Also triage findings, work cases, and run response actions.'],
        ['<b>Admin</b>', 'Also change detections, data sources, users and settings.'],
    ]),
    p('Give each person their own account with the lowest role that does their job. With many people, sign them in through your directory or single sign-on, so leavers lose access when they leave.'),
    p('Once you have an admin account of your own, turn the built-in <code>signalithadmin</code> off: a shared, well-known account name is the first one an attacker tries, and a shared account makes the audit log say nothing about who did what. On <b>Settings &gt; Users</b>: <b>Actions</b> on its row, then <b>Turn off</b>, signed in as your own admin. It only turns off while another enabled <b>local</b> admin exists; directory and single sign-on admins do not count, since their role can change outside Signalith.'),
    note('<b>The way back in.</b> If every admin is locked out, run <code>signalith passwd</code> on the server and restart it: setting the built-in admin&rsquo;s password from the server turns it on again. On the quick start: <code>' + DC + ' exec signalith signalith passwd</code>, then <code>' + DC + ' restart signalith</code>. This is your break-glass procedure: whoever can run commands on the server can always get in, which is one more reason to guard the server itself.', 'i-lock'),
])

L2 = '\n'.join([
    p('<b>Require two-step sign-in</b> on the Settings page decides who must use a second factor: <code>off</code>, <code>admins</code> (the default) or <code>everyone</code>. For a SIEM, choose everyone: an analyst account can read every event on the network. Each person enrols an authenticator app or a passkey, and keeps the recovery codes Signalith gives them somewhere other than the device. People who sign in with single sign-on get their second step from the identity provider instead.'),
    p('A new password must be at least 15 characters and not one of about 100,000 common passwords. Repeated wrong passwords slow down and then refuse whoever is guessing, without locking the real owner out of their own account. An optional <b>sign-in notice</b> shows your organisation&rsquo;s terms before anyone signs in.'),
])

L3 = '\n'.join([
    p('Signalith writes an <b>audit line</b> for every change: sign-ins and failed sign-ins, users and roles, settings, tokens, response actions, triage, cases, detections and their exceptions, and every search someone runs. On a server of its own they are in the server&rsquo;s log, marked <code>audit=true</code>. When the server keeps its audit records in OpenSearch, which a server shares with others, the <b>Audit</b> tab of <b>Settings</b> searches them, and <b>Check integrity</b> proves no line in a range was changed or removed.'),
    p('A sign-in line looks like this, and every field means something:'),
    code('level=INFO msg="signed in" audit=true user=amira role=analyst source=local client=192.0.2.14 method=session mfa=app', 'Copy the example audit line'),
    p('The container&rsquo;s log is not a safe place to keep these: it is capped in size, every search adds a line, and Docker deletes it when the container is recreated, as an upgrade does. For a real install, send the server&rsquo;s log somewhere an attacker in Signalith cannot reach. And turn on <b>audit alerts</b> (on <b>Settings &gt; Notifications</b>) for the lines that matter most, such as the built-in admin signing in, lockouts, and changes to users and settings, so you hear about them as they happen.'),
    why('If an attacker gets into the SIEM, the first thing they want is to switch off the detection that would catch them and hide that they did. Audit lines, kept where an attacker cannot quietly edit them, and alerts on the ones that matter, are how you find out.'),
])

L4 = '\n'.join([
    p('Signalith keeps its data in two halves, and a backup needs both, taken at about the same time:'),
    table(['Half', 'Holds', 'Backed up by'], [
        ['<b>OpenSearch</b>', 'Events, findings, cases, users, agent tokens, threat intel feeds', 'An OpenSearch snapshot'],
        ['<b>Signalith&rsquo;s own files</b>', 'Settings, detections, dashboards, certificates, keys', '<code>signalith backup</code>'],
    ]),
    p('The quick start offers two methods. <b>Copy the volumes</b> stops everything for a minute and copies the Docker volumes whole: simple, but the copy of <code>signalith-data</code> contains the master key, so that backup must itself be stored like a key. <b>While Signalith runs</b> takes a snapshot and runs <code>signalith backup</code>, which writes the master key to a file of its own, <code>signalith-backup.master-key.zip</code>, for you to keep apart. The course uses the second.'),
    p('The <b>master key</b> encrypts the secrets Signalith stores: passwords for directories and integrations, webhook headers, AI keys. A backup and its key together are a gift to whoever steals them; keep the key in a password manager, not next to the backup. And a backup you have never restored is a hope, not a backup. A restore needs the same Signalith version or newer, and a <b>restore drill</b> on a schedule is how you find out what you forgot before an incident does.'),
])

L5 = '\n'.join([
    p('Senders and tools hold keys to your SIEM. Know what each one can do if it leaks:'),
    table(['Key', 'If it leaks', 'What to do'], [
        ['<b>Agent token</b>', 'Whoever holds it can send events in its name, including fake ones.', 'Revoke it under <b>Add data &gt; Agent tokens</b>; senders using it are refused at once. Make a token per group of senders, so one leak is one revoke.'],
        ['<b>API token</b>', 'Whoever holds it acts with its role. It is an account of its own: it keeps working when the admin who made it is turned off.', 'Give it the lowest role and an expiry; revoke it on the API tokens tab.'],
        ['<b>Master key</b>', 'With a stolen backup, every stored secret can be read.', '<code>signalith secrets rotate-master</code> makes a new one. Changing a key revokes nothing by itself: also change the secrets it protected.'],
    ]),
    p('Keep the web port, 9000, away from the networks agents send from: agents need only 7779. And watch Signalith itself. The <b>Health</b> page shows OpenSearch, disks, ingest and detection runs; <b>scheduled snapshots</b> (see the <a href="../../docs/backup/#scheduled-snapshots">backup guide</a>) make backups happen without you.'),
    '      <h3>Upgrades and retention</h3>',
    steps([
        '<p><b>Read the release notes</b> first; they say what changes and anything to do before upgrading.</p>',
        '<p><b>Back up both halves</b> (lesson 6.4). An upgrade that goes wrong is a restore.</p>',
        f'<p><b>Upgrade.</b> On the quick start, <code>git pull</code>, then the <code>up -d</code> line. If <code>git pull</code> refuses because you changed <code>deploy/docker/signalith.yaml</code>, run <code>git stash</code> and pull again, then put your changes back by hand: a setting dropped this way, such as <code>plaintext_ingest: deny</code>, silently loosens the install.</p>',
        '<p><b>Check Health</b> afterwards, and re-run the security check.</p>',
    ]),
    p('<b>Retention</b>, on the <b>Data retention</b> tab of Settings, decides how long each category of events is kept, how large it may grow, and whether old days are archived, encrypted, before they are deleted. How long is a question of what you need, not of disk: long enough to investigate an intrusion found months late, as long as any law or contract you are under says, and no longer than you need personal data. The dialog shows what saving would delete before you save.'),
])

QUIZ = [
    ('q1', 'A new team lead wants to see the dashboards and read findings, and will never triage. Which role?',
     ['Viewer: they can search and read everything they need, and change nothing.',
      'Analyst, so they can comment on findings if they ever want to.',
      'Admin, so they never have to ask anyone for access to a page.',
      'No account: share the dashboards with them as exported PDF reports instead.'], 0,
     'Least privilege limits what a phished or careless account can do. A Viewer can read findings and dashboards; the extra rights of an Analyst would only widen what a stolen session could change.'),
    ('q2', 'The built-in admin is off, and your only other local admin has lost their phone with the authenticator on it. What gets you back in?',
     ['<code>signalith passwd</code> on the server, then a restart: it turns the built-in admin on again with a new password.',
      'Nothing: with the built-in admin off and the phone gone, the install must be rebuilt.',
      'Signing in as the built-in admin with its first password, which still works while it is off.',
      'Asking an Analyst to turn the built-in admin back on from the Users page.'], 0,
     'Whoever can run commands on the server can always get in, by design. Recovery codes would have been the easier way; the server command is the break-glass. Analysts cannot change users.'),
    ('q3', 'You took a volume copy backup and put the five <code>.tar.gz</code> files on a USB drive. What is true about the master key?',
     ['It is inside the <code>signalith-data</code> copy, so the drive must be guarded like the key itself.',
      'It is not in any of the files, because Signalith never writes the master key to a volume.',
      'It is in <code>signalith-backup.master-key.zip</code> next to the other files on the drive.',
      'It does not matter, because a restore makes a new master key automatically.'], 0,
     'The volume copy is the whole state folder, keys included. Only <code>signalith backup</code> writes the master key to a file of its own that you can keep apart.'),
    ('q4', 'You restore yesterday&rsquo;s backup, and <code>signalith audit verify</code> reports audit lines lost since the snapshot. Tampering?',
     ['Expected: lines written after the snapshot are not in it. Check that the gap matches the snapshot&rsquo;s time, and note it.',
      'Tampering: <code>audit verify</code> only reports lost lines when someone edited the log.',
      'A sign the restore failed, so restore again from an older backup until it reports nothing.',
      'Nothing to note, since audit lines are not part of a backup at all.'], 0,
     'A restore goes back to the moment of the snapshot, so the audit trail after it is missing by design, and verify says so instead of pretending. Lost lines at any other time would deserve a hard look.'),
    ('q5', 'An admin who made an API token for a reporting script leaves, and you turn their account off. What happens to the script?',
     ['It keeps working: API tokens are accounts of their own. Revoke the token if it should stop.',
      'It stops at once, because tokens are signed by the account that made them.',
      'It keeps working for 30 days, then stops when the token&rsquo;s owner is deleted.',
      'It stops, but only after Signalith restarts and reloads its users.'], 0,
     'Turning off an admin who made tokens that still work writes an audit record naming them, so you can decide. Offboarding a person includes their tokens.'),
    ('q6', 'Before running <code>git pull</code> to upgrade the quick start, what should you have done?',
     ['Read the release notes and backed up both halves, so a failed upgrade is a restore.',
      'Run <code>docker compose down -v</code>, so the new version starts from a clean slate.',
      'Removed the sample data, because upgrades refuse to run while it is loaded.',
      'Turned two-step sign-in off, because upgrades reset the authenticator enrolments.'], 0,
     'Release notes say what changes and what to do first; a backup of both halves means anything that goes wrong can be undone. <code>down -v</code> would delete every volume.'),
]

make_module(
    6, 'run-safely', 'Run it safely',
    'A SIEM holds the record of everything, which makes it a target. Give people only the access they need, know who did what, keep backups you have actually restored, look after the keys, and upgrade without losing anything.',
    '2 to 3 hours',
    [('roles', 'Least privilege', L1), ('signin', 'Protect the way in', L2), ('audit', 'Know who did what', L3),
     ('backup', 'A backup you have restored', L4), ('upkeep', 'Keys, upgrades and retention', L5)],
    'lock it down, then prove you can recover',
    'You will change users and restore a backup. Do it on your practice install only, and in this order.',
    [
        ('You made an Analyst account and signed in as it',
         'On <b>Settings &gt; Users</b>, add one with role Analyst and a temporary password of at least 15 characters; it must choose its own at first sign-in. Signed in as it: the Settings menu and the Users page are gone (try opening <code>#users</code> in the address bar), detections are read-only, and you can still triage a finding.'),
        ('Two-step sign-in is required for everyone', 'Set <b>Require two-step sign-in</b> to <code>everyone</code>, then sign in as the Analyst and see it ask to enrol. Save its recovery codes.'),
        ('You made your own admin and turned off the built-in admin', 'A local admin with two-step sign-in. Signed in as it, turn <code>signalithadmin</code> off.'),
        ('You recovered from a lock-out on purpose', 'Run the <code>signalith passwd</code> line from lesson 6.1 and restart. Sign in as <code>signalithadmin</code> to prove it is back, then, signed in as your own admin again, turn it off once more.'),
        ('You found your own actions in the audit lines',
         'If <b>Settings</b> has an <b>Audit</b> tab on your install, use it and run <b>Check integrity</b>. If not, read the server log: <code>' + DC + ' logs signalith | grep \'audit=true\'</code> (PowerShell: <code>Select-String \'audit=true\'</code> in place of <code>grep</code>; on a Linux package, <code>sudo journalctl -u signalith | grep \'audit=true\'</code>). Find the Analyst&rsquo;s <code>signed in</code> line and the line written when you turned the built-in admin off.'),
        ('You turned on audit alerts and re-ran the security check', 'On <b>Settings &gt; Notifications</b>, turn on the audit alert for the built-in admin signing in. Then open the security check from module 1 and compare: what changed, and what is still open?'),
        ('You set a retention policy and read what it would delete', 'On <b>Data retention</b>, open one category and lower how long it is kept. Read what the dialog says saving would delete, then cancel.'),
        ('You took a backup of both halves', 'Run these in the Signalith folder (they work in PowerShell too). Put <code>signalith-backup.master-key.zip</code> in a password manager or another drive, apart from the rest.', code(BACKUP, 'Copy the backup commands')),
        ('You changed something the backup does not have', 'Add a note to your module 5 case saying <i>written after the backup</i>, and create a user named <code>restore-test</code>. After the restore, both should be gone.'),
        ('You restored it, and proved what came back and what did not',
         'Check the zip, the key file and the snapshots folder are there and not empty first. Then, with <code>&lt;name&gt;</code> from the list command:', code(RESTORE, 'Copy the restore commands')
         + '<p class="task__sub">Sign in. Your case is there without the late note, <code>restore-test</code> is gone, Health shows nothing red. If your install keeps its audit records in OpenSearch (it has the Audit tab), run <code>' + DC + ' exec signalith signalith audit verify</code>: it reports the audit lines lost since the snapshot. The knowledge check asks why that is expected.</p>'),
    ],
    'what the lab produced',
    'Every answer comes from your install after the lab, not from the lessons.',
    [
        ('On the Analyst&rsquo;s <code>signed in</code> audit line, what is the value of <code>role</code>?', 'word', ['analyst'], 'a value'),
        ('On that line, what is the value of <code>mfa</code>?', 'word', ['app', 'passkey'], 'a value'),
        ('Which audit message was written when you turned the built-in admin off?', 'text', ['user disabled'], 'a message'),
        ('Which file did <code>signalith backup</code> write the master key to?', 'file', ['signalith-backup.master-key.zip'], 'a file name'),
        ('Which <code>signalith cluster</code> command told the restored server that the older shared settings are wanted?', 'text', ['accept-restore', 'signalith cluster accept-restore', 'cluster accept-restore', 'signalith cluster accept-restore -yes'], 'a command'),
    ],
    QUIZ,
    None,
    'Least privilege, two-step sign-in, break-glass recovery, the audit log, backups you have restored, tokens and keys, upgrades and retention. Module 6 of the free Signalith Fundamentals course.')
