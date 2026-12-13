# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Module 6: Run it safely."""
from learnlib import DC, code, make_module, note, p, shot, steps, table, ul, why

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
    shot('users', 'Settings &gt; Users: a list of accounts with their role, two-step sign-in state and last sign-in.', 'Roles on Settings &gt; Users.'),
    note('<b>The way back in.</b> If every admin is locked out, run <code>signalith passwd</code> on the server and restart it: setting the built-in admin&rsquo;s password from the server turns it on again. On the quick start: <code>' + DC + ' exec signalith signalith passwd</code>, then <code>' + DC + ' restart signalith</code>. This is your break-glass procedure: whoever can run commands on the server can always get in, which is one more reason to guard the server itself.', 'i-lock'),
])

L2 = '\n'.join([
    p('<b>Require two-step sign-in</b> on the Settings page decides who must use a second factor: <code>off</code>, <code>admins</code> (the default) or <code>everyone</code>. For a SIEM, choose everyone: an analyst account can read every event on the network. Each person enrols an authenticator app or a passkey, and keeps the recovery codes Signalith gives them somewhere other than the device. People who sign in with single sign-on get their second step from the identity provider instead.'),
    p('A new password must be at least 15 characters and not one of about 100,000 common passwords. Repeated wrong passwords slow down and then refuse whoever is guessing, without locking the real owner out of their own account. An optional <b>sign-in notice</b> shows your organisation&rsquo;s terms before anyone signs in.'),
])

L3 = '\n'.join([
    p('Signalith writes an <b>audit line</b> for every change: sign-ins and failed sign-ins, users and roles, settings, tokens, response actions, triage, cases, detections and their exceptions, and every search someone runs. Each line goes to the server&rsquo;s log, marked <code>audit=true</code>, and to OpenSearch, chained and signed. A server that uses OpenSearch counts as a cluster of one, so the quick start does this too, once its first start has finished setting up. The <b>Audit</b> tab of <b>Settings</b> searches the lines in OpenSearch, and <b>Check integrity</b> proves no line in a range was changed or removed.'),
    shot('audit', 'Settings &gt; Audit: a list of audit lines with time, who, what changed and from which address.', 'The audit log records who changed what.'),
    p('A sign-in line looks like this, and every field means something:'),
    code('level=INFO msg="signed in" audit=true user=amira role=analyst source=local client=192.0.2.14 method=session mfa=app', 'Copy the example audit line'),
    p('Keep a second copy outside OpenSearch too. An attacker with admin rights in OpenSearch, or a restore from a backup, can take lines out of it; the server&rsquo;s log is the other witness. The container&rsquo;s log is a poor one: it is capped in size, every search adds a line, and Docker deletes it when the container is recreated, as an upgrade does. For a real install, send the server&rsquo;s log somewhere an attacker in Signalith cannot reach. And turn on <b>audit alerts</b> (on <b>Settings &gt; Notifications</b>) for the lines that matter most, such as the built-in admin signing in, lockouts, and changes to users and settings, so you hear about them as they happen.'),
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
        f'<p><b>Upgrade.</b> On the quick start, <code>git pull</code>, then the <code>up -d</code> line. If <code>git pull</code> refuses because you changed a file it updates, such as the port lines in <code>deploy/docker/docker-compose.yml</code> or <code>deploy/docker/signalith.yaml</code>, run <code>git stash</code>, <code>git pull</code>, then <code>git stash pop</code>, and fix any lines it reports as a conflict. Before <code>up -d</code>, check the port lines you bound in module 1 still start with <code>127.0.0.1:</code> and your settings are still there: a change dropped this way, such as a port bind or <code>plaintext_ingest: deny</code>, silently loosens the install.</p>',
        '<p><b>Check Health</b> afterwards, and re-run the security check.</p>',
    ]),
    p('<b>Retention</b>, on the <b>Data retention</b> tab of Settings, decides how long each category of events is kept, how large it may grow, and whether old days are archived, encrypted, before they are deleted. How long is a question of what you need, not of disk: long enough to investigate an intrusion found months late, as long as any law or contract you are under says, and no longer than you need personal data. The dialog shows what saving would delete before you save.'),
])

QUIZ = [
    ('q1', 'A new team lead wants to see the dashboards and read findings, and will never triage. Which role?',
     ['Viewer: they can search and read everything they need, and change nothing.',
      'Analyst, so that they can comment on findings if they ever want to.',
      'Admin, so that they never have to ask anyone for access to a page.',
      'Analyst, with a note to move them to Viewer if they never triage.'], 0,
     'Least privilege limits what a phished or careless account can do. A Viewer can read findings and dashboards; the extra rights of an Analyst would only widen what a stolen session could change.'),
    ('q2', 'The built-in admin is off, and your only other local admin has lost their phone with the authenticator on it. What gets you back in?',
     ['<code>signalith passwd</code> on the server, then a restart, turns the built-in admin back on.',
      'Nothing: with the built-in admin off and the phone gone, the install has to be rebuilt from a backup.',
      'Signing in as the built-in admin with its first password, which keeps working while the account is off.',
      'Ask an Analyst to turn it back on.'], 0,
     'It turns the built-in admin on again with a new password. Whoever can run commands on the server can always get in, by design. Recovery codes would have been the easier way; the server command is the break-glass. Analysts cannot change users.'),
    ('q3', 'You took a volume copy backup and put the five <code>.tar.gz</code> files on a USB drive. What is true about the master key?',
     ['It is in the <code>signalith-data</code> copy: guard the drive like the key.',
      'It is in none of the files.',
      'It is in <code>signalith-backup.master-key.zip</code>, next to the other files on the drive.',
      'A restore makes a new one anyway.'], 0,
     'The volume copy is the whole state folder, keys included. Only <code>signalith backup</code> writes the master key to a file of its own that you can keep apart.'),
    ('q4', 'You restore yesterday&rsquo;s backup, and <code>signalith audit verify</code> reports a signed record of audit lines lost to the restore. Tampering?',
     ['Expected, if the lost lines fall between the snapshot and the backup. Note it.',
      'Tampering: <code>audit verify</code> only reports lost lines when someone has edited the log file.',
      'A sign the restore failed, so restore again from an older backup until verify reports nothing lost.',
      'Nothing to note, since audit lines are never part of a backup and verify always reports a gap.'], 0,
     'The snapshot and the backup are taken a little apart, and the lines written in between are not in the snapshot; the restore names them instead of pretending. Lines written after the backup are not named at all, which is why the server&rsquo;s log is kept as a second witness. A gap anywhere else would deserve a hard look.'),
    ('q5', 'An admin who made an API token for a reporting script leaves, and you turn their account off. What happens to the script?',
     ['It keeps working: the token is an account of its own until you revoke it.',
      'It stops at once, because each token is signed by the account that made it and checked on every call.',
      'It keeps working for 30 days, then stops when the account that made the token is finally deleted.',
      'It stops after the next restart.'], 0,
     'API tokens are accounts of their own. Turning off an admin who made tokens that still work writes an audit record naming them, so you can decide. Offboarding a person includes their tokens.'),
    ('q6', 'Before running <code>git pull</code> to upgrade the quick start, what should you have done?',
     ['Read the release notes, and backed up both halves so a failed upgrade is a restore.',
      'Run <code>docker compose down -v</code>, so that the new version starts from a clean slate.',
      'Removed the sample data first.',
      'Turned two-step sign-in off.'], 0,
     'Release notes say what changes and what to do first; a backup of both halves means anything that goes wrong can be undone with a restore. <code>down -v</code> would delete every volume.'),
    ('q7', 'On <b>Data retention</b>, you lower the firewall category from 90 days to 30 and press Save. What happens to the events from 31 to 90 days ago?',
     ['They go in a retention run that starts as you save.',
      'Nothing until the nightly retention run, so you can still change your mind until tomorrow morning.',
      'They stay: a shorter policy applies only to events that arrive after you saved it.',
      'They move to a recycle bin on the Data retention tab for 30 days.'], 0,
     'Changes apply at once: saving starts a retention run, and the dialog listed what it would delete, archive or compact before it asked you again. Archive first if you might need them, and decide on retention before you need the data, not after.'),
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
         'On <b>Settings &gt; Audit</b>, find the Analyst&rsquo;s first <code>signed in</code> line and the line written when you turned the built-in admin off, then run <b>Check integrity</b> over today. Then find the same two in the server&rsquo;s log, the second witness: <code>' + DC + ' logs signalith | grep \'audit=true\'</code> (PowerShell: <code>Select-String \'audit=true\'</code> in place of <code>grep</code>). If the Audit page says the records are not kept in OpenSearch yet, the log is where they are.'),
        ('You turned on audit alerts and re-ran the security check', 'On <b>Settings &gt; Notifications</b>, turn on the audit alert for the built-in admin signing in. Then open the security check from module 1 and compare: what changed, and what is still open?'),
        ('You read what a retention change would delete, and did not save it', 'On <b>Data retention</b>, open one category and lower how long it is kept. Read what the dialog says saving would delete, then <b>cancel</b>: saving deletes at once, in a retention run that starts as you save. Doing this before the backup keeps the drill honest.'),
        ('You proved a revoked token is refused', 'Make an agent token named <code>m6-revoke</code> and revoke it at once. Then run module 2&rsquo;s send line with that token, and read what <code>curl</code> says. Nothing is stored: the server refuses the token before it reads a line, so your module 2 data is not sent twice.'),
        ('You took a backup of both halves', 'First, if an <code>opensearch-snapshots</code> folder is left from an earlier try, delete it: copying into an existing folder nests the snapshots one level too deep. Then run these in the Signalith folder (they work in PowerShell too). Put <code>signalith-backup.master-key.zip</code> in a password manager or another drive, apart from the rest.', code(BACKUP, 'Copy the backup commands')),
        ('You changed something the backup does not have', 'Add a note to your module 5 case saying <i>written after the backup</i>, and create a user named <code>restore-test</code>. After the restore, both should be gone.'),
        ('You restored it, and proved what came back and what did not',
         'This restores over your only install. For a safety net, take a volume copy first (<a href="../../docs/backup/#copy-the-volumes">Copy the volumes</a> in the backup guide), which brings everything back if the drill goes wrong. Check the zip, the key file and the snapshots folder are there and not empty. Then, with <code>&lt;name&gt;</code> from the list command:', code(RESTORE, 'Copy the restore commands')
         + '<p class="task__sub">Sign in. Your case is there without the late note, <code>restore-test</code> is gone, Health shows nothing red. Run <code>' + DC + ' exec signalith signalith audit verify</code>. A restore writes a signed <code>audit.lost</code> line naming the audit lines written between the snapshot and the backup: often none, since you ran them seconds apart. The lines for what you did after the backup, such as creating <code>restore-test</code>, are simply gone from OpenSearch, with no record there; look for them in the server&rsquo;s log, which the restore did not touch. That is why the log is the second witness.</p>'),
    ],
    'what the lab produced',
    'Every answer is in what your own install showed during the tasks above: its audit lines and the reply to the revoked token. The lessons do not print them.',
    [
        ('When the Analyst chose its own password at its first sign-in, which audit message was written?', 'text', ['password changed'], 'a message, in its words'),
        ('When the Analyst set up two-step sign-in, which audit message was written?', 'text', ['two-step sign-in turned on'], 'a message, in its words'),
        ('Which audit message was written when you turned the built-in admin off?', 'text', ['user disabled'], 'a message, in its words'),
        ('That line also counts the sign-in sessions the change closed. What is that field called?', 'word', ['sessions_ended'], 'a field name'),
        ('With what HTTP status code was the send with the revoked token refused?', 'number', ['401'], 'a number'),
    ],
    QUIZ,
    None,
    'Least privilege, two-step sign-in, break-glass recovery, the audit log, backups you have restored, tokens and keys, upgrades and retention. Module 6 of the free Signalith Fundamentals course.',
    hint='Go back to what your own install shows: the audit lines, the files and the command output.')
