# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
"""Module 3: Search like an analyst."""
from learnlib import code, make_module, note, p, shot, table, ul, why

L1 = '\n'.join([
    p('On <b>Search</b>, select <b>Write query</b> and type a question in plain English, such as <i>top 10 users with failed logins in the last 30 days</i>. Signalith writes the query, runs it, and lists how it read each phrase. Words it did not understand are listed, never guessed at, and a question less than 80% understood is shown with its query but not run until you check it. When an admin has set up an AI model, a <b>Use AI</b> switch lets the model write the query instead; the rules for checking it are the same.'),
    p('Use it as a teacher, not a crutch. The answer is only as good as the query, and the query is right there. Here is why you read it. Ask <i>top 10 users with failed logins this week</i> and you get:'),
    code('datamodel=Authentication action=failure earliest=@w\n| top limit=10 user', 'Copy the query Ask wrote'),
    p('<code>earliest=@w</code> means since the start of this week, and weeks start on Sunday. Asked on a Monday morning, &ldquo;this week&rdquo; is a day and a half, and an attack from Friday is not in it, whatever the time picker says, because a time in the query overrides the picker. The query was a faithful reading of your words; your words were not what you meant.'),
])

L2 = '\n'.join([
    p('A query is a <b>search</b> that picks events, then <b>commands</b>, each after a <code>|</code>, that reshape them:'),
    code('datamodel=Authentication action=failure src!="-"\n| stats count, dc(user) as users by src\n| where count &gt;= 10\n| sort -count', 'Copy the example query'),
    ul([
        '<code>datamodel=Authentication</code> picks one data model; leave it out to search everything.',
        '<code>field=value</code> matches exactly, ignoring case; <code>field=val*</code> takes wildcards; <code>src=192.0.2.0/24</code> takes an address range.',
        '<code>field!=value</code> needs the field to be there with another value. <code>NOT field=value</code> also keeps events that have no such field. Here <code>src!="-"</code> leaves out Windows sign-ins at the keyboard, which have no source address and are written as <code>-</code>: on the sample they would be the top row and hide the attacker.',
        'A bare <code>word</code> searches the raw event text for a whole word, or the start of a dotted name: <code>mimikatz</code> finds <code>mimikatz.exe</code>, but <code>katz</code> does not. Wildcards (<code>*katz*</code>) reach inside words, more slowly.',
        '<code>NOT</code>, <code>OR</code> and brackets combine terms. In a search, as in SPL, <code>OR</code> binds tighter than the implicit AND: <code>datamodel=Web status=500 OR status=503</code> is Web events with either status. When in doubt, add brackets.',
    ]),
    '      <h3>Time</h3>',
    ul([
        'The time picker sets the range; <code>earliest=</code> and <code>latest=</code> in the query override it. <code>earliest</code> is included and <code>latest</code> is not.',
        '<code>@</code> snaps to the start of a unit: <code>-7d@d</code> is midnight seven days ago, <code>@d</code> is midnight today, <code>@w</code> the start of this week (Sunday). So <code>earliest=-1d@d latest=@d</code> is all of yesterday and none of today.',
        'Search shows times in your browser&rsquo;s time zone, and <code>@d</code> snaps to your midnight. Detections run in UTC. The same &ldquo;yesterday&rdquo; can differ by hours between the two; that is worth knowing before you compare a search with a finding.',
    ]),
    '      <h3>Find your fields</h3>',
    p('Every data model has its own fields, and you cannot query a field you do not know exists. The sidebar beside the results lists the fields of what you found, with their top values: click one. Or let the data tell you: <code>datamodel=Network_Resolution | fieldsummary maxvals=5</code> lists every field with counts and examples. The <a href="../../docs/query-language/">query language reference</a> lists every command.'),
    shot('search', 'The Search page: a query, a table of results, and at the side the fields found with their top values.', 'Search: the query, its results, and the fields found.'),
    note('<b>Coming from SPL?</b> The language reads like Splunk&rsquo;s SPL but is Signalith&rsquo;s own. The <a href="../../docs/compatibility/">compatibility page</a> lists what works the same, what differs and what is missing. Signalith is an independent project, not affiliated with Splunk.'),
])

L3 = '\n'.join([
    p('Most questions an analyst asks are counts: how many, how many different, which most, when. These commands do most of the work:'),
    table(['Command', 'Does', 'Example'], [
        ['<code>stats</code>', 'Counts <code>by</code> one or more fields: <code>count</code>, <code>dc()</code> for distinct values, <code>sum()</code>, <code>avg()</code>, <code>values()</code>, <code>min(_time)</code>.', '<code>stats dc(user) as accounts by src</code>'],
        ['<code>where</code>', 'Keeps the counted rows that pass a test. Here <code>AND</code> binds tighter than <code>OR</code>, the opposite of a search, so use brackets.', '<code>where accounts &gt;= 5</code>'],
        ['<code>sort</code>, <code>head</code>', 'Orders rows, and keeps the first few.', '<code>sort -count | head 5</code>'],
        ['<code>top</code>, <code>rare</code>', 'Shortcuts for the most and least common values.', '<code>top limit=10 user</code>'],
        ['<code>timechart</code>', 'Counts over time, in buckets you choose.', '<code>timechart span=1h count by dest</code>'],
        ['<code>table</code>, <code>fields</code>', 'Picks the columns you want to see.', '<code>table _time, user, src, dest</code>'],
        ['<code>dedup</code>', 'Keeps the first event for each value.', '<code>dedup user</code>'],
        ['<code>eval</code>', 'Makes a new field from others.', '<code>eval mb=round(bytes_out/1048576)</code>'],
    ]),
    p('Two limits to know. An event search without <code>stats</code> returns the newest 100 events: if you need all of them, count them instead of scrolling. And a search that would read too much is marked <b>Sampled</b>, meaning it saw only the newest events: narrow it before you trust its numbers.'),
    p('<b>Explain</b> turns any query into plain-English steps and shows the OpenSearch request it runs. When a result surprises you, Explain is the first place to look: the query usually says something other than what you meant.'),
    shot('search-explain', 'The Explain panel on the Search page: the query broken into numbered plain-English steps, with the OpenSearch request below.', 'Explain walks through a query one command at a time.'),
])

L4 = '\n'.join([
    p('Investigation is a chain of small questions, each answered from the last. Click a field in the sidebar for its top values, or click any cell in the results to filter to it, exclude it, count by its field, or chart it over time.'),
    p('The most useful pivot is the entity: an address, a host, an account. Search for the value alone, with no data model, and you find every event whose text contains it, whatever sent it. Data models make the next step easy: a source address is <code>src</code> whether it came from Windows, Linux or a network sensor, so one <code>stats count by datamodel, sourcetype</code> shows where the entity has been.'),
    p('Remember the name and the address from module 1. Network sensors, DNS servers and firewalls see a workstation&rsquo;s <b>address</b>, never its name. To follow a host into that data, find its address first: search the host name and read <code>src</code> on its own events, or look it up on the <b>Assets &amp; identities</b> page, then search the address.'),
    why('Attackers rarely trip one perfect alert. They leave a little in many places: a failed sign-in here, an odd lookup there. The analyst who can pivot quickly across data models, and between names and addresses, is the one who sees the whole story.'),
])

L5 = '\n'.join([
    p('<b>Saved</b> in the query bar keeps a search with its time range under a name, and lists your recent searches. <b>Add to dashboard</b> shows a query as a panel on a dashboard, so a question you ask every morning becomes a chart you glance at.'),
    p('A search that finds something bad every time is a detection waiting to happen: <b>Save as detection</b> turns it into one, which is where module 4 begins.'),
])

QUIZ = [
    ('q1', 'An analyst types <i>failed logins this week</i> into Ask at 9 a.m. on a Monday, with the time picker on Last 30 days. The SSH attack happened last Thursday. Does the result include it?',
     ['No: the query says <code>earliest=@w</code>, which beats the picker.',
      'Yes: the picker decides the range.',
      'Yes: &ldquo;this week&rdquo; always means the last seven days, counted back from the moment you ask.',
      'No: Ask searches only the last 24 hours.'], 0,
     'Weeks start on Sunday, so on a Monday morning <code>@w</code> covers a day and a half, and a time in the query overrides the picker. Read the query Ask writes; ask for <i>the last 7 days</i> when that is what you mean.'),
    ('q2', 'You count failed sign-ins per user and want to leave out the service account <code>svc-scan</code>. Some events have no <code>user</code> field. Which filter keeps the events that have no user?',
     ['<code>NOT user=svc-scan</code>', '<code>user!=svc-scan</code>', '<code>user=* user!=svc-scan</code>', '<code>where user!="svc-scan"</code>'], 0,
     '<code>NOT user=svc-scan</code> keeps everything that is not that account, including events with no user. <code>user!=svc-scan</code> needs the field to be there. Neither is wrong; choosing without knowing changes your counts.'),
    ('q3', 'You need every event from the day before yesterday, and nothing from yesterday or today. Which range?',
     ['<code>earliest=-2d@d latest=-1d@d</code>', '<code>earliest=-2d latest=-1d</code>', '<code>earliest=-48h@h latest=-24h@h</code>', '<code>earliest=-2d@d latest=@d</code>'], 0,
     '<code>-2d@d</code> snaps back to midnight at the start of the day before yesterday, and <code>-1d@d</code> to midnight at the start of yesterday. The end is not included. Without <code>@d</code> the range is a sliding 24 hours that cuts across two days.'),
    ('q4', 'You remember only that the tool&rsquo;s name had <i>dump</i> in it. It was <code>procdump64.exe</code>. Which search finds it?',
     ['<code>*dump*</code>', '<code>dump</code>', '<code>procdump</code>', '<code>"dump"</code>'], 0,
     'A bare word, quoted or not, matches a whole word or the start of a dotted name: <code>procdump64</code> would find it, but <code>procdump</code> and <code>dump</code> are text inside a word. Only a wildcard reaches inside, at some cost in speed.'),
    ('q5', 'This rule should catch spraying: <code>... | stats dc(user) as users, count by src | where users &gt;= 5 OR count &gt;= 20 AND src!="-"</code>. Rows with <code>src</code> of <code>-</code> still appear. Why?',
     ['In <code>where</code>, AND binds tighter than OR, as in most languages.',
      'The <code>-</code> value is stored as an empty field, so the test <code>src!="-"</code> never matches anything.',
      'In <code>where</code>, OR binds tighter than AND, exactly as it does in the search before the first pipe.',
      '<code>where</code> cannot see <code>src</code>.'], 0,
     'It reads <code>users &gt;= 5 OR (count &gt;= 20 AND src!="-")</code>. Search and <code>where</code> have opposite precedence. Brackets make the intent plain: <code>where (users &gt;= 5 OR count &gt;= 20) AND src!="-"</code>, or better, filter <code>src</code> in the search itself.'),
    ('q6', 'The DNS server&rsquo;s logs show 40 lookups of a bad domain from 192.0.2.61. Your Windows events never mention that address. What is your next step?',
     ['Find which host has 192.0.2.61, from <code>src</code> on its own events or the Assets &amp; identities page, then follow that host.',
      'Search Windows events for the domain name, since Windows logs every DNS lookup a computer makes.',
      'Nothing more: DNS server logs do not say which computer asked, so the lookups cannot be traced back.',
      'Block the domain at the DNS server first, since finding the computer can wait until it is contained.'], 0,
     'Network data knows addresses; endpoint data knows names. <code>src</code> on a host&rsquo;s own events, or the Assets &amp; identities page, turns one into the other. That pivot joins the two halves of most investigations.'),
]

make_module(
    3, 'search', 'Search like an analyst',
    'Ask a question in plain English, then read and rewrite the query it makes. Filter, count, chart and pivot until the data answers you, and keep what you will need again.',
    '2 to 3 hours',
    [('ask', 'Ask, then read the query', L1), ('shape', 'The shape of a query', L2), ('count', 'Count, chart and explain', L3),
     ('pivot', 'Pivot from one clue to the next', L4), ('keep', 'Keep what works', L5)],
    'answer with queries',
    'Set the time picker to <b>Last 30 days</b>: it covers the whole sample for about three weeks after you load it (past that, load it again). Use Ask if you like, but every answer below should come from a query you can read and explain. Several need things the lessons only pointed at: the field list, a pivot from a name to an address, the raw text of an event.',
    [
        ('You asked in plain English, then rewrote the query by hand', 'Ask <i>top 10 users with failed logins this week</i>. Read what <code>@w</code> did, then write the query yourself so it covers the last 30 days, without the Ask box.'),
        ('You read Explain for one of your queries', 'Find the OpenSearch request it runs and match each part to your query. Do the same for a bare word search.'),
        ('You charted failed sign-ins per hour, and found the spike', 'With <code>timechart span=1h</code>. Then click the spike and find which host it was aimed at and from where.'),
        ('You saved a search named <code>Failed sign-ins by source</code>, and put it on a dashboard', 'It counts failed sign-ins and distinct accounts by source address, leaving out <code>src=-</code>.'),
        ('You followed a workstation from its name into network data', 'Find the address of <code>eng-ws-02</code>, then search that address with no data model and count its events by <code>datamodel</code> and <code>sourcetype</code>.'),
    ],
    'what the queries say',
    'Every answer is a value or a count from the sample. No finding answers these for you: you will need <code>stats</code>, the raw text, and the right field.',
    [
        ('<code>203.0.113.45</code> attacked <code>db-01</code> over SSH and later signed in as <code>root</code>. From which source port did that <code>root</code> sign-in come? (Read the raw text.)', 'number', ['52001'], 'a port number'),
        ('For how many different accounts did sshd write <code>invalid user</code> in those failures? (Read the raw text.)', 'number', ['4'], 'a number'),
        ('How many seconds passed between its first failure and its first successful sign-in?', 'number', ['300'], 'a number of seconds'),
        ('Once in, the attacker tried <code>sudo</code> on <code>db-01</code>. How many times did it fail for <code>bob.okafor</code>?', 'number', ['3'], 'a number'),
        ('<code>eng-ws-02</code> looked up a burst of domain names that do not exist. Right after the burst, one generated name got an answer. Which name?', 'domain', ['kqzvtrwplmnxab.example'], 'a domain name'),
        ('To which address did that name resolve?', 'ip', ['198.51.100.23'], 'an IP address'),
        ('In Explain, which field of the stored events does a bare word search look in?', 'word', ['message'], 'a field name'),
    ],
    QUIZ,
    ('detections', 'Module 4: Detections that hold up', 'Turn a search into a detection you can trust.'),
    'Ask in plain English, then read and rewrite the query. Filter, count, chart and pivot across data models, from host names to addresses. Module 3 of the free Signalith Fundamentals course.',
    hint='Check that the time range covers the whole sample (Last 30 days), then go back to the evidence.')
