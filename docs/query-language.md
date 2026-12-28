# Signalith query language

A query is a **search** followed by zero or more **commands**, each after a `|`.
The search selects events; commands reshape the results. It reads like Splunk's SPL,
but it is Signalith's own language. [Splunk SPL compatibility](compatibility.md) lists what
works as in SPL, what works differently and what is missing.

```
datamodel=Authentication action=failure earliest=-24h
| stats count, dc(user) as users by src
| where count > 20
| sort -count
| head 10
```

## Building a query in the UI

You do not need to memorize the syntax:

- **Ask in plain English.** Type a question above the query box, such as
  *top 10 users with failed logins today*. Signalith writes the query, runs it, and
  lists how it read each phrase (see [Asking in plain English](#asking-in-plain-english)).
- **Query builder.** Pick the data, add conditions, and choose events, a table or a
  chart. The query text is written as you click, and typing in the text updates the
  builder when it can represent the query.
- **Fields list.** Click a field for its top values; click a value to filter on it.
- **Click any result cell** to filter to it, exclude it, count by that field, or chart
  it over time.
- **Autocomplete** for fields, commands and functions as you type.
- **Explain** turns any query into plain-English steps and shows the OpenSearch request
  it runs (see [How queries run](#how-queries-run)).
- **Starter hunts** on the empty search page cover brute force, new accounts, encoded
  PowerShell and more.
- **Saved and recent searches** (from 0.4.3). *Saved* in the query bar keeps a search with its
  time range under a name, and lists your last searches. Saved searches are your own
  and follow you to any browser (`GET`, `PUT /api/me/search-views`); recent ones stay
  in this browser until you sign out.
- **Custom time range** (from 0.4.3). *Custom range…* at the end of the time picker takes a start
  and an end, and writes them into the query as `earliest=` and `latest=`. A click on
  a bar of the events-over-time chart narrows the search to that bar's time.

From the shell, `signalith query "datamodel=Authentication | top user"` runs a query;
add `-explain` to see the compiled request. `signalith ask "failed logins from
203.0.113.9 today"` prints the query for a question.

## Search

| Syntax | Meaning |
| --- | --- |
| `datamodel=Authentication` | Events of one data model: Authentication, Endpoint, Network_Traffic, Change, Malware (antivirus; see [Antivirus](antivirus.md)), Filesystem, Registry, Network_Resolution, Intrusion_Detection, Web, Certificates, File_Transfers (the last four from a [network sensor](network-sensor.md)), Industrial (industrial protocols, also from a network sensor), Image_Load, Script, Inventory, Configuration_Check, Alerts, Other. `datamodel=Risk` searches risk events, which are left out otherwise |
| `index=signalith-authentication-2026.10.*` | One pattern of Signalith's indices, `<prefix>-<datamodel>-YYYY.MM.DD` for a day, or `<prefix>-<datamodel>-YYYY.MM` for a quiet data model's month (see [Months stored as one index](retention.md#months-stored-as-one-index)). A pattern naming days, such as `-2026.10.*` or `-2026.10.17`, also finds those days' events in a month stored as one index; it must name the year and month (`-2026.*.01` is refused), or use `earliest=` and `latest=` instead. It must start with the configured `opensearch.index_prefix` and `-`; `index=*` means all events, as when `index=` is left out. Lists (`a,b`), exclusions (`-x`), other indices and system indices, other clusters (`remote:x`) and date math are refused; to search several patterns, use `index=a OR index=b` |
| `sourcetype`, `source` | Every event has its format as `sourcetype` (`WinEventLog:Security`, `linux:auth`, `aws:cloudtrail`) and where it was read from as `source`, as in Splunk: the log file (`/var/log/auth.log`), the Windows event log (`WinEventLog:Security`), `journald`, or how it arrived (`syslog`, `otlp`, `osquery`, `agent`). A sender's own `source` is kept. `stats count by sourcetype, source` shows what is coming in. Events stored before Signalith 0.3.0 have no `source`, and Linux agents installed before it give auth and audit lines the source `agent` until they are installed again from **Add data** |
| `index` as a field | Every event has the index it is stored in as the field `index`, as in Splunk (a quiet data model's month is one index, `signalith-web-2026.10`, and a day pattern such as `index=signalith-web-2026.10.15` still matches that day's events in it): `stats count by index`, `table _time index host`, `where index="signalith-web-2026.10.15"`, `(index=signalith-web-* OR index=signalith-authentication-*)`. It takes `=` and `!=` with `*` wildcards (not `=~` or `<`), and in `stats` it works with `count`, `dc`, `values` and `mode` and as a `by` field |
| `field=value` | Exact match, case-insensitive |
| `field=val*` | Wildcard match with `*` and `?` |
| `field=*` | The field has any value |
| `src=10.0.0.0/8`, `src=fe80::/10` | An IPv4 or IPv6 address range (CIDR) |
| `field!=value` | Has the field, with another value. Events without the field do not match, as in Splunk; `NOT field=value` matches them too |
| `field=~"pattern"` | Regular expression ([RE2 syntax](https://github.com/google/re2/wiki/Syntax)), found anywhere in the value unless `^` or `$` anchor it, and case-sensitive unless it starts with `(?i)`. Also works in `where`. Word boundaries (`\b`), `(?m)` and `^`/`$` other than at the ends are refused, since the search runs in OpenSearch |
| `field>10`, `>=`, `<`, `<=` | Numeric (or text) comparison |
| `field IN (a, b, c)` | Any of several values. In `eval` and `where` expressions, `field IN ("a", "b")` is `in(field, "a", "b")` |
| `"a.b"=value`, `"a{}" IN (x, y)` | A field name in quotes, as Splunk writes names with dots or braces |
| `word` or `"a phrase"` | Text in the raw event (`_raw`). A word matches a whole word, or the start of a name with dots or underscores (`mimikatz` finds `mimikatz.exe`), but not text inside a word: use `*katz*` for that. A word with punctuation, such as `"user=admin"` or `sshd[999]`, matches its parts in that order |
| `NOT term`, `( ... )` | Negation and grouping |
| `[ \| inputlookup owners \| fields user ]` | A subsearch. It runs first, and each of its result rows becomes a term: `field=value` for each of the row's fields (fields that start with `_` are skipped), ANDed within a row, ORed across rows, as in Splunk. A subsearch with no rows matches nothing, so `NOT [ ... ]` keeps everything. A plain event search inside it takes up to `search.max_events` events, the newest, and the result is marked *Sampled* when more match. Rows that repeat the same values count once; it may give at most 1,000 values, so narrow it with `fields`, `dedup` or `head`. A value is matched as it is: a `*` or `?` in an event's value is that character, not a wildcard (the `search` and `query` fields are read as search terms and text, as in Splunk) |
| `a OR b` | Either. As in SPL, OR binds tighter than the implicit AND, so `x a OR b` means `x AND (a OR b)` |
| `earliest=-7d@d latest=now` | Time range; overrides the UI time picker. `earliest` is included and `latest` is not, as in Splunk: `earliest=-1d@d latest=@d` is all of yesterday and none of today |

Relative times: `-30s`, `-15m`, `-4h`, `-7d`, `-2w`, `-1mon`, `-1q`, `-1y`, optionally
snapped with `@d`, `@h`, `@w`, `@mon`, `@q` or `@y`, and chained as in Splunk (`@d-1h`,
`-1d@d+8h`). Weeks start on Sunday (`@w` or `@w0`); `@w1` to `@w6` snap to Monday through
Saturday. The same week start holds for `bin` and `timechart span=1w`. Absolute times are
ISO 8601 (`2026-10-01T00:00:00Z`; with no zone, in the search's time zone), epoch seconds (`1767225600`;
13 digits read as milliseconds) or `10/01/2026:08:00:00`. A time Signalith cannot read is
an error rather than an empty result.

**Time zone.** The Search page runs searches in your browser's time zone, shown next to the
results: `@d`, `@w` and the other snaps, dates without a zone, `timechart` and `bin` days
and weeks, `strftime`, `strptime` and `relative_time` all use it. Detections, dashboards
and searches through the API without a `time_zone` run in UTC.
A search reads only the daily indices of the days in its time range (UTC, an hour
either side), including the extra parts of busy days, so a short range stays fast
however many days are kept. All time, or a range that names too many days to list,
reads every day.

Quote values that contain spaces or symbols: `process_path="C:\Windows\System32\cmd.exe"`.
Inside quotes, `\"` is a quote and `\\` is one backslash; any other backslash is
kept as typed, so Windows paths work without doubling.
In a regular expression that means `\.` stays `\.`, and a literal backslash is
`\\\\` (two backslashes after quoting, which the expression reads as one).

## Commands

| Command | Example | Notes |
| --- | --- | --- |
| `stats` | `stats count, dc(user) as users, perc95(bytes) by src, dest` | Functions are listed [below](#stats-functions). A row with several values in a by field counts in the group of each value, as in Splunk (`top` too) |
| `eventstats` | `eventstats avg(bytes) as avg_bytes by src` | Same [functions](#stats-functions) as `stats`, but adds the results to every row instead of replacing the rows, so later commands can compare each event with its group: `\| where bytes > avg_bytes * 10` |
| `streamstats` | `streamstats current=f window=5 avg(bytes) as prev_avg by src` | Adds running results to each row, over the rows before it in result order (events come newest first; `sort` first for oldest first). Takes `count`, `dc`, `sum`, `avg`, `min`, `max`, `range`, `first` and `last`. `current=f` leaves the row itself out; `window=N` (up to 10,000) looks back over the last N rows of each group |
| `timechart` | `timechart span=1h count by action` | One aggregation when splitting by a field; span picked automatically if omitted. A split shows the 10 values with the most events over the whole range as series, each counted in every bucket, plus `OTHER` for the rest and `NULL` for events without the field, as in Splunk; `limit=N` changes the 10, up to 100 (`limit=0` is 100), and `useother=f` and `usenull=f` leave out those two. The options may also come after the by field |
| `chart` | `chart count over host by action` | One row per `over` value and, with `by`, one column per `by` value: the 10 with the largest totals unless `limit=N` says (`0` for all, up to 1,000). Without a split field it is `stats ... by` the over field; `chart count by host, action` is the same as `over host by action`. Runs in OpenSearch like `stats` when it comes first |
| `xyseries` | `xyseries host action count` | Turns rows into one row per first field and one column per second field's value, holding the third; with several value fields the columns are named `count: allow` |
| `untable` | `untable host action count` | The reverse of `xyseries`: one row per cell, with the row field, the column's name and its value |
| `top` | `top limit=10 process_name by host` | Adds `count` and `percent` (to six decimal places, as Splunk gives it). `countfield=` and `percentfield=` rename them, `showcount=f` and `showperc=f` leave them out, and `useother=t` adds a row per group counting the values past the limit, with `OTHER` (or `otherstr=`) as the value. `top 5 user` is `limit=5` |
| `rare` | `rare limit=10 process_name by host` | Like `top`, least common values first |
| `search` | `search count>20 user=adm*` | After the first `\|`, filters the rows with the [search syntax](#search) (wildcards, bare words, `OR` binding tighter than the implicit AND). Right after the search it runs in OpenSearch; later, a bare word matches any of a row's values the same way it matches `_raw` (so `stats count by user \| search adm*` works). A query may also start with the word `search`, as copied from Splunk |
| `where` | `where count > 20 AND users >= 2` | AND binds tighter than OR here, as in most languages. Also takes [expressions](#expressions-eval-and-where): `where len(process) > 1000`, `where bytes_out > bytes_in * 10` |
| `eval` | `eval kb=round(bytes / 1024, 1), who=lower(user)` | Sets fields from [expressions](#expressions-eval-and-where). Separate several with commas; each sees the ones before it. A result that is null removes the field |
| `rex` | `rex field=process "-enc(?:odedcommand)? (?<encoded>\S+)"` | Extracts a field for each named group (`(?<name>...)` or `(?P<name>...)`) of an [RE2](https://github.com/google/re2/wiki/Syntax) regular expression. Reads `_raw` unless `field=` names another. `max_match=N` keeps up to N matches as a multivalue field (`0` for all). `mode=sed` changes the field's text with a sed expression instead: `rex field=user mode=sed "s/^CORP\\\\//"` replaces the first match (`g` for all, a number for that match only; `\1` and `&` in the replacement refer to the match), and `y/abc/xyz/` replaces characters one for one |
| `dedup` | `dedup user, host` | Keeps the first row for each combination of values; `dedup 3 user` keeps three. Events come newest first, so this keeps the latest. Rows missing a field are dropped unless `keepempty=true`; `consecutive=true` only drops repeats that follow each other. Sort before `dedup` to choose which row stays; `sortby -_time` at the end sorts the rows it keeps |
| `transaction` | `transaction host, user maxspan=30m startswith="Accepted" endswith=(action=logoff)` | Groups events that share the fields' values into one row each, oldest event first: `_time` is the first event's, `duration` the seconds to the last, `eventcount` how many, `_raw` their raw text one per line, and other fields the distinct values. A transaction ends where the next event would pass `maxspan=` (first to last) or `maxpause=` (between events) or `maxevents=` (default 1,000), or matches `startswith=`. With `startswith=`, events before a start are left out; with `endswith=`, transactions that never end are left out. Both take text found in `_raw` or a search in parentheses. Events missing a field are left out, so Splunk's `connected=` is accepted and changes nothing |
| `join` | `join type=left user [search datamodel=Change \| stats count as changes by user]` | Adds the fields of a subsearch's rows to the rows that share the join fields' values; the subsearch's values win. `type=inner` (the default) drops rows with no match, `type=left` keeps them. Each row takes the first match, `max=N` up to N, `max=0` all (up to 100). The subsearch searches the same time range unless it sets its own, may start with `search`, and counts toward the same limits: a plain event search inside it takes up to `search.max_events` events, the newest, and the result is marked *Sampled* when more match. A query runs at most 10 subsearches, nested at most 3 deep |
| `append` | `append [search datamodel=Change \| stats count by user]` | Adds a subsearch's rows after the results. The subsearch works as in `join` and counts toward the same limits |
| `union` | `union [search datamodel=Authentication] [search datamodel=Change]` | Adds the rows of each subsearch, in order, after the results. Each subsearch works as in `append` and counts toward the same limits |
| `appendpipe` | `appendpipe [stats sum(count) as count \| eval user="TOTAL"]` | Runs the commands in `[ ]` over a copy of the results so far and adds the rows they give after them, for totals and summary rows. `inputlookup`, `makeresults`, `timechart` and `threatmatch` cannot run inside |
| `bin` | `bin span=1h _time` | Rounds values down into buckets so `stats ... by _time` groups them: a time span (`30s`, `15m`, `1h`, `1d`, `1w`; weeks start on Sunday, and days and weeks follow the search's time zone) on times, or a number span (`span=100`) that turns numbers into ranges like `200-300`. `AS name` writes the bucket to another field. Also `bucket` |
| `regex` | `regex process="(?i)-enc(odedcommand)?\s"` | Keeps rows where the field matches an [RE2](https://github.com/google/re2/wiki/Syntax) regular expression (any value of a multivalue field); `field!="..."` keeps those that do not. `regex "..."` looks at `_raw`. Rows without the field never match |
| `spath` | `spath output=user path=actor.user.name` | Extracts values from JSON in `_raw` (or `input=field`): the value at `path=` (`items{}.id` takes `id` from every item of the `items` array, as a multivalue field), written to `output=` or the path's name. Without a path it extracts every value (up to 500 per event), each named by its path. Objects and arrays come out as JSON text |
| `fromjson` | `fromjson body prefix=b_` | Extracts each top-level key of the JSON object in a field as a field of the same name, or `prefix=` and the name. Arrays of plain values come out as multivalue fields; objects and other arrays as JSON text. Up to 500 keys per event |
| `mvexpand` | `mvexpand user limit=100` | Makes one row for each value of a multivalue field, each a copy of the row with that one value (up to `limit=` values per row, and 100,000 rows). Rows without the field are dropped |
| `makemv` | `makemv delim="," recipients` | Splits a field's text into a multivalue field at `delim=` (a space by default), or takes each match of `tokenizer="<regex>"` (its first group if it has one). Empty values are dropped unless `allowempty=t` |
| `mvcombine` | `mvcombine host` | Merges rows that hold the same values in every field but one into a single row whose field holds all their distinct values, in the order the rows came. `delim=` is accepted for Splunk searches; the values stay a multivalue field |
| `nomv` | `nomv recipients` | Turns a multivalue field into one value, its values on separate lines |
| `strcat` | `strcat src ":" port addr` | Joins fields and quoted text into the last field named. A missing field adds nothing, unless `allrequired=t`, which leaves the row without the new field |
| `rangemap` | `rangemap field=count low=0-10 elevated=11-100 default=severe` | Sets `range` to the name of each inclusive range the field's number falls in (a multivalue field when it falls in several), or to `default=` (`None` unless set) |
| `fieldformat` | `fieldformat firstTime=strftime(firstTime, "%F %T")` | Accepted for Splunk searches and run as `eval`, so it changes the value itself, not only how it is shown. Put it last |
| `foreach` | `foreach bytes_* [eval <<FIELD>>=round(<<FIELD>>/1024, 1)]` | Runs the `eval` commands in `[ ]` once for each field whose name matches (`*` matches any text, once per name), with `<<FIELD>>` standing for the field's name and `<<MATCHSTR>>` for the text the `*` matched. Fields run in name order, up to 1,000; names other than letters, digits, `_` and dots between them are skipped |
| `replace` | `replace "::ffff:*" WITH * IN src` | Changes values that match a pattern, as in Splunk: `*` matches any text and the new value's `*` takes it. Pairs are separated by commas and the first match wins. Without `IN`, every field whose name does not start with `_` |
| `xmlkv` | `xmlkv Message` | Extracts each XML element in a field (`_raw` unless named) that holds only text as a field named by its tag: `<User>alice</User>` gives `User=alice`. A tag found more than once becomes a multivalue field. Up to 500 tags per event |
| `xpath` | `xpath outfield=user "//Data[@Name='TargetUserName']"` | Sets `outfield=` (`xpath` unless named) to the text of the XML elements a path selects in `_raw`, or `field=`. Paths take `/` and `//` steps of element names or `*`, predicates `[@attr='value']` and `[N]`, and may end in `/@attr` or `/text()`; namespace prefixes are ignored. Several matches make a multivalue field, and `default=` is written when nothing matches. Up to 10,000 elements and 100 levels per event |
| `geostats` | `iplocation src \| geostats count by action` | Counts rows in map squares (22.5 by 45 degrees unless `binspanlat=` and `binspanlong=` say) of `lat` and `lon`, or `latfield=` and `longfield=`: one row per square with `geobin`, the average `latitude` and `longitude` of its rows, and the functions' values. `by` splits them into a column per value, the 10 largest unless `globallimit=` says (0 keeps all, up to 1,000). Rows without a usable latitude and longitude are left out |
| `extract` | `extract pairdelim=";" kvdelim=":"` | Reads `key=value` pairs from `_raw` into fields: `user=alice action="log in"` gives `user` and `action`. Pairs are split by any of `pairdelim=` (space, tab, comma and semicolon unless set) and keys from values by `kvdelim=` (`=`); a value in double quotes keeps its spaces. A field the event already has keeps its value, and keys starting with `_` are skipped. `limit=` pairs (50) from the first `maxchars=` bytes (10240) of each event; `mv_add=true` makes a repeated key multivalue, and `clean_keys=false` keeps characters other than letters, digits and `_` in keys. `kv` is the same command |
| `outlier` | `stats count by src \| outlier count` | Finds numbers above the 75th percentile plus `param=` (2.5) times the distance between the 25th and 75th, and with `uselower=true` below the 25th minus it. They are set to that bound, or with `action=remove` their rows are dropped; `mark=true` writes a set value with `000` in front. With no fields, every field with numbers except those starting with `_` |
| `anomalydetection` | `anomalydetection user src_ip` | Finds events with unlikely values in the named fields (every field except those starting with `_` unless named). With `method=histogram` (the default) a value's probability is the share of events with the same value; with `method=zscore` it is how likely a number that far from the field's mean is. An event is anomalous when its least likely value is below `pthresh=` (0.01). `action=filter` (the default) keeps only anomalous events, `action=annotate` keeps every event, and both add `isOutlier` (1 or 0), `probable_cause` (the field with the least likely value), `probable_cause_freq` and `log_event_prob`; `action=summary` gives one row of counts |
| `correlate` | `correlate user src_ip dest` | One row per field (`RowField`) with a column per field: the share of events that have both. Up to 100 fields; every field except those starting with `_` unless named |
| `kmeans` | `stats avg(bytes) as bytes, count by src \| kmeans k=3 bytes count` | Groups rows into `k=` (2) clusters by their numbers in the named fields (every field with numbers except those starting with `_` unless named): each row gets its cluster, numbered from 1, in `CLUSTERNUM` (or `cfield=`) and the centre of its cluster in `centroid_<field>` (not with `showcentroid=false`). `dt=` is `l2` (the default), `l1` or `cos`; the best of `reps=` (10) runs is kept, each up to `maxiters=` (10000) rounds or until no centre moves more than `t=`. Rows without a number in every field get no cluster. Up to 100 clusters and 100 fields |
| `predict` | `timechart span=1h count \| predict count` | Forecasts numbers in time order, such as a timechart's: each row gets `prediction(count)` (or the `as` name) and the bounds `upper95(prediction(count))` and `lower95(prediction(count))`, and rows are added for `future_timespan=` (5) points past the end. `algorithm=` is `LL` (a moving level), `LLT` (level and trend), `LLP` (level and repeating season) or `LLP5` (level, trend and season, the default); the season is `period=` rows long, or found from the data. `holdback=` leaves the last rows out of the model so the forecast can be checked against them, and `upper90=` or `lower80=` names a bound and sets its confidence. Up to 10 fields |
| `gauge` | `stats count \| gauge count 0 50 100` | Makes one row for a gauge: `x` is the number or the first row's value of the field, and `y1`, `y2`, ... are the range values (0 and 100 unless given) |
| `multisearch` | `\| multisearch [search action=failure] [search action=lockout]` | Starts a search with the events of two or more subsearches, newest first. Each subsearch takes the search's time range unless it sets its own, and counts toward the limit of 10 subsearches |
| `set` | `\| set diff [search action=failure \| fields user] [search action=success \| fields user]` | Starts a search with the rows of two subsearches: with `union` the rows of either, with `diff` the rows only one of them has, and with `intersect` the rows both have. Rows are the same when they have the same fields and values, so keep only the fields to compare with `fields` or `table`. Each row appears once |
| `setfields` | `setfields status="reviewed", owner="soc"` | Sets fields to fixed values on every row. Up to 100 fields |
| `timewrap` | `timechart span=1h count \| timewrap 1d` | Lays the periods of a timechart side by side to compare them: each series gets one column per period, such as `count_2days_before`, `count_1day_before` and `count_latest_day` (or `count_s2`, `count_s1`, `count_s0` with `series=short`), and the rows hold the times of the latest period. Periods end at the newest row, or at the present with `align=now`. Spans are whole seconds, minutes, hours, days or weeks |
| `cluster` | `cluster showcount=true \| sort -cluster_count` | Groups events whose `_raw` (or `field=`) text is alike and keeps the first of each group, or every event with `labelonly=true`, numbering the groups in `cluster_label`; `showcount=true` adds `cluster_count`. `t=` (0.8) is how alike: with `match=termlist` the share of words in the same places, with `termset` the share of words both have, with `ngramset` the same for three-letter pieces. The first 1,000 words of each event count |
| `abstract` | `abstract maxlines=3` | Shortens each event's `_raw` to its `maxlines=` (5) lines with the most words, in order, with `...` in front of a line that follows left-out lines. `maxterms=` (1000) caps the words counted on a line. `excerpt` is the same command |
| `highlight` | `highlight failed root` | Accepted so Splunk searches run as written; the results stay as they are |
| `iplocation` | `iplocation src` | Adds where each address is, from a GeoIP database an admin adds ([GeoIP database](https://github.com/jrsamsanchez/signalith/blob/main/docs/lookups.md#geoip-database-for-iplocation)): `City`, `Region`, `Country`, `lat` and `lon`; `allfields=true` adds `Continent`, `MetroCode` and `Timezone`. `prefix=src_` starts each name with `src_`, and `lang=de` gives names in another language where the database has them. An address the database lists gets every field, empty where it has no value, as in Splunk; private addresses and ones it does not list get none |
| `map` | `map maxsearches=20 search="search EventCode=4624 TargetLogonId=$TargetLogonId$"` | Runs the search once for each of the first rows (10 unless `maxsearches=` says, at most 100 in a query), with each `$field$` replaced by that row's value, and gives the rows of all those searches. A value is always one value: outside quotes it is quoted unless it is a number or a plain name, and inside quotes it is escaped, so no value can add conditions or commands. A field compared with a whole `$field$` value matches it as it is: a `*` or `?` in the row's value is not a wildcard. A row missing a field the search names runs no search. `$$` is a `$`. The search cannot use `join`, `append`, `appendpipe` or `map`, and gets the outer time range unless it sets its own. Each search takes up to `search.max_events` events, and the result is marked *Sampled* when more match |
| `accum` | `accum bytes AS total_bytes` | Sets the running total of a number field over the rows so far (into the field itself unless `AS` names another). Rows without a number get no total |
| `delta` | `delta count AS change p=1` | Sets `delta(count)`, or the `AS` name, to the field's number minus the number `p=` rows earlier (default 1), counting only rows that have a number, up to `p=10000` |
| `autoregress` | `autoregress count p=1-3` | Copies a field from earlier rows: `count_p1` from the row before, `count_p2` from two rows before, and so on (`p=` is one number or a range, at most 100 fields; `AS` names the field when `p=` is one number) |
| `fieldsummary` | `fieldsummary maxvals=10 user src*` | Replaces the rows with one per field (every field unless named; `*` patterns work): `count`, `distinct_count` (exact up to 10,000 values, then `is_exact` is 0), `numeric_count`, `min`, `max`, `mean`, `stdev`, and `values`, its `maxvals=` most common values with counts (default 100), as JSON |
| `transpose` | `transpose 10 header_field=host` | Turns the first rows (5 unless a number says, up to 1,000) into columns: one row per field, with the field's name in `column` (or `column_name=`) and its value from each row in `row 1`, `row 2` and so on, or in a column named by that row's `header_field=` value. `include_empty=false` leaves out fields with no value in any of the rows |
| `filldown` | `filldown host user` | Gives each row missing a field (every field unless named; `*` patterns work) the field's value in the last row before it that has one |
| `trendline` | `trendline sma5(count) AS avg5 ema10(bytes)` | Adds moving averages of number fields: `sma` (simple), `ema` (exponential) or `wma` (weighted), each over a period of 2 to 10,000 rows with a number, named `sma5(count)` unless `AS` names it. Rows before the period fills get none |
| `addinfo` | `addinfo \| where _time >= info_min_time` | Adds `info_min_time` and `info_max_time`, the search's time range, and `info_search_time`, when it ran, in seconds since 1970. A search with no start gets 0; one with no end gets the time it ran |
| `concurrency` | `concurrency duration=session_seconds` | Sets `concurrency` (or `output=`) on each row to how many rows were in progress when it started: itself, and rows that started no later (by `_time`, or `start=`) and had not yet run their `duration=` seconds |
| `contingency` | `contingency src_ip action` | Replaces the rows with a table counting each pair of values: one row per value of the first field (up to `maxrows=`, default 1,000, at most 10,000) and one column per value of the second (up to `maxcols=`, default 100, at most 1,000), most common first, with a `TOTAL` column and row unless `usetotal=false` (`totalstr=` names them). `ctable` and `counttable` work too |
| `format` | `format maxresults=10` | Replaces the rows with one row whose `search` field matches them, like `( ( user="a" AND host="b" ) OR ( user="c" ) )`. Fields whose names start with `_` are left out; a multivalue field becomes `( user="a" OR user="b" )` (`mvsep=` sets the OR). Six quoted parts after the options replace `(` `(` `AND` `)` `OR` `)` |
| `return` | `return 5 src ip=dest $user` | Replaces the rows with one row whose `search` field holds the first rows' fields (1 unless a number says, up to 10,000) as search terms: `src="10.0.0.1"`, or `(src="a") OR (src="b")` for several rows. `alias=field` writes the alias as the name, and `$field` writes the bare value |
| `makecontinuous` | `timechart span=1h count \| makecontinuous span=1h` | Adds a row for each `span=` (a time like `1h`, or a number) of `_time`, or the named field, that no row has between the smallest and largest value, and sorts the rows by it. The new rows have only that field, so `fillnull` can fill them. At most 100,000 new rows |
| `reverse` | `reverse` | Turns the rows' order around, so events come oldest first |
| `tail` | `tail 20` | Keeps the last 20 rows (default 10), last first. On events, that is the oldest of those the search reads |
| `uniq` | `uniq` | Drops rows that repeat the row just before them exactly |
| `convert` | `convert timeformat="%Y-%m-%d %H:%M" ctime(firstTime) AS first, dur2sec(duration)` | Changes values in place, or into the `AS` field: `ctime` writes a time with `timeformat=` (default `%m/%d/%Y %H:%M:%S`), `mktime` reads one back into seconds, `dur2sec` reads `[D+]HH:MM:SS`, `mstime` reads `[MM:]SS.SSS`, `memk` reads sizes like `10m` as kilobytes, `rmcomma` and `rmunit` read numbers written with commas or units, `num` keeps only numbers and `auto` turns what it can into numbers. A field with `*` converts every matching field; `none(f)` leaves f out of them |
| `addtotals` | `addtotals fieldname=total bytes_*` | Adds each row's numeric fields (or the listed ones, `*` matching any text) into `Total` (or `fieldname=`). Fields starting with `_` are left out. `col=t` also adds a last row with each column's total, labelled with `label=` (default `Total`) in `labelfield=`; `row=f` leaves out the row totals. `addcoltotals [labelfield=f] [label=x]` adds only the column totals |
| `fillnull` | `fillnull value=0 bytes, packets` | Sets missing values (default `0`). With no fields it fills every column |
| `sort` | `sort -count, src` | `-` for descending. `sort 10 -count` (or `limit=10`) keeps the first 10 rows; `sort 0` keeps them all. `num(f)` compares as numbers (other values after them), `str(f)` as text, `ip(f)` as addresses, `auto(f)` as usual: numbers in order before text, and text in byte order, so `Bob` sorts before `alice`, as in Splunk. Rows without the field come last in either order |
| `head` | `head 20` | Also `head limit=20`, and `limit` as the command's name |
| `table` | `table _time, user, src` | Also `fields`; wildcards allowed. `fields - _raw, tmp_*` removes fields instead |
| `rename` | `rename src as source_ip, dest as target` | Pairs may be separated by commas or spaces. A `*` in the old name matches any text, which the new name's `*` takes: `rename *_ip as *` renames `src_ip` to `src`, `rename Processes.* as *` drops a `tstats` prefix. A renamed field replaces one that already had its new name |
| `lookup` | `lookup owners host OUTPUT owner, team` | Adds columns from a lookup table (Settings > Lookups) to rows whose field matches a key column; `host AS dest` matches another field, `OUTPUTNEW` fills only missing fields, no `OUTPUT` adds every column. A table can hold `*` patterns or ignore case; `local=true` is accepted and changes nothing. See [Lookup tables](https://github.com/jrsamsanchez/signalith/blob/main/docs/lookups.md) |
| `makeresults` | `\| makeresults count=3 \| eval user="test"` | Starts a search with rows that hold only `_time` (now), for trying out `eval` and other commands; `count=N` makes up to 10,000. It must come first, with nothing before the `\|` |
| `eventcount` | `\| eventcount summarize=false index=signalith-authentication-*` | Starts a search with the number of events stored, whatever their time: one `count` row, or with `summarize=false` a row per index with `count` and `index`. `index=` (up to 20) takes the same patterns as a search, and without it every index a search reads is counted; it reaches only your own events. It must come first, with nothing before the `\|` |
| `tstats` | `\| tstats count from datamodel=Endpoint.Processes where Processes.process_name=cmd.exe by Processes.dest` | Splunk's `tstats`, read as the data model search and `stats` it stands for, so it runs in OpenSearch. CIM nodes map to Signalith's data models (`Endpoint.Processes` is `Endpoint`, `Endpoint.Filesystem` is `Filesystem`, `Network_Traffic.All_Traffic` is `Network_Traffic`), fields drop the node prefix (`Processes.dest` is `dest`) and result columns keep it, as in Splunk. `\| tstats count where index=* by index, sourcetype` counts events of any kind. `by _time span=1h` buckets times, which runs in the server over the newest events. Counts and sums by a data model's main fields read its [summary indexes](summaries.md) when they can. `fillnull_value=null` groups events that lack a by field under that value instead of leaving them out. `summariesonly=` and similar options are accepted and do nothing; `prestats=t` is not supported. It must come first |
| `inputlookup` | `\| inputlookup owners \| stats count by team` | Starts a search with a lookup table's rows instead of events; `max=N` reads at most N rows, and `where` keeps the rows that match search terms (`\| inputlookup owners where team=Web`). It must come first, with nothing before the `\|`, unless it has `append=true`, which adds the table's rows after the rows so far |
| `outputlookup` | `stats count by user \| outputlookup append=t weekly_users` | Writes the rows to a lookup table and passes them on. Admins only, and only when they press Run on the Search page; re-runs, detections, dashboards and API tokens cannot. Without `append=` it only makes a new table; `append=t` adds rows and `append=f` replaces the table. Each write is audited. See [Lookups](lookups.md#the-outputlookup-command) |
| `from` | `\| from datamodel:Authentication.Failed_Authentication \| stats count by user` | Splunk's way to start a search over a data model: `\| from datamodel:Authentication` is `datamodel=Authentication`. It takes Signalith's data models and the CIM node names `tstats` takes (such as `Endpoint.Processes` and `Network_Traffic.All_Traffic`), plus `Authentication.Failed_Authentication` and `Authentication.Successful_Authentication`. The events keep their usual field names (`user`, not `Authentication.user`). `\| from lookup:owners` is `\| inputlookup owners`. It must come first, with nothing before the `\|`; set the time range with the time picker |
| `outputlookup` | `stats count by user \| outputlookup append=t weekly_users` | Writes the rows to a lookup table and passes them on. Admins only, from their own searches; detections, dashboards and API tokens cannot. Without `append=` it only makes a new table; `append=t` adds rows and `append=f` replaces the table. Each write is audited. See [Lookups](lookups.md#the-outputlookup-command) |
| `enrich` | `enrich` or `enrich user, dest` | Adds asset and identity context: `<field>_priority`, `_category`, `_bunit`, plus `_owner`, `_location` for assets and `_name`, `_email`, `_manager`, `_watchlist` for users. With no fields it enriches `user`, `src_user`, `src`, `dest`, `host`, `src_host`, `dest_host` and `risk_object` |
| `threatmatch` | `threatmatch` or `threatmatch src, dest` | Keeps only events where a field equals a threat intel indicator. Runs inside OpenSearch, so it must come right after the search (before `stats` and other commands). Adds `threat_match_field`, `threat_match_value`, `threat_indicator`, `threat_type`, `threat_source`, `threat_weight`, `threat_description` and `threat_target` (the system on your side) to each event |
| `intel` | `intel` or `intel src, url` | Adds `<field>_intel_source`, `_intel_type`, `_intel_weight` and `_intel_description` where a value is a known indicator. Works on any result, including after `stats` |

With no fields, `threatmatch` and `intel` check `src`, `dest`, `src_ip`, `dest_ip`,
`dest_host`, `domain`, `query`, `url_domain`, `url`, the hash fields
(`process_sha256`, `process_sha1`, `process_md5`, `process_hash`, `file_hash`,
`file_sha256`, `file_sha1`, `file_md5`, `hash`, `md5`, `sha1`, `sha256`) and the email fields (`sender`, `recipient`, `src_user`,
`user`). The `threat_*` columns are added after OpenSearch returns events, so
aggregate on event fields and add intel afterwards:
`* | threatmatch src | stats count by src, dest | intel src`.

Columns produced by `stats` are referenced by name in later commands, for example
`sort -dc(user)` or `where avg(bytes) > 1000`.

### Stats functions

`stats`, `eventstats` and `timechart` take these, each optionally followed by `as name`:

| Function | Result |
| --- | --- |
| `count`, `count(f)` | Events, or events where `f` has a value |
| `dc(f)` | Distinct values of `f` (an estimate above 3,000 when `stats` runs in OpenSearch, and the result is marked estimated) |
| `sum(f)`, `avg(f)`, `min(f)`, `max(f)`, `range(f)` | Totals, average, smallest, largest, and largest minus smallest. Over `_time` they are in seconds since 1970, as in Splunk, so `min(_time) as firstTime` works with `convert ctime(firstTime)` |
| `median(f)`, `perc95(f)` | The median and any percentile from `perc1` to `perc99` (`p95` works too). When `stats` runs in OpenSearch it estimates these, and the result is marked estimated |
| `stdev(f)`, `var(f)` | Sample standard deviation and variance; 0 for a single value, as in Splunk |
| `stdevp(f)`, `varp(f)`, `sumsq(f)` | Population standard deviation and variance, and the sum of the squares |
| `mode(f)` | The most common value |
| `values(f)` | The distinct values, sorted as text: up to 10,000, or 100 when `stats` runs in OpenSearch. A result that leaves values out is marked truncated |
| `list(f)` | The values, newest first, up to 100 |
| `first(f)`, `latest(f)` | The newest value; `last(f)` and `earliest(f)` give the oldest |

Any function can take an expression instead of a field, as in Splunk: `stats count(eval(action="failure")) as failures, values(eval(if(bytes>1000, dest, null()))) as big_dests by user`. Each needs `as name`. `count(eval(x))` counts the events where `x` is true. A search that uses one runs `stats` in the Signalith server over at most `search.max_events` events instead of in OpenSearch. `stats`, `eventstats`, `streamstats` and `chart` take these.

In `stats` and `eventstats` a field name with `*` covers every matching field, as in Splunk: `stats sum(bytes*) by user` gives `sum(bytes_in)`, `sum(bytes_out)` and so on, and `stats values(*) as * by user` names each column after its field. The `by` fields, and fields starting with `_` unless the pattern does, are left out. Which fields match is known only from the events, so such a `stats` runs in the Signalith server over at most `search.max_events` events. `timechart`, `chart`, `streamstats`, `tstats` and `by` clauses refuse `*` field names rather than give an empty result.

## Expressions (eval and where)

`eval` computes values with expressions, and `where` accepts the same expressions
whenever its condition is more than a field compared with a value:

```
datamodel=Network_Traffic bytes_out>1000000
| eval ratio=round(bytes_out / bytes_in, 1), direction=if(cidrmatch("10.0.0.0/8", dest), "internal", "external")
| where ratio > 10 AND direction="external"
```

In expressions `_time` is seconds since 1970, as in Splunk, so
`where _time >= relative_time(now(), "-1h")` and `eval age=now()-_time` work.

| Syntax | Meaning |
| --- | --- |
| `bytes`, `userIdentity.userName`, `'dc(user)'` | A field's value. Dots between name characters are part of the name, as in Splunk. Before Signalith 0.3.0, `a.b` joined the values of `a` and `b`; a saved search or custom detection written that way now reads the field `a.b`, so write `a . b` to join. Put names with other characters in single quotes (`'event code'`) |
| `"text"`, `42`, `1.5e3` | A string (double quotes) or a number |
| `+ - * / %` | Arithmetic. `+` also joins two strings. Dividing by zero gives null |
| `.` | Joins values as text, with spaces around it: `user . "@" . domain` |
| `= != < <= > >=` | Compare numbers as numbers, everything else as case-sensitive text. A multivalue field equals a value when any of its values does. In the search itself, `<` and `>` with a number on a field stored as text (status codes, ports sent as strings) read each value as a number, which is slower than on a number field: narrow the time range or add other terms when comparing over a lot of data |
| `LIKE` | `user LIKE "adm%"`: `%` is any run of characters, `_` any one character, case-sensitive |
| `AND`, `OR`, `XOR`, `NOT` (or `!`), `( )` | Combine conditions |

A comparison with a missing field is null, which `where` treats as false. Use `isnull()`,
`isnotnull()` or `coalesce()` to handle missing values.

`where` keeps its plain filter reading for conditions such as `count > 20`,
`user=adm*` or `src IN (a, b)`: there the right side is a value, matching ignores case and
`*` is a wildcard, as in a search; a multivalue field matches when one of its values does
(`!=` when none does). A bare name on the right names a field, as in Splunk:
`where bytes_out > bytes_in` compares the two fields when any row has `bytes_in`, and a
row without it does not match; when no row has it, the name is compared as text. Right after the search, where OpenSearch runs the `where`, only a field a data model names is read as a field there; any other bare name is compared as text, so write `where bytes_out > 'my_field'` or move the `where` after a command such as `eval` when comparing with a field of your own. Put a value in double quotes
(`where user="admin"`) to always compare with the text. As soon as the condition uses a
function, arithmetic or a single-quoted field name it is read as an expression, which
compares text case-sensitively as Splunk's `where` does: `where action="Failure"` matches
`failure`, but `where action="Failure" AND len(action) > 0` does not.

| Functions | |
| --- | --- |
| Conditions | `if(cond, then, else)`, `case(cond1, value1, cond2, value2, ...)` (null when none is true), `coalesce(a, b, ...)` (first non-null), `nullif(a, b)`, `null()`, `true()`, `false()` |
| Tests | `isnull(x)`, `isnotnull(x)`, `isnum(x)`, `isstr(x)`, `typeof(x)`, `in(x, v1, v2, ...)`, `like(x, "a%")`, `match(x, "regex")`, `cidrmatch("10.0.0.0/8", ip)`, `isbool(x)`, `isint(x)`, `validate(cond1, "message1", ...)` (the message of the first false condition) |
| Text | `lower(s)`, `upper(s)`, `len(s)`, `substr(s, start[, length])` (start at 1; negative counts from the end), `replace(s, "regex", "with \1")`, `trim(s[, chars])`, `ltrim`, `rtrim`, `urldecode(s)`, `md5(s)`, `sha1(s)`, `sha256(s)`, `sha512(s)`, `printf("%-10s %05.1f", s, x)` (`%s %d %i %f %e %g %x %X %o %c %%`, widths up to 1,000) |
| Numbers | `round(x[, digits])`, `floor(x)`, `ceil(x)`, `abs(x)`, `sqrt(x)`, `pow(x, y)`, `exp(x)`, `ln(x)`, `log(x[, base])`, `min(...)`, `max(...)`, `pi()`, `random()` (a whole number from 0 to 2^31-1), `exact(x)`, `sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `sinh`, `cosh`, `tanh`, `asinh`, `acosh`, `atanh` (radians), `atan2(y, x)`, `hypot(x, y)`, `bit_and(a, b, ...)`, `bit_or`, `bit_xor`, `bit_not(x[, mask])`, `bit_shift_left(x, n)`, `bit_shift_right(x, n)` (on whole numbers from 0 to 2^53) |
| Conversion | `ipmask("255.255.255.0", ip)` (an IPv4 address with the mask applied), `tonumber(s[, base])`, `tostring(x[, "hex" \| "commas" \| "duration"])` |
| Multivalue | `split(s, ",")`, `mvcount(mv)`, `mvindex(mv, start[, end])` (from 0; negative counts from the end), `mvjoin(mv, ",")`, `mvappend(a, b, ...)`, `mvdedup(mv)`, `mvsort(mv)`, `mvfind(mv, "regex")` (the first matching value's index), `mvzip(a, b[, ","])` (pairs of values joined), `mvfilter(match(email, "@corp$"))` (the values for which the expression is true; it must use one field), `mvmap(sizes, sizes * 2)` (the expression for each value). `mvfilter` and `mvmap` go through at most 10 million values in one search, counting the values of nested calls, `mvrange(start, end[, step])` (end not included) |
| JSON | `spath(j, "a.b{}")` and `json_extract(j, "a.b")` (the value at a path, as the `spath` command reads it), `json_keys(j)` (the top-level keys as a JSON array), `json_set(j, path, value, ...)` and `json_delete(j, path, ...)` (dotted object paths such as `a.b.c`; invalid JSON gives null), `json_valid(j)`, `json_array_to_mv(j)`, `json_object("k", v, ...)`, `json_array(v, ...)` |
| Time | `now()` and `time()` (epoch seconds), `strftime(_time, "%Y-%m-%d %H:%M:%S")`, `strptime("2026-10-15", "%Y-%m-%d")` (to epoch seconds). Times are in the search's time zone (UTC unless the Search page sends yours); `strftime` takes epoch seconds or an event's `_time`, `relative_time(t, "-1d@d")` (a Splunk time modifier applied to `t`; `@w` is Sunday) |

Regular expressions use RE2 syntax and are case-sensitive unless they start with `(?i)`.
To keep one search from exhausting the server, a value `eval` builds can be up to 1 MB
(a multivalue field counts all its values), expressions build at most 256 MB across all
rows and commands of one search, a multivalue field holds up to 10,000 values (each
value counts 48 bytes besides its text toward the 256 MB, on every row that holds it, so
about five million short values fit in one search), one
expression has at most 10,000 terms, and one search evaluates at most 500 million
expression steps (about 100 steps for each of 20 assignments over 100,000 events fits
with room to spare). Each regular expression a command or function runs over a value
counts toward those steps by the value's length times the pattern's size, so the search's
time limit applies between values; one that would run for more than about a second over
one value (a pattern such as `a{0,900}Z` over 250 KB) is refused, so shorten the value
first, with `substr` for example. Values that `fillnull` adds count toward the 256 MB like
those `eval` builds.

## Asking in plain English

The box above the query editor (and `signalith ask "..."`) turns a question into a
query, such as *top 10 users with failed logins today*, *users who logged in to more
than 3 hosts* or *powershell spawned by winword on dc01*. It lists how it read each
phrase, so you can see why the query looks the way it does and edit it. The built-in
translator works offline. Words it does not understand are listed rather than guessed
at. It understands:

| You write | It adds |
| --- | --- |
| logins, processes, connections, account changes, risk, dns, web requests, registry, suricata or wazuh alerts, certificates | `datamodel=...` |
| account lockouts, locked out | `signature_id=4740` (Windows), by user when the question asks about accounts |
| dns queries for evil.com, web requests with status 500, requests to example.com | `query=`, `status=`, `dest_host=` |
| failed, successful, blocked, allowed, created, deleted | `action=...` |
| from 10.0.0.5, to web1, on dc01, by alice, port 22, user bob | field filters; `not`/`except` negates |
| powershell, cmd, certutil, mimikatz.exe, spawned by winword | `process_name`, `parent_process_name` |
| containing mimikatz, "quoted text" | `process=*...*` for processes, text search otherwise |
| last 4 hours, past 7 days, today, yesterday, this week, on november 1, in october, since monday, before 2026-11-01, between november 1 and november 3 | `earliest=` and `latest=` (a date without a year is the latest one that is not after today) |
| how many, distinct users, total bytes, average bytes | `stats count`, `dc()`, `sum()`, `avg()` |
| median bytes, 95th percentile of duration, standard deviation of bytes | `median()`, `perc95()`, `stdev()` |
| per user, by source ip, for each host | `by ...` |
| top 10 users, most common processes, rare processes | `top`, `rare`, or `stats ... \| sort \| head` |
| latest login per user, most recent process for each host | `dedup user` (events come newest first) |
| more than 5, at least 3 hosts | `where count>5`; `stats dc(dest) as distinct_dest ... \| where distinct_dest>=3` |
| per hour, over time, daily | `timechart` |
| show user, src and dest | `table _time, user, src, dest` |

Names from the asset and identity lists are recognized as users or hosts. A word that
ends up in no filter, grouping or data model counts as not understood, even when it
is a field name: "service account logins from workstations" keeps only `logins`, so
it is not read as understood. A question less than 80% understood is shown with its
query but not run until you check the query and run it.

### Using an AI model

An AI model is optional. When `assistant.provider` is set, questions the translator
only partly understands go to the model instead, and every question does when you
tick **Use AI**. Only the question and the field list are sent, never your events. The
parser checks the model's query before you see it, and the Search page runs it at once
unless it runs more searches of its own (`map`, `join`, `append`, `union` or a subsearch
in `[ ]`): those wait for you to check and run them. Point `assistant.url` at a local
Ollama or LM Studio server to keep everything on site (plain `http://` works for
`localhost`, private addresses, and names such as `ollama` or `ollama.lan` that resolve
to one when Signalith connects; for a model beyond your network use `https://`, or turn
on `assistant.allow_insecure_http`):

```yaml
assistant:
  provider: openai
  url: http://localhost:11434/v1
  model: llama3.1
```

The AI assistant can also be set on the **Settings** page (see
[Server settings](settings.md)), and its settings are in the
[configuration table](configuration.md#all-settings).

## How queries run

- The search and any `where` commands that come before the first `stats`, `timechart`
  or `top` run inside OpenSearch, so they scale with the cluster.
- `stats` and `top` use composite aggregations and page through every group, up to
  50,000 groups. With more groups than that, OpenSearch ranks them instead and keeps the
  top ones: for `top` and `rare` by count, for `stats ... | sort -<column> | head N` by
  that column (count, `dc`, `sum`, `avg`, `min` or `max`), and for other `stats` with a
  `count` by event count.
  When the rows kept are all the search shows (`top limit=10`, `head 10`) the result is
  marked *Ranked*; otherwise it is marked truncated. With several shards, counts of groups
  near the cut can be slightly low.
- `threatmatch` becomes `terms` filters of indicator values (10,000 per clause) and
  prefix filters for networks, so matching runs inside OpenSearch too.
- Commands after that run in the Signalith server on the aggregated rows. So do `eval`,
  `rex`, `dedup`, `eventstats`, `streamstats`, `bin`, `regex`, `append`, `appendpipe`,
  `xyseries`, `untable`, `spath`, `fromjson`, `mvexpand`, `mvcombine`, `nomv`, `strcat`, `rangemap`, `foreach`, `makemv`, `reverse`, `tail`, `uniq`, `convert`, `addtotals`, and a
  `where` written as an expression, wherever they are.
- An event search without `stats` returns the newest 100 events, or up to
  `search.max_events` (10,000 by default and at most, the most OpenSearch returns for one
  search) when later commands need to sort, filter, de-duplicate, join, aggregate, total
  or reshape them all (`addcoltotals`, `addtotals col=t`, `accum`, `reverse`, `uniq`,
  `transpose`, `untable`, `xyseries`, `map` among them), and inside a subsearch: one among
  the search terms, `join`, `append`, `union`, `multisearch`, `set`, or a `map` search. When
  more events match than that, those commands
  see only the newest ones and the result is marked *Sampled* (Explain says so too, as
  do dashboard panels, notebook and case searches, and a detection's **Last run**). To
  work on more events, filter in the search or aggregate with `stats` first.
- Wildcard values (`*`, `?`) can be up to 1,000 characters long, and the wildcard values
  in `where` commands up to 4,096 characters together (`where` runs over every row in the
  server, so put long filters in the search before the first `|`). An `IN` list holds at
  most 1,000 values.
- At most 8 searches run at once (detections are counted separately), and one user's
  searches take at most 4 of those turns. Others wait their turn for up to 15 seconds,
  then fail with "Signalith is busy running other searches" (or "You already have several
  searches running"); try again shortly. A search's turn lasts until its result has been
  sent, and the client has 2 minutes to read it.
- A search's result (on the Search page, in a dashboard panel or a notebook) may come to at
  most 128 MB written out as JSON, counting each value every time a row holds it, and the
  field and column names; 10,000 events of several KB each fit. One row may come to at most
  16 MB, and a field or column name to at most 1,024 bytes. Keep fewer fields with `fields`
  or `table`, or fewer rows with `head`.
- What OpenSearch sends back to one search (events, or groups for `stats`) may come to at
  most 128 MB in all, its subsearches and `append`s included, and to 128 MB for one
  dashboard run or notebook run; all running searches together, detections included, hold
  at most 512 MB of it (an eighth of the server's memory when that is less, but never under
  64 MB), and a search past that waits its turn, in the order searches asked; a quarter is
  kept for detections. A search for events whose
  answer would be larger reads fewer of them, the newest, and its result is marked
  truncated; other searches fail with an error saying so. Narrow them with a shorter time
  range or more search terms, or count with `stats` right after the search.
- A text value of a stored event longer than 64 KB is cut when the event arrives: its first
  48 KB and its end are kept, with a note between them (search for `"Signalith cut"`) that
  gives the whole value's size. If an event's values still come to more than
  256 KB together, each value longer than 8 KB is cut the same way to 8 KB, or to 2 KB if
  that is still not enough. The note can be found by a search only in `message` and other
  text fields: a cut value in a keyword field is still too long to be indexed. The reliable
  signal is the `signalith_ingest_values_cut_total` metric, which counts cut events, and the
  `ingest.values_cut` audit record, which names their senders and hosts.
- A query is at most 128 KB as Signalith writes it back (Explain shows that form), with at
  most 1,000 commands, 10,000 search terms, and `NOT`, `AND` and `OR` nested at most 100
  deep.
- One user may start 60 searches at once and one a second after that (the Search page
  sends a few for each search you run); past that the answer is `429` with `Retry-After`.
  Explain, the query builder and parsing a query have a rate of their own, as large.

Use **Explain** in the UI, or `signalith query -explain "<query>"`, to see the plain-English
steps and the exact OpenSearch request.
