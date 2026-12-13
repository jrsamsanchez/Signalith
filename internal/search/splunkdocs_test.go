// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
)

// docExamples are worked examples from Splunk's published search
// reference (Splunk Enterprise 10.0 SPL Search Reference): each search
// is the documented one, or the documented input rebuilt with
// makeresults, and want is the answer the page gives, as fmt prints the
// result rows. page names the reference page the answer comes from.
//
// The answers are taken from the documentation, never from running
// Splunk. Where a page shows times, it shows them in US Pacific time;
// these searches run in UTC, so those answers are moved by the
// page's UTC offset, as the comment on the case says.
var docExamples = []struct{ page, q, want string }{
	// Statistical and charting functions: aggregate functions.
	{"Aggregate functions: median (even count is the higher middle value)",
		`| makeresults count=4 | streamstats count as n | eval v=case(n=1,50,n=2,100,n=3,200,n=4,300) | stats median(v) as m`,
		`[map[m:200]]`},
	{"Aggregate functions: median",
		`| makeresults count=7 | streamstats count as n | eval c=case(n=1,8,n=2,13,n=3,34,n=4,37,n=5,38,n=6,58,n=7,74) | stats median(c) as m`,
		`[map[m:37]]`},
	{"Aggregate functions: perc",
		`| makeresults count=10 | streamstats count as Y | stats perc50(Y) as a, perc95(Y) as b`,
		`[map[a:5.5 b:9.55]]`},
	{"Aggregate functions: stdev is the sample standard deviation",
		`| makeresults count=4 | streamstats count as n | eval v=case(n=1,2,n=2,4,n=3,4,n=4,6) | stats stdev(v) as s, stdevp(v) as p`,
		`[map[p:1.4142135623730951 s:1.632993161855452]]`},
	// Multivalue stats and chart functions.
	{"Multivalue stats and chart functions: values is lexicographic",
		`| makeresults count=120 | streamstats count AS rowNumber | stats values(rowNumber) AS numbers | eval f=mvindex(numbers, 0, 6) | table f`,
		`[map[f:[1 10 100 101 102 103 104]]]`},
	{"Multivalue stats and chart functions: list keeps event order and 100 values",
		`| makeresults count=120 | streamstats count AS rowNumber | stats list(rowNumber) AS numbers | eval n=mvcount(numbers), f=mvindex(numbers, 0, 4) | table n f`,
		`[map[f:[1 2 3 4 5] n:100]]`},
	// Event order functions.
	{"Event order functions: first and last",
		`| makeresults count=5 | streamstats count | eval _time=_time-(count*3600) | eval field1=20-count | stats first(field1) as f, last(field1) as l, earliest(field1) as e, latest(field1) as la`,
		`[map[e:15 f:19 l:15 la:19]]`},

	// Evaluation functions: comparison and conditional.
	{"Comparison and conditional functions: case",
		`| makeresults | eval s=split("200,404,500,408", ",") | mvexpand s | eval status=tonumber(s), d=case(status==200, "OK", status==404, "Not found", status==500, "Internal Server Error"), e=case(status==200, "OK", status==404, "Not found", true(), "Other") | table status d e`,
		`[map[d:OK e:OK status:200] map[d:Not found e:Not found status:404] map[d:Internal Server Error e:Other status:500] map[e:Other status:408]]`},
	{"Comparison and conditional functions: cidrmatch",
		`| makeresults | eval a=if(cidrmatch("192.0.2.0/24", "192.0.3.0"), "t", "f"), b=if(cidrmatch("2001:0db8:ffff:ffff:ffff:ffff:ffff:ff00/120", "2001:0db8:ffff:ffff:ffff:ffff:ffff:ff99"), "t", "f"), c=if(cidrmatch("192.0.2.0/24", "192.0.2.56"), "t", "f") | table a b c`,
		`[map[a:f b:t c:t]]`},
	{"Comparison and conditional functions: if",
		`| makeresults | eval error=split("200,500", ",") | mvexpand error | eval r=if(error == 200, "OK", "Error") | table r`,
		`[map[r:OK] map[r:Error]]`},
	{"Comparison and conditional functions: like and match",
		`| makeresults | eval field=split("foobar,barfoo", ",") | mvexpand field | eval l=if(like(field, "foo%"), "yes a foo", "not a foo"), ip=if(match("10.0.0.1", "^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"), 1, 0) | table l ip`,
		`[map[ip:1 l:yes a foo] map[ip:1 l:not a foo]]`},
	{"Comparison and conditional functions: nullif",
		`| makeresults | eval a=nullif("buttercup", "mistmane"), b=nullif("rarity", "rarity") | table a b`,
		`[map[a:buttercup]]`},
	{"Comparison and conditional functions: in",
		`| makeresults | eval status=split("400,200,404", ",") | mvexpand status | where status in("400", "401", "403", "404") | table status`,
		`[map[status:400] map[status:404]]`},

	// Evaluation functions: multivalue.
	{"Multivalue eval functions: mvindex",
		`| makeresults | eval names=split("alex,celestino,claudia,david,ikraam,nyah,rutherford,wei", ","), a=mvindex(names, 2), b=mvjoin(mvindex(names, 0, 3), ","), p=split("buttercup,dash,flutter,honey,ivory,minty,pinky,rarity", ","), c=mvindex(p, -1), d=mvindex(p, -3), e=mvjoin(mvindex(p, -3, -1), ","), f=mvindex(p, 9) | table a b c d e f`,
		`[map[a:claudia b:alex,celestino,claudia,david c:rarity d:minty e:minty,pinky,rarity]]`},
	{"Multivalue eval functions: mvcount, mvrange, mvsort, mvzip, mvfind",
		`| makeresults | eval c=mvcount(nofield), r=mvjoin(mvrange(1, 11, 2), ","), s=mvjoin(mvsort(split("10,9,70,100", ",")), ","), z=mvjoin(mvzip(split("a,b", ","), split("1,2", ",")), "|"), f=mvfind(split("a,b", ","), "x") | table c r s z f`,
		`[map[r:1,3,5,7,9 s:10,100,70,9 z:a,1|b,2]]`},
	{"Multivalue eval functions: mvjoin",
		`| makeresults | eval base=mvrange(1, 6), j=mvjoin(base, " OR ") | table j`,
		`[map[j:1 OR 2 OR 3 OR 4 OR 5]]`},
	{"Multivalue eval functions: split",
		`| makeresults | eval a=mvjoin(split("abcd", ""), ","), b=mvjoin(split("1a2b3c4def567890", "def"), ","), c=mvjoin(split("name::value", "::"), ",") | table a b c`,
		`[map[a:a,b,c,d b:1a2b3c4,567890 c:name,value]]`},

	// Evaluation functions: text.
	{"Text functions: len, trim, ltrim, rtrim",
		`| makeresults | eval a=len("buttercup"), b="[".ltrim("   ZZZZabcZZ ", " Z")."]", c="[".rtrim(" ZZZZabcZZ ", " Z")."]", d=trim(" ZZZZabcZZ ", " Z") | table a b c d`,
		`[map[a:9 b:[abcZZ ] c:[ ZZZZabc] d:abc]]`},
	{"Text functions: replace with back references",
		`| makeresults | eval d=replace("1/14/2023", "^(\d{1,2})/(\d{1,2})/", "\2/\1/") | table d`,
		`[map[d:14/1/2023]]`},
	{"Text functions: substr",
		`| makeresults | eval s=substr("string", 1, 3).substr("string", -3) | table s`,
		`[map[s:string]]`},
	{"Text functions: urldecode",
		`| makeresults | eval u=urldecode("http%3A%2F%2Fwww.splunk.com%2Fdownload%3Fr%3Dheader") | table u`,
		`[map[u:http://www.splunk.com/download?r=header]]`},

	// Evaluation functions: mathematical.
	{"Mathematical functions: ceiling, floor, round, sqrt",
		`| makeresults | eval a=ceil(1.9), b=floor(1.9), c=round(3.5), d=round(2.555, 2), e=sqrt(9) | table a b c d e`,
		`[map[a:2 b:1 c:4 d:2.56 e:3]]`},

	// Evaluation functions: conversion.
	{"Conversion functions: tonumber",
		`| makeresults | eval a=tonumber("0101", 2), b=tonumber("0A4", 16) | table a b`,
		`[map[a:5 b:164]]`},
	{"Conversion functions: tostring",
		`| makeresults | eval a=tostring(9, "binary"), b=tostring(15, "hex"), c=tostring(12345.6789, "commas"), d=tostring(615, "duration"), e=tostring(1==1) | table a b c d e`,
		`[map[a:1001 b:0xF c:12,345.68 d:00:10:15 e:True]]`},
	{"Conversion functions: printf",
		`| makeresults | eval a=printf("%d,%i,%d", -2, 4, 30), b=printf("%.2f", pi()), c=printf("%04d", 1), d=printf("%x,%X", 10, 10), e=printf("100%%"), f=printf("%.2e", 5139), g=printf("%o", 255), h=printf("%c,%c", 65, "Foo"), i=printf("%-4d", 1)."|", j=printf("%+4d", 1), k=printf("%#x", 1), l=printf("%.2g,%.2g", pi(), 123), m=printf("%s%z", "foo", "bar"), n=printf("%u", 99) | table a b c d e f g h i j k l m n`,
		`[map[a:-2,4,30 b:3.14 c:0001 d:a,A e:100% f:5.14e+03 g:377 h:A,F i:1   | j:  +1 k:0x1 l:3.1,1.2e+02 m:foobar n:99]]`},
	{"Conversion functions: ipmask",
		`| makeresults | eval a=ipmask("255.255.255.0", "10.20.30.120"), b=ipmask("0.255.0.224", "10.20.30.120") | table a b`,
		`[map[a:10.20.30.0 b:0.20.0.96]]`},

	// Evaluation functions: informational.
	{"Informational functions: typeof",
		`| makeresults | eval a=typeof(12).typeof("string").typeof(1==2).typeof(badfield), b=typeof(_time) | table a b`,
		`[map[a:NumberStringBoolInvalid b:Number]]`},
	{"Informational functions: isnum, isbool",
		`| makeresults | eval a=if(isnum("anystring"), "t", "f"), b=if(isbool(1==2), "t", "f") | table a b`,
		`[map[a:f b:t]]`},

	// Evaluation functions: bitwise.
	{"Bitwise functions",
		`| makeresults | eval a=bit_and(12, 9), b=bit_and(4, 6), c=bit_or(4, 2), d=bit_xor(3, 2), e=bit_shift_left(2, 1), f=bit_shift_right(4, 1), g=bit_not(9, 15), h=bit_shift_left(1, 53), i=bit_not(9), j=bit_or(2, 25), k=bit_shift_left(67, 1) | table a b c d e f g h i j k`,
		`[map[a:8 b:4 c:6 d:1 e:4 f:2 g:6 h:0 i:9007199254740982 j:27 k:134]]`},

	// Evaluation functions: date and time; date and time format
	// variables.
	{"Date and time functions: strftime (shown 2022-08-14 14:00:15, here in UTC)",
		`| makeresults | eval _time=1660485615, hm=strftime(_time, "%H:%M"), m=strftime(_time, "%Y-%m-%dT%H:%M:%S.%Q") | table hm m`,
		`[map[hm:14:00 m:2022-08-14T14:00:15.000]]`},
	{"Date and time functions: strftime of nanoseconds (page shows 06:55 Pacific, 13:55 UTC)",
		`| makeresults | eval StartTimestamp="1521467703049000000" | eval starttime=strftime(StartTimestamp/pow(10,9), "%Y-%m-%dT%H:%M:%S.%Q") | table starttime`,
		`[map[starttime:2018-03-19T13:55:03.049]]`},
	{"Date and time functions: strptime (page shows 1534143600 for Pacific; UTC is 7 hours earlier)",
		`| makeresults | eval startunix=strptime("Mon Aug 13 00:00:00 2018", "%a %B %d %H:%M:%S %Y") | table startunix`,
		`[map[startunix:1534118400]]`},
	{"Date and time functions: strptime of %s",
		`| makeresults | eval epoch_time=strptime("1534143600", "%s") | table epoch_time`,
		`[map[epoch_time:1534143600]]`},
	{"Date and time functions: strptime formats with subseconds",
		`| makeresults | eval a=strptime("Mon July 23 2022 17:19:01.89", "%a %B %d %Y %H:%M:%S.%N"), b=strptime("Mon 7/23/2022 17:19:01.89", "%a %m/%d/%Y %H:%M:%S.%N"), c=strptime("2022/07/23 17:19:01.89", "%Y/%m/%d %H:%M:%S.%N"), d=strptime("2022-07-23T17:19:01.89", "%Y-%m-%dT%H:%M:%S.%N") | eval a=printf("%.2f", a), b=printf("%.2f", b), c=printf("%.2f", c), d=printf("%.2f", d) | table a b c d`,
		`[map[a:1658596741.89 b:1658596741.89 c:1658596741.89 d:1658596741.89]]`},
	{"Date and time format variables: strptime with directives side by side",
		`| makeresults | eval a=strptime("2022 0730", "%Y %m%S"), b=strptime("20220723171901", "%Y%m%d%H%M%S"), c=strptime("07232022", "%m%d%Y"), d=strptime("2022-07-23 1719", "%F %H%M"), e=strptime("2022-07-23 0517", "%F %I%M"), f=strptime("2022 17:19:0105", "%Y %T%m"), g=strptime("2022204", "%Y%j"), h=strptime("7/23/2022", "%m/%d/%Y") | eval a=strftime(a, "%m %S"), b=strftime(b, "%F %T"), c=strftime(c, "%F"), d=strftime(d, "%H:%M"), e=strftime(e, "%F %H:%M"), f=strftime(f, "%m %T"), g=strftime(g, "%F"), h=strftime(h, "%F") | table a b c d e f g h`,
		`[map[a:07 30 b:2022-07-23 17:19:01 c:2022-07-23 d:17:19 e:2022-07-23 05:17 f:05 17:19:01 g:2022-07-23 h:2022-07-23]]`},
	{"Date and time format variables: strptime (page shows 1671126322 for Pacific; UTC is 8 hours earlier)",
		`| makeresults | eval t=strptime("2022-12-15 09:45:22", "%Y-%m-%d %H:%M:%S") | table t`,
		`[map[t:1671097522]]`},
	{"Date and time format variables: strftime examples (page shows Pacific; here UTC)",
		`| makeresults | eval _time=strptime("2025-04-29 23:45:22", "%Y-%m-%d %H:%M:%S"), a=strftime(_time, "%Y-%m-%d"), b=strftime(_time, "%b %d, %Y"), c=strftime(_time, "%B %d, %Y"), d=strftime(_time, "%a %b %d, %Y"), e=strftime(_time, "%Y-%m-%dT%H:%M:%S.%Q"), f=strftime(_time, "%m-%d-%Y %I:%M:%S %p"), g=strftime(_time, "%d/%b/%Y:%H:%M:%S.%f %z"), h=strftime(_time, "%s"), i=strftime(_time, "%T"), j=strftime(_time, "%F") | table a b c d e f g h i j`,
		`[map[a:2025-04-29 b:Apr 29, 2025 c:April 29, 2025 d:Tue Apr 29, 2025 e:2025-04-29T23:45:22.000 f:04-29-2025 11:45:22 PM g:29/Apr/2025:23:45:22.000000 +0000 h:1745970322 i:23:45:22 j:2025-04-29]]`},

	// Search commands.
	{"sort: numbers before letters, upper case before lower case",
		`| makeresults | eval v=split("10,9,70,100,abc,B", ",") | mvexpand v | sort str(v) | table v`,
		`[map[v:10] map[v:100] map[v:70] map[v:9] map[v:B] map[v:abc]]`},
	{"sort: numbers sort by value automatically",
		`| makeresults | eval v=split("10,9,70,100", ",") | mvexpand v | sort v | table v`,
		`[map[v:9] map[v:10] map[v:70] map[v:100]]`},
	{"sort: IP addresses sort as addresses",
		`| makeresults | eval ip=split("10.0.0.10,10.0.0.9,9.1.1.1", ",") | mvexpand ip | sort ip | table ip`,
		`[map[ip:9.1.1.1] map[ip:10.0.0.9] map[ip:10.0.0.10]]`},
	{"sort: results missing the field come last in either order",
		`| makeresults count=3 | streamstats count as n | eval v=if(n=2, null(), n) | sort -v | table n`,
		`[map[n:3] map[n:1] map[n:2]]`},
	{"sort: results missing the field come last in either order (ascending)",
		`| makeresults count=3 | streamstats count as n | eval v=if(n=2, null(), n) | sort v | table n`,
		`[map[n:1] map[n:3] map[n:2]]`},
	{"search: field!=value needs the field; NOT field=value does not",
		`| makeresults count=3 | streamstats count as n | eval f=case(n=1, "value1", n=2, "value2") | search f!="value2" | table n`,
		`[map[n:1]]`},
	{"search: field!=value needs the field; NOT field=value does not (NOT)",
		`| makeresults count=3 | streamstats count as n | eval f=case(n=1, "value1", n=2, "value2") | search NOT f="value2" | table n`,
		`[map[n:1] map[n:3]]`},
	{"search: NOT field=* finds events without the field, field!=* finds none",
		`| makeresults count=2 | streamstats count as n | eval f=if(n=1, "x", null()) | search NOT f=* | table n`,
		`[map[n:2]]`},
	{"search: field!=* finds no events",
		`| makeresults count=2 | streamstats count as n | eval f=if(n=1, "x", null()) | search f!=* | stats count`,
		`[map[count:0]]`},
	{"search: IN with wildcards",
		`| makeresults | eval error_code=split("400,401,402,500,503", ",") | mvexpand error_code | search error_code IN (40*, 500) | table error_code`,
		`[map[error_code:400] map[error_code:401] map[error_code:402] map[error_code:500]]`},
	{"search: CIDR ranges match addresses",
		`| makeresults | eval ip=split("10.10.10.12,50.10.10.17,10.10.10.23", ",") | mvexpand ip | search ip="10.10.10.0/24" | table ip`,
		`[map[ip:10.10.10.12] map[ip:10.10.10.23]]`},
	{"search: CIDR ranges match addresses (IPv4 and IPv6)",
		`| makeresults | eval ip=split("192.0.2.56,2001:db8:ffff:ffff:ffff:ffff:ffff:ff99,2001:db8::1", ",") | mvexpand ip | search ip="192.0.2.0/24" OR ip="2001:db8:ffff:ffff:ffff:ffff:ffff:ff00/120" | table ip`,
		`[map[ip:192.0.2.56] map[ip:2001:db8:ffff:ffff:ffff:ffff:ffff:ff99]]`},
	{"search: CIDR ranges match addresses (a value holding the range itself matches as text)",
		`| makeresults | eval rule=split("10.0.0.0/8,10.1.2.3,192.168.0.1", ",") | mvexpand rule | search rule="10.0.0.0/8" | table rule`,
		`[map[rule:10.0.0.0/8] map[rule:10.1.2.3]]`},
	{"sort: IP addresses sort as addresses (numbers, then addresses, then other text)",
		`| makeresults | eval v=split("zz,10.0.0.10,!x,5,9.1.1.1,abc", ",") | mvexpand v | sort v | table v`,
		`[map[v:5] map[v:9.1.1.1] map[v:10.0.0.10] map[v:!x] map[v:abc] map[v:zz]]`},
	{"search: comparisons are numeric for two numbers, lexicographic otherwise",
		`| makeresults | eval v=split("10,100,70,9,abc", ",") | mvexpand v | search v>50 | table v`,
		`[map[v:100] map[v:70] map[v:abc]]`},
	{"search: values match without regard to case",
		`| makeresults | eval user=split("Bob,bob,alice", ",") | mvexpand user | search user=bob | table user`,
		`[map[user:Bob] map[user:bob]]`},
	{"dedup: keeps the first event; events without the field are dropped unless keepempty=true",
		`| makeresults count=4 | streamstats count as n | eval f=case(n=1, "a", n=2, "a", n=3, "b") | dedup f | table n`,
		`[map[n:1] map[n:3]]`},
	{"dedup: keepempty=true keeps events without the field",
		`| makeresults count=4 | streamstats count as n | eval f=case(n=1, "a", n=2, "a", n=3, "b") | dedup f keepempty=true | table n`,
		`[map[n:1] map[n:3] map[n:4]]`},
	{"dedup: keeps N events of each value",
		`| makeresults count=4 | streamstats count as n | eval f=if(n<4, "a", "b") | dedup 2 f | table n`,
		`[map[n:1] map[n:2] map[n:4]]`},
	{"dedup: sortby decides which duplicate stays",
		`| makeresults count=3 | streamstats count as n | eval f="a" | dedup f sortby -n | table n`,
		`[map[n:3]]`},
	{"fillnull: fills with 0 by default",
		`| makeresults count=2 | streamstats count as n | eval kbps=if(n=1, 5, null()) | fillnull | table n kbps`,
		`[map[kbps:5 n:1] map[kbps:0 n:2]]`},
	{"fillnull: a named field is created where missing",
		`| makeresults count=2 | streamstats count as n | eval host=if(n=1, "web", null()) | fillnull value=unknown host bytes | table n host bytes`,
		`[map[bytes:unknown host:web n:1] map[bytes:unknown host:unknown n:2]]`},
	{"convert: dur2sec, rmunit, rmcomma, mstime",
		`| makeresults | eval delay="00:10:15", duration="212 sec", n="1,000,000.00", m="01:02.5" | convert dur2sec(delay) rmunit(duration) rmcomma(n) mstime(m) | table delay duration n m`,
		`[map[delay:615 duration:212 m:62.5 n:1000000]]`},
	{"convert: ctime with timeformat and AS keeps the field (page shows Pacific; here UTC)",
		`| makeresults | eval _time=1522196414.839 | convert timeformat="%H:%M:%S" ctime(_time) AS c_time | table c_time`,
		`[map[c_time:00:20:14]]`},
	{"convert: default timeformat is %m/%d/%Y %H:%M:%S, replacing the field",
		`| makeresults | eval t=1522196414 | convert ctime(t) | table t`,
		`[map[t:03/28/2018 00:20:14]]`},
	{"convert: num removes values it cannot convert",
		`| makeresults | eval b="x", a="12" | convert num(b) num(a) | table a b`,
		`[map[a:12]]`},
	{"rangemap: inclusive ranges, default value",
		`| makeresults | eval m=split("3.7,3.9,4.3,4.4,4.9,5.0,5.2", ",") | mvexpand m | eval magnitude=tonumber(m) | rangemap field=magnitude light=3.9-4.3 strong=4.4-4.9 severe=5.0-9.0 default=weak | table range`,
		`[map[range:weak] map[range:light] map[range:light] map[range:strong] map[range:strong] map[range:severe] map[range:severe]]`},
	{"rangemap: overlapping ranges give every name that applies",
		`| makeresults | eval v=10 | rangemap field=v low=1-10 elevated=5-15 | table range`,
		`[map[range:[low elevated]]]`},
	{"rangemap: default is None",
		`| makeresults | eval count=split("0,50,101", ",") | mvexpand count | rangemap field=count low=0-0 elevated=1-100 | table range`,
		`[map[range:low] map[range:elevated] map[range:None]]`},
	{"rex: max_match=0 gives multivalue fields",
		`| makeresults | eval _raw="a$1,b$2" | rex max_match=0 "(?<field>\w+)\$(?<value>\d+)" | table field value`,
		`[map[field:[a b] value:[1 2]]]`},
	{"rex: named groups from a field",
		`| makeresults | eval savedsearch_id="bob;search;my_saved_search" | rex field=savedsearch_id "(?<user>\w+);(?<app>\w+);(?<SavedSearchName>\w+)" | table user app SavedSearchName`,
		`[map[SavedSearchName:my_saved_search app:search user:bob]]`},
	{"rex: mode=sed",
		`| makeresults | eval cc="1234-5678-9012-3456" | rex field=cc mode=sed "s/(\d{4}-){3}/XXXX-XXXX-XXXX-/g" | table cc`,
		`[map[cc:XXXX-XXXX-XXXX-3456]]`},
	{"streamstats: running count, and current=f leaves out the current event",
		`| makeresults count=3 | streamstats count as a | streamstats current=f count as b | table a b`,
		`[map[a:1 b:0] map[a:2 b:1] map[a:3 b:2]]`},
	{"streamstats: window",
		`| makeresults count=4 | streamstats count as foo | streamstats window=2 avg(foo) as w | table w`,
		`[map[w:1] map[w:1.5] map[w:2.5] map[w:3.5]]`},
	{"top: count and percent, six decimals",
		`| makeresults | eval a=split("x,x,y", ",") | mvexpand a | top a`,
		`[map[a:x count:2 percent:66.666667] map[a:y count:1 percent:33.333333]]`},
	{"top: showperc=f and countfield",
		`| makeresults | eval a=split("x,x,y", ",") | mvexpand a | top 1 a showperc=f countfield=total`,
		`[map[a:x total:2]]`},
	{"spath: arrays with {}",
		`| makeresults | eval _raw="{\"commits\":[{\"id\":\"a1\"},{\"id\":\"b2\"}]}" | spath | table commits{}.id`,
		`[map[commits{}.id:[a1 b2]]]`},
}

// docDifferences are documented examples whose answer in Signalith
// differs on purpose: splunk is the documented answer, want Signalith's.
// docs/compatibility.md lists each under "Works differently".
var docDifferences = []struct{ page, q, splunk, want string }{
	// Values that are both numbers compare by value, so a search runs
	// the same in memory as in OpenSearch, which stores numbers as
	// numbers.
	{"search: \"1\" does not match \"1.0\"",
		`| makeresults | eval v=split("1,1.0", ",") | mvexpand v | search v=1 | table v`,
		`[map[v:1]]`, `[map[v:1] map[v:1.0]]`},
	// tonumber gives nothing for text it cannot read, so one bad value
	// does not stop a detection.
	{"Conversion functions: tonumber(\"seven\") fails the search",
		`| makeresults | eval x=tonumber("seven") | eval ok=if(isnull(x), "null", "set") | table ok`,
		`error`, `[map[ok:null]]`},
}

// docNotSupported are documented examples that use something Signalith
// does not have. None is used by Splunk's security_content searches,
// which is what the query language follows (docs/compatibility.md,
// Missing). The test fails when one starts to run, so it can move to
// docExamples.
var docNotSupported = []struct{ page, q string }{
	{"Aggregate functions: exactperc", `| makeresults | eval v=1 | stats exactperc50(v)`},
	{"Aggregate functions: upperperc", `| makeresults | eval v=1 | stats upperperc50(v)`},
	{"Mathematical functions: sigfig", `| makeresults | eval n=sigfig(1.00*1111)`},
	{"Mathematical functions: sum", `| makeresults | eval c=sum(1, 2, 3)`},
	{"Comparison and conditional functions: searchmatch", `| makeresults | eval _raw="x=hi y=bye" | eval x=if(searchmatch("x=hi y=*"), "yes", "no")`},
	{"Conversion functions: toarray", `| makeresults | eval x=toarray(split("1, 2, 3", ","))`},
	{"Conversion functions: printf thousands flag", `| makeresults | eval x=printf("%'d", 12345)`},
	{"Conversion functions: printf * width", `| makeresults | eval x=printf("%*d", 5, 123)`},
	{"Evaluation: unary plus", `| makeresults | eval x=+4`},
	{"rex: offset_field", `| makeresults | eval _raw="abcdefg" | rex offset_field=off "(?<firstfive>abcde)"`},
	{"spath: array index {N}", `| makeresults | eval _raw="{\"a\":[1,2]}" | spath output=v path=a{1}`},
	{"spath: XML attributes {@name}", `| makeresults | eval _raw="<a><b y=\"1\"/></a>" | spath output=v path=a.b{@y}`},
}

// TestSplunkDocExamples checks Signalith gives the answers Splunk's
// search reference documents for its own examples. SEMANTIC_DUMP=1
// prints every result.
func TestSplunkDocExamples(t *testing.T) {
	run := func(q string) string {
		res, err := (&Engine{}).Run(context.Background(), q)
		if err != nil {
			return "error: " + err.Error()
		}
		return fmt.Sprint(res.Rows)
	}
	dump := os.Getenv("SEMANTIC_DUMP") != ""
	for _, c := range docExamples {
		got := run(c.q)
		if dump {
			fmt.Printf("%s\n  %s\n", c.page, got)
			continue
		}
		if got != c.want {
			t.Errorf("%s\n%s\n got %s\nwant %s", c.page, c.q, got, c.want)
		}
	}
	for _, c := range docDifferences {
		if got := run(c.q); got != c.want {
			t.Errorf("%s (a documented difference)\n%s\n got %s\nwant %s", c.page, c.q, got, c.want)
		}
	}
	for _, c := range docNotSupported {
		if got := run(c.q); !strings.HasPrefix(got, "error: ") {
			t.Errorf("%s now runs (%s): move it to docExamples with the documented answer, and update docs/compatibility.md", c.page, got)
		}
	}
}
