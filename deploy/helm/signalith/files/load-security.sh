#!/bin/sh
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Loads OpenSearch's security settings for Signalith's Docker quick start:
# who may sign in (only certificates from Signalith's own OpenSearch CA)
# and what each may do (the files in security/). docker-compose.yml runs
# it as the opensearch-security service on every "docker compose up",
# once OpenSearch has started, and starts Signalith only after it succeeds.
#
# OpenSearch loads these files by itself only as it starts with none
# stored yet, and tries just once, which can fail on a slow computer: it
# then answers every request with "OpenSearch Security not initialized".
# So this checks, and loads the files with securityadmin.sh when
# OpenSearch has no settings loaded, or when the files are not the ones
# this loaded last (the first time it runs, after an update of Signalith,
# or after an edit). When OpenSearch doesn't take a file in time, it tries
# that file again on its own, waiting longer each time, for about 10
# minutes in all. Then it says what to do and fails.
#
# A POSIX sh script. docker-compose.yml runs a copy without Windows line
# endings (CRLF), which a checkout on Windows can give it.

set -u
cd /usr/share/opensearch || exit 1

# How long to keep trying, in seconds.
limit=${SECURITY_LOAD_SECONDS:-600}
# The OpenSearch node to load them into: the opensearch service, or
# localhost in the Helm chart, where this runs next to each node.
host=${OPENSEARCH_HOST:-opensearch}
certs=config/certs
dir=config/opensearch-security
tool=plugins/opensearch-security/tools/securityadmin.sh
# A fingerprint of the files this last loaded, in this service's volume.
state=${SECURITY_STATE_FILE:-data/loaded-files.sha256}
# Each kind of setting securityadmin.sh loads, and its file. The four in
# deploy/docker/opensearch/security are Signalith's; the image has the
# others.
kinds="config:config.yml roles:roles.yml rolesmapping:roles_mapping.yml
internalusers:internal_users.yml actiongroups:action_groups.yml
tenants:tenants.yml nodesdn:nodes_dn.yml whitelist:whitelist.yml
audit:audit.yml allowlist:allowlist.yml"

say() { printf '%s\n' "$*"; }
now() { date +%s; }
start=$(now)
deadline=$((start + limit))
# Nothing new is started after the deadline. What runs then may finish
# within a minute more, and no longer.
hard=$((deadline + 60))
left() { echo $((deadline - $(now))); }
# minutes prints $1 seconds in whole minutes: "less than a minute",
# "1 minute", "3 minutes".
minutes() {
	m=$((($1 + 30) / 60))
	if [ "$1" -lt 60 ]; then
		echo "less than a minute"
	elif [ "$m" -le 1 ]; then
		echo "1 minute"
	else
		echo "$m minutes"
	fi
}

# status prints the HTTP status of OpenSearch's security health check,
# which needs no sign-in: 200 once its security settings are loaded, 503
# while they aren't, 000 when OpenSearch doesn't answer.
status() {
	curl -s -o /dev/null -w '%{http_code}' --max-time 20 \
		--cacert "$certs/root-ca.pem" "https://$host:9200/_plugins/_security/health"
}

# stored prints how many kinds of settings OpenSearch keeps in its
# security index, asked with the admin certificate, which works before
# they are loaded: 0 when there is no such index, nothing when it can't
# tell.
stored() {
	out=$(curl -s --max-time 20 --cacert "$certs/root-ca.pem" --cert "$certs/admin.pem" --key "$certs/admin-key.pem" \
		"https://$host:9200/.opendistro_security/_count") || return 0
	case $out in
	*index_not_found_exception*) echo 0 ;;
	*'"count":'*) echo "$out" | sed -n 's/.*"count":\([0-9][0-9]*\).*/\1/p' ;;
	esac
}

# admin runs securityadmin.sh with the admin certificate and the options
# given, with its output in /tmp/out.txt, and stops it once the time is
# up (giving it at least a minute, but never past the deadline's extra
# minute). Every request it makes waits up to 30 seconds for an answer.
admin() {
	t=$(left)
	[ "$t" -lt 60 ] && t=$((hard - $(now)))
	if [ "$t" -le 0 ]; then
		say "securityadmin.sh ran out of time and was stopped." > /tmp/out.txt
		return 124
	fi
	timeout "$t" "$tool" -h "$host" -p 9200 -icl -arc \
		-cacert "$certs/root-ca.pem" -cert "$certs/admin.pem" -key "$certs/admin-key.pem" \
		"$@" > /tmp/out.txt 2>&1
	rc=$?
	[ "$rc" = 124 ] && say "securityadmin.sh ran out of time and was stopped." >> /tmp/out.txt
	return "$rc"
}

# errors prints the first error line of securityadmin.sh's last run,
# indented, and what it means when OpenSearch didn't answer in time. It
# keeps the line for the summary if this gives up.
errors() {
	line=$(grep -E 'ERR:|FAIL:|Exception|ran out of time' /tmp/out.txt | grep -v 'see errors above' |
		sed 's/^[[:space:]]*//' | cut -c1-300 | head -n 1)
	[ -n "$line" ] || return 0
	say "$line" >> /tmp/errors.txt
	say "    $line"
	case $line in
	*flood-stage*) say "    (OpenSearch's disk is nearly full, so it refuses to store anything.)" ;;
	*imeout*) say "    (OpenSearch didn't answer within 30 seconds: it is busy, or the computer is slow.)" ;;
	esac
}

# check_file stops here when securityadmin.sh's last run found a file it
# can't read: trying again would not help.
check_file() {
	bad=$(grep 'ERR: Seems .* is not in OpenSearch Security' /tmp/out.txt | head -n 1)
	[ -n "$bad" ] || return 0
	file=$(echo "$bad" | sed 's/^ERR: Seems \(.*\) is not in .*/\1/')
	say ""
	say "$(basename "$file") has a mistake, so OpenSearch can't read it:"
	sed -n '/ERR: Seems/,/at \[Source/p' /tmp/out.txt | sed 's/^/    /' | head -n 12
	say "Correct it in deploy/docker/opensearch/security/ (or undo your change there), then run"
	say "docker compose -f deploy/docker/docker-compose.yml up -d again from the folder you cloned Signalith into."
	exit 1
}

# loaded reports whether securityadmin.sh's last run stored kind $1.
loaded() { grep -q "SUCC: Configuration for '$1' created or updated" /tmp/out.txt; }

# fingerprint prints a SHA-256 of every file this loads, without Windows
# line endings, so a checkout with other line endings is no change.
fingerprint() {
	for k in $kinds; do
		f=${k#*:}
		[ -f "$dir/$f" ] || continue
		printf '== %s\n' "$f"
		tr -d '\r' < "$dir/$f"
	done | sha256sum | cut -d' ' -f1
}

delay=5
# wait_a_bit sleeps before the next try, longer each time, up to 30 seconds.
wait_a_bit() {
	d=$delay
	l=$(left)
	[ "$d" -gt "$l" ] && d=$l
	[ "$d" -lt 1 ] && d=1
	say "Trying again in $d seconds (it keeps trying for $(minutes "$l") more)."
	sleep "$d"
	delay=$((delay * 2))
	[ "$delay" -gt 30 ] && delay=30
}

# answered is yes once OpenSearch has answered at all.
answered=no

give_up() {
	say ""
	say "Gave up after $(minutes $(($(now) - start))): $1"
	if [ -s /tmp/errors.txt ]; then
		say "The last errors were:"
		awk '!seen[$0]++' /tmp/errors.txt | tail -n 3 | sed 's/^/    /'
	fi
	say "Signalith does not start until OpenSearch has its security settings. What to do:"
	if [ "$answered" = no ]; then
		say "  - OpenSearch did not start, or stopped. From the folder you cloned Signalith into, see whether"
		say "    it runs (its STATUS says \"Up\"; \"Exited\" or \"Restarting\" when it stopped):"
		say "      docker compose -f deploy/docker/docker-compose.yml ps -a opensearch"
		say "    and look at the end of OpenSearch's own log for the reason:"
		say "      docker compose -f deploy/docker/docker-compose.yml logs opensearch"
		say "  - Once you have fixed what it says, run this again. It runs this step again:"
		say "      docker compose -f deploy/docker/docker-compose.yml up -d"
		say "  - If OpenSearch is up but was only slow to start, run that last command again, too."
		say "Help: the section \"If OpenSearch's security settings aren't loaded\" in docs/opensearch-security.md."
		exit 1
	fi
	if grep -q 'flood-stage' /tmp/errors.txt; then
		say "  - OpenSearch's disk is nearly full, so it refuses to store anything. Free some disk space on"
		say "    this computer (Docker Desktop on Windows keeps its data on drive C: unless you moved it)."
		say "    OpenSearch lifts its block by itself once there is room again."
		say "  - Then, from the folder you cloned Signalith into, run this again. It runs this step again:"
		say "      docker compose -f deploy/docker/docker-compose.yml up -d"
	else
		say "  - From the folder you cloned Signalith into, run this again. It runs this step again:"
		say "      docker compose -f deploy/docker/docker-compose.yml up -d"
		say "  - If it gives up again, OpenSearch is too slow on this computer right now: close other programs,"
		say "    or give Docker more memory and CPU (the help below says how), then run it again."
	fi
	say "  - OpenSearch's own log may say more: docker compose -f deploy/docker/docker-compose.yml logs opensearch"
	say "Help: the section \"If OpenSearch's security settings aren't loaded\" in docs/opensearch-security.md."
	exit 1
}

# 5. Audit retention. Neither of Signalith's logins may delete its audit
# records (roles.yml), so OpenSearch does: an Index State Management
# policy, <prefix>_audit-retention, written here with the admin
# certificate, which OpenSearch then runs it as. It deletes a month of
# audit records SIGNALITH_AUDIT_KEEP_DAYS days (400 by default; 0 keeps
# them forever) plus 45 after the month began: at least 14 days after
# keep_days counted from the month's last day, so Signalith can archive
# it first, and never the current month. To change it, set
# SIGNALITH_AUDIT_KEEP_DAYS (the Helm chart's opensearch.auditKeepDays)
# and run this again (docs/audit.md). A failure here is said, not fatal:
# the records are then kept longer, never deleted sooner.
#
# ism_policy prints the policy for index prefix $1 and keep days $2. It
# must stay the same as ISMPolicy in internal/audit/ism.go.
ism_policy() {
	if [ "$2" -gt 0 ]; then
		after=$(($2 + 45))
		printf '{"policy":{"description":"Signalith audit records (%s_audit-*): keep_days %s, deleted %s days after the month began","default_state":"keep","states":[{"name":"keep","actions":[],"transitions":[{"state_name":"delete","conditions":{"min_index_age":"%sd"}}]},{"name":"delete","actions":[{"delete":{}}],"transitions":[]}],"ism_template":[{"index_patterns":["%s_audit-*"],"priority":100}]}}\n' \
			"$1" "$2" "$after" "$after" "$1"
	else
		printf '{"policy":{"description":"Signalith audit records (%s_audit-*): kept forever","default_state":"keep","states":[{"name":"keep","actions":[],"transitions":[]}],"ism_template":[{"index_patterns":["%s_audit-*"],"priority":100}]}}\n' \
			"$1" "$1"
	fi
}
# admin_send sends method $1 to path $2 with the JSON in file $3, with
# the admin certificate, and sets answer and asked as admin_ask does.
admin_send() {
	answer=$(curl -s --max-time 20 -w '\n%{http_code}' -X "$1" -H 'Content-Type: application/json' --data-binary "@$3" \
		--cacert "$certs/root-ca.pem" --cert "$certs/admin.pem" --key "$certs/admin-key.pem" "https://$host:9200$2")
	asked=$(printf '%s\n' "$answer" | tail -n 1)
	answer=$(printf '%s\n' "$answer" | sed '$d')
	case $asked in
	[1-5][0-9][0-9]) ;;
	*) asked=000 ;;
	esac
}
audit_retention() {
	prefix=${SIGNALITH_INDEX_PREFIX:-signalith}
	keep=${SIGNALITH_AUDIT_KEEP_DAYS:-400}
	case $keep in
	'' | *[!0-9]*)
		say "SIGNALITH_AUDIT_KEEP_DAYS is \"$keep\", not a number of days; the audit retention policy was left as it is."
		return 0
		;;
	esac
	case $prefix in
	'' | *[!a-z0-9_.-]*)
		say "SIGNALITH_INDEX_PREFIX is \"$prefix\", not an index prefix; the audit retention policy was left as it is."
		return 0
		;;
	esac
	id="${prefix}_audit-retention"
	ism_policy "$prefix" "$keep" > /tmp/audit-policy.json
	printf '{"policy_id":"%s"}\n' "$id" > /tmp/audit-policy-id.json
	admin_ask "/_plugins/_ism/policies/$id"
	path="/_plugins/_ism/policies/$id"
	case $asked in
	200)
		if [ "$keep" -gt 0 ]; then want_age="\"min_index_age\":\"$((keep + 45))d\""; else want_age=""; fi
		if printf '%s' "$answer" | grep -q "keep_days $keep," || { [ "$keep" = 0 ] && printf '%s' "$answer" | grep -q 'kept forever' && ! printf '%s' "$answer" | grep -q min_index_age; }; then
			if [ -z "$want_age" ] || printf '%s' "$answer" | tr -d ' ' | grep -q "$want_age"; then
				admin_send POST "/_plugins/_ism/add/${prefix}_audit-*" /tmp/audit-policy-id.json
				return 0
			fi
		fi
		seq=$(printf '%s' "$answer" | sed -n 's/.*"_seq_no" *: *\([0-9][0-9]*\).*/\1/p')
		term=$(printf '%s' "$answer" | sed -n 's/.*"_primary_term" *: *\([0-9][0-9]*\).*/\1/p')
		path="$path?if_seq_no=$seq&if_primary_term=$term"
		;;
	404) ;;
	*)
		say "Could not read the audit retention policy (OpenSearch answered HTTP $asked); it was left as it is."
		return 0
		;;
	esac
	admin_send PUT "$path" /tmp/audit-policy.json
	case $asked in
	200 | 201) ;;
	*)
		say "Could not write the audit retention policy $id (OpenSearch answered HTTP $asked): $(printf '%s' "$answer" | cut -c1-200)"
		return 0
		;;
	esac
	# Indices managed by the policy as it was move to the new one, and
	# those made before there was one are put under it.
	admin_send POST "/_plugins/_ism/change_policy/${prefix}_audit-*" /tmp/audit-policy-id.json
	admin_send POST "/_plugins/_ism/add/${prefix}_audit-*" /tmp/audit-policy-id.json
	if [ "$keep" -gt 0 ]; then
		say "OpenSearch deletes a month of audit records $((keep + 45)) days after it began (keep_days $keep): the audit retention policy $id."
	else
		say "OpenSearch keeps the audit records forever: the audit retention policy $id."
	fi
}

finish() {
	if ! { say "$want" > "$state.new" && mv "$state.new" "$state"; } 2> /dev/null; then
		say "(Could not note which files were loaded, in $state, so the next start loads them again.)"
	fi
	say "Done: OpenSearch's security settings are loaded."
	audit_retention
	exit 0
}

: > /tmp/errors.txt
say "Checking that OpenSearch has loaded its security settings (who may sign in, and what each may do)."

# 1. Wait until OpenSearch answers, asking every 3 seconds.
code=$(status)
if [ "$code" = 000 ]; then
	say "Waiting for OpenSearch to answer (it takes a minute or more to start)..."
	i=0
	while code=$(status); [ "$code" = 000 ]; do
		[ "$(left)" -le 0 ] && give_up "OpenSearch did not answer at https://$host:9200."
		i=$((i + 1))
		[ $((i % 20)) = 0 ] && say "Still waiting for OpenSearch to answer (it keeps trying for $(minutes "$(left)") more)."
		sleep 3
	done
fi
answered=yes

# 1b. The role signalith_snapshots (roles.yml) lets Signalith take and
# delete snapshots, so roles_mapping.yml leaves it out until scheduled
# snapshots are wanted: SIGNALITH_SNAPSHOT_ROLE=on (the Helm chart's
# opensearch.snapshotRole), or it is mapped already (snapshot.sh register
# maps it) and a snapshot repository or Signalith's snapshot policy
# exists. Loading the files would drop a mapping made that way, so this
# loads a copy of them with it added. It decides after step 2, and only
# from answers it understands: when OpenSearch can't tell yet, it asks
# again, and if it still can't, it loads nothing rather than drop the
# mapping.
#
# admin_ask asks OpenSearch for $1 with the admin certificate. It sets
# answer to what OpenSearch answered and asked to the HTTP status: 000
# when it didn't answer.
admin_ask() {
	answer=$(curl -s --max-time 20 -w '\n%{http_code}' --cacert "$certs/root-ca.pem" --cert "$certs/admin.pem" \
		--key "$certs/admin-key.pem" "https://$host:9200$1")
	asked=$(printf '%s\n' "$answer" | tail -n 1)
	answer=$(printf '%s\n' "$answer" | sed '$d')
	case $asked in
	[1-5][0-9][0-9]) ;;
	*) asked=000 ;;
	esac
}
# role_mapped sets mapped to yes when signalith_snapshots is mapped, no
# when it is not, and unknown when OpenSearch's answer doesn't say. While
# OpenSearch uses its security settings (health 200) it asks its security
# API; before that, the API can't answer, so it reads the stored mapping,
# which is what loading the files would replace.
role_mapped() {
	mapped=unknown
	if [ "$code" = 200 ]; then
		admin_ask /_plugins/_security/api/rolesmapping/signalith_snapshots
		case $asked:$answer in
		200:*'"signalith_snapshots"'*) mapped=yes ;;
		404:*'"NOT_FOUND"'*) mapped=no ;;
		esac
		return
	fi
	admin_ask /.opendistro_security/_doc/rolesmapping
	case $asked:$answer in
	404:*index_not_found_exception* | 404:*'"found":false'*) mapped=no; return ;;
	200:*'"found":true'*) ;;
	*) return ;;
	esac
	stored_mapping=$(printf '%s' "$answer" | sed -n 's/.*"rolesmapping":"\([A-Za-z0-9+\/=]*\)".*/\1/p' | base64 -d 2> /dev/null)
	case $stored_mapping in
	*'"signalith_snapshots"'*) mapped=yes ;;
	*'"_meta"'*) mapped=no ;;
	esac
}
# snapshot_role sets role to yes when Signalith keeps the role, no when it
# doesn't, and unknown when OpenSearch's answers don't tell: an error, no
# answer in time, or an answer this doesn't recognize.
snapshot_role() {
	role_mapped
	role=$mapped
	[ "$role" = yes ] || return 0
	role=unknown
	admin_ask '/_plugins/_sm/policies?size=1000'
	case $asked:$answer in
	200:*) printf '%s' "$answer" | grep -Eq '"created_by" *: *"signalith"' && { role=yes; return 0; } ;;
	404:*index_not_found_exception*) ;;
	*) return 0 ;;
	esac
	# Any repository but cold storage's (<prefix>-cold), which has its own role.
	admin_ask '/_cat/repositories?h=id'
	[ "$asked" = 200 ] || return 0
	if printf '%s\n' "$answer" | grep -v -- '-cold$' | grep -q .; then role=yes; else role=no; fi
}
src=$dir
dir=/tmp/opensearch-security
rm -rf "$dir" && mkdir -p "$dir" && cp "$src"/*.yml "$dir"/ || {
	say "Could not copy the security settings files to $dir."
	exit 1
}

all=""
for k in $kinds; do
	[ -f "$dir/${k#*:}" ] && all="$all ${k%%:*}"
done
count=$(echo $all | wc -w)

# 2. Right after it starts, OpenSearch answers before it has read the
# settings it already has: give it a minute to do that by itself, if it
# has them all.
if [ "$code" = 503 ]; then
	n=$(stored)
	if [ "${n:-$count}" -ge "$count" ]; then
		say "OpenSearch answers, but has not loaded its security settings yet. Giving it a minute to load them..."
		i=0
		while [ "$i" -lt 20 ] && [ "$(left)" -gt 0 ]; do
			sleep 3
			code=$(status)
			[ "$code" = 200 ] && break
			i=$((i + 1))
		done
	fi
fi

# The files as they are, and with the snapshot role's mapping added.
had=$(cat "$state" 2> /dev/null)
plain=$(fingerprint)
cp "$dir/roles_mapping.yml" /tmp/roles_mapping.plain.yml
printf '\nsignalith_snapshots:\n  users:\n    - "signalith"\n    - "signalith-server-*"\n' >> "$dir/roles_mapping.yml"
with_role=$(fingerprint)
cp /tmp/roles_mapping.plain.yml "$dir/roles_mapping.yml"

# 1b, continued. While OpenSearch uses settings loaded from these same
# files, with or without the mapping, nothing is loaded, so there is
# nothing to decide.
role=no
if [ "${SIGNALITH_SNAPSHOT_ROLE:-}" = on ]; then
	role=yes
elif [ "$code" = 200 ] && { [ "$had" = "$plain" ] || [ "$had" = "$with_role" ]; }; then
	role=same
else
	while snapshot_role; [ "$role" = unknown ]; do
		# No security index at all: a first start, with no mapping to keep.
		[ "$code" != 200 ] && [ "$(stored)" = 0 ] && { role=no; break; }
		if [ "$(left)" -le 0 ]; then
			say "Could not tell whether the snapshot role (signalith_snapshots) is mapped: OpenSearch answered HTTP $asked."
			say "Nothing was loaded, so a mapping made with snapshot.sh register is kept."
			give_up "OpenSearch did not say whether the snapshot role is mapped."
		fi
		say "Could not tell yet whether the snapshot role (signalith_snapshots) is mapped (OpenSearch answered HTTP $asked). Asking again."
		wait_a_bit
		code=$(status)
	done
fi
if [ "$role" = yes ]; then
	printf '\nsignalith_snapshots:\n  users:\n    - "signalith"\n    - "signalith-server-*"\n' >> "$dir/roles_mapping.yml"
	say "Signalith keeps the snapshot role (signalith_snapshots) for scheduled snapshots."
fi

# 3. Nothing to do when its settings are loaded, from these same files.
want=$(fingerprint)
if [ "$code" = 200 ] && { [ "$want" = "$had" ] || [ "$role" = same ]; }; then
	say "Nothing to do: OpenSearch has its security settings loaded, from these same files."
	audit_retention
	exit 0
fi
case $code in
200)
	if [ -n "$had" ]; then
		say "The security settings files changed since they were last loaded. Loading them again."
	else
		say "OpenSearch has security settings loaded, but this step has not loaded them before. Loading the ones in these files, to be sure OpenSearch has this version's."
	fi
	;;
503) say "OpenSearch's security settings aren't loaded (it answers \"Security not initialized\"). Loading them." ;;
000) say "OpenSearch stopped answering. Loading its security settings once it answers again." ;;
*) say "OpenSearch's security health check answered HTTP $code instead of 200. Loading its security settings." ;;
esac

# 4. Store each kind of setting, all at once first, then again one by
# one those OpenSearch didn't take; then have OpenSearch use them, and
# check that it does.
pending=$all
reloaded=no
while :; do
	if [ -n "$pending" ]; then
		if [ "$pending" = "$all" ]; then
			say "Storing all $count kinds of settings..."
			admin -cd "$dir"
			check_file
			# "Done with success": all stored, and OpenSearch uses them.
			if grep -q "Done with success" /tmp/out.txt; then reloaded=yes; else reloaded=no; fi
			rest=""
			for k in $pending; do
				loaded "$k" || rest="$rest $k"
			done
			pending=$rest
			if [ -n "$pending" ]; then
				say "Stored $((count - $(echo $pending | wc -w))) of $count. Not yet:$pending"
				errors
			fi
		else
			say "Storing again:$pending"
			rest=""
			for k in $pending; do
				if [ "$(left)" -le 0 ]; then
					rest="$rest $k"
					continue
				fi
				for kf in $kinds; do
					[ "${kf%%:*}" = "$k" ] && f=${kf#*:}
				done
				admin -f "$dir/$f" -t "$k"
				check_file
				if ! loaded "$k"; then
					rest="$rest $k"
					say "  Not yet: $k"
					errors
				fi
			done
			pending=$rest
			reloaded=no
		fi
		[ -z "$pending" ] && say "All $count kinds of settings are stored."
	fi
	if [ -z "$pending" ]; then
		if [ "$reloaded" = no ] && [ "$(left)" -gt 0 ]; then
			say "Asking OpenSearch to use them..."
			if admin -rl; then
				reloaded=yes
			else
				say "OpenSearch didn't take that."
				errors
			fi
		fi
		if [ "$reloaded" = yes ]; then
			# While OpenSearch is still trying to read the settings it had,
			# it does so again every 13 seconds or so, instead of reloading.
			# Checks for up to 30 seconds or so, but not past the deadline's
			# extra minute.
			i=0
			while [ "$i" -lt 15 ] && [ "$(now)" -lt "$hard" ]; do
				[ "$(status)" = 200 ] && finish
				sleep 2
				i=$((i + 1))
			done
			say "OpenSearch still says its security settings aren't loaded. Storing them all again."
			pending=$all
			reloaded=no
		fi
	fi
	[ "$(left)" -le 0 ] && give_up "OpenSearch's security settings aren't loaded."
	wait_a_bit
done
