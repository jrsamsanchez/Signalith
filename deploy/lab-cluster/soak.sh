#!/bin/bash
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# The week-long soak of the cluster lab (README.md), run on the client
# machine by systemd timers:
#
#   soak.sh send     every minute: 60 numbered events by HEC, to one
#                    server after another; when one refuses, the next
#                    (as an agent with several addresses does)
#   soak.sh check    every 5 minutes: each server's state, the job
#                    server, problems in the logs, into checks.tsv
#   soak.sh chaos    every 3 hours: one fault on a random server, then
#                    checks that the cluster is whole again in 3 minutes
#   soak.sh verify   events sent against events stored (none lost or
#                    twice), and a summary of every check and fault
#
# Needs /root/soak/token (a HEC token), /root/soak/ca.pem (the cluster's
# CA) and root SSH from here to every server (/root/.ssh/id_ed25519).
set -uo pipefail
S=/root/soak
SERVERS=(siem-a siem-b siem-c)
mkdir -p "$S"
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
on() { ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new "root@$1" "$2"; }

send() {
  local seq start i body n=${#SERVERS[@]} k code tries
  seq=$(cat "$S/seq" 2>/dev/null || echo 0)
  start=$((seq + 1))
  body=$(for i in $(seq "$start" $((seq + 60))); do
    printf '{"time": %s, "host": "soak-client", "sourcetype": "soak", "event": {"seq": %d, "msg": "soak event %d"}}\n' "$(date +%s)" "$i" "$i"
  done)
  k=$(( $(date +%M | sed 's/^0//') % n ))
  for tries in $(seq 0 $((n * 3 - 1))); do
    local srv=${SERVERS[$(( (k + tries) % n ))]}
    code=$(printf '%s' "$body" | curl -s -o /dev/null -w '%{http_code}' --max-time 20 --cacert "$S/ca.pem" \
      -H "Authorization: Splunk $(cat "$S/token")" --data-binary @- "https://$srv:7779/services/collector/event")
    if [ "$code" = 200 ]; then
      echo $((seq + 60)) >"$S/seq"
      printf '%s\t%s\t%d-%d\t%s\n' "$(now)" "$srv" "$start" $((seq + 60)) "$tries" >>"$S/sent.tsv"
      return 0
    fi
    printf '%s\t%s\trefused\t%s\n' "$(now)" "$srv" "$code" >>"$S/refusals.tsv"
    sleep 2
  done
  # Not sent at all: the same numbers go out next minute.
  printf '%s\tall\tnot sent\t%d-%d\n' "$(now)" "$start" $((seq + 60)) >>"$S/refusals.tsv"
}

# state <server>: ready code, shared mode, whether it runs the jobs,
# version, restarts, memory.
state() {
  on "$1" 'r=$(curl -sk -o /dev/null -w "%{http_code}" https://127.0.0.1:9000/readyz)
    st=$(signalith cluster status -json 2>/dev/null)
    m=$(printf "%s" "$st" | jq -r ".shared.mode // \"?\"")
    j=$(printf "%s" "$st" | jq -r "if .lease.mine then \"jobs\" else \"-\" end" 2>/dev/null)
    v=$(signalith version 2>/dev/null | head -1 | awk "{print \$NF}")
    n=$(systemctl show signalith -p NRestarts --value)
    mem=$(ps -o rss= -C signalith | sort -n | tail -1)
    e=$(journalctl -u signalith --since "-5min" -p err --no-pager -q | wc -l)
    t=$(journalctl -u signalith --since "-5min" --no-pager -q | grep -c "config.tamper")
    printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" "$r" "$m" "$j" "$v" "$n" "${mem:-0}" "$e" "$t"' 2>/dev/null || printf 'unreachable'
}

check() {
  local s line jobs=0 bad=""
  for s in "${SERVERS[@]}"; do
    line=$(state "$s")
    printf '%s\t%s\t%s\n' "$(now)" "$s" "$line" >>"$S/checks.tsv"
    case "$line" in *$'\t'jobs$'\t'*) jobs=$((jobs + 1)) ;; esac
    case "$line" in 200$'\t'member*) ;; *) bad="$bad $s" ;; esac
  done
  printf '%s\tsummary\tjob servers %d\tnot ready:%s\n' "$(now)" "$jobs" "${bad:- none}" >>"$S/checks.tsv"
  [ "$jobs" = 1 ] && [ -z "$bad" ]
}

chaos() {
  local s=${SERVERS[$((RANDOM % 3))]} what=$((RANDOM % 4)) holder="" x
  for x in "${SERVERS[@]}"; do
    case "$(state "$x")" in *$'\t'jobs$'\t'*) holder=$x ;; esac
  done
  case $what in
    0) [ -n "$holder" ] && s=$holder
       act="kill -9 the job server ($s)"; on "$s" 'systemctl kill -s KILL signalith' ;;
    1) act="restart $s"; on "$s" 'systemctl restart signalith' ;;
    2) act="cut $s off from OpenSearch for 90 s"
       if [ "$s" = siem-a ]; then s=siem-b; act="cut $s off from OpenSearch for 90 s"; fi
       on "$s" 'iptables -I OUTPUT -d siem-a -p tcp --dport 9200 -j REJECT; sleep 90; iptables -D OUTPUT -d siem-a -p tcp --dport 9200 -j REJECT' ;;
    3) [ "$s" = siem-a ] && s=siem-c
       act="reboot $s"; on "$s" 'systemctl reboot' || true ;;
  esac
  printf '%s\tchaos\t%s\n' "$(now)" "$act" >>"$S/chaos.tsv"
  local start=$(date +%s)
  while :; do
    sleep 15
    if check; then
      printf '%s\twhole again\t%ds\n' "$(now)" $(( $(date +%s) - start )) >>"$S/chaos.tsv"
      return 0
    fi
    if [ $(( $(date +%s) - start )) -gt 180 ]; then
      printf '%s\tNOT whole after 180 s\t%s\n' "$(now)" "$act" >>"$S/chaos.tsv"
      return 1
    fi
  done
}

verify() {
  local sent out
  sent=$(cat "$S/seq" 2>/dev/null || echo 0)
  # Straight from OpenSearch with the built-in OpenSearch's admin
  # certificate, on siem-a: how many soak events, and any number stored
  # twice. SEQ_FIELD is the field the event's seq is stored as.
  out=$(on siem-a "d=/var/lib/signalith-opensearch/ca
    q='{\"size\":0,\"track_total_hits\":true,\"query\":{\"term\":{\"sourcetype\":\"soak\"}},\"aggs\":{\"twice\":{\"terms\":{\"field\":\"${SEQ_FIELD:-seq}\",\"min_doc_count\":2,\"size\":20}}}}'
    curl -s --cacert \$d/root-ca.pem --cert \$d/admin.pem --key \$d/admin-key.pem -H 'Content-Type: application/json' \
      'https://127.0.0.1:9200/signalith-*/_search' -d \"\$q\"")
  echo "events sent:   $sent"
  echo "events stored: $(jq -r .hits.total.value <<<"$out")"
  echo "numbers stored twice: $(jq -c '[.aggregations.twice.buckets[].key]' <<<"$out")"
  echo "faults: $(grep -c chaos "$S/chaos.tsv" 2>/dev/null || echo 0), not whole after 180 s: $(grep -c NOT "$S/chaos.tsv" 2>/dev/null || echo 0)"
  echo "checks with not exactly one job server, or a server not ready: $(grep summary "$S/checks.tsv" | grep -cv $'job servers 1\tnot ready: none')"
  echo "tamper lines logged: $(awk -F'\t' '$2 ~ /siem/ {s+=$10} END {print s+0}' "$S/checks.tsv")"
}

case "${1:-}" in
  send) send ;;
  check) check ;;
  chaos) chaos ;;
  verify) verify ;;
  *) echo "usage: soak.sh send|check|chaos|verify" >&2; exit 2 ;;
esac
