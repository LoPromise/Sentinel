#!/usr/bin/env bash
# M0 go/no-go gate: server + 50 agents under bursty log+FIM+inventory load.
# Measures RSS of server and agents; gates: server <= 150 MB, agent <= 30 MB.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-/tmp/sentinel-m0}"
SERVER="$ROOT/target/release/sentinel-server"
AGENT="$ROOT/target/release/sentinel-agent"
N="${N_AGENTS:-50}"
API="127.0.0.1:29443"
AGENT_PORT="127.0.0.1:28443"
DATA="$WS/data"

[ -x "$SERVER" ] && [ -x "$AGENT" ] || { echo "cargo build --release first"; exit 1; }

rm -rf "$WS"; mkdir -p "$WS/logs"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

rss_kb() { awk '/VmRSS/{print $2}' /proc/"$1"/status 2>/dev/null || echo 0; }

echo "== starting server"
"$SERVER" run --data-dir "$DATA" --agent-listen "$AGENT_PORT" --api-listen "$API" \
  >"$WS/server.log" 2>&1 &
SERVER_PID=$!; PIDS+=("$SERVER_PID")
sleep 1

echo "== enrolling $N agents"
# no pipe into head: with pipefail a SIGPIPE from head kills the pipeline
KEY_OUT="$("$SERVER" new-key --data-dir "$DATA" --uses "$N")"
KEY="${KEY_OUT%%$'\n'*}"
for i in $(seq 1 "$N"); do
  "$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
    --enroll-key "$KEY" --config "$WS/agent-$i.toml" >/dev/null 2>&1
  python3 - "$WS/agent-$i.toml" "$WS/logs/agent-$i.log" <<'EOF'
import re, sys
p, logfile = sys.argv[1], sys.argv[2]
s = open(p).read()
s = re.sub(r'(?m)^heartbeat_secs\s*=.*$', 'heartbeat_secs = 5', s)
s = re.sub(r'(?m)^log_poll_ms\s*=.*$', 'log_poll_ms = 200', s)
lf = 'log_files = ["%s"]' % logfile
if re.search(r'(?m)^log_files\s*=', s):
    s = re.sub(r'(?m)^log_files\s*=.*$', lf, s)
else:
    s += '\n' + lf + '\n'
open(p, 'w').write(s)
EOF
  touch "$WS/logs/agent-$i.log"
done

echo "== starting $N agents"
for i in $(seq 1 "$N"); do
  "$AGENT" run --config "$WS/agent-$i.toml" >"$WS/agent-$i.out" 2>&1 &
  PIDS+=("$!")
done
sleep 3

SERVER_IDLE_RSS=$(rss_kb "$SERVER_PID")
AGENT_IDLE_RSS=$(rss_kb "${PIDS[1]}")
echo "idle RSS: server=${SERVER_IDLE_RSS}KB agent=${AGENT_IDLE_RSS}KB"

echo "== burst: 2000 log lines x $N agents (staggered)"
BURST_PIDS=()
for i in $(seq 1 "$N"); do
  (
    for j in $(seq 1 2000); do
      echo "burst line $j host-$i level=info msg=event-$i-$j" \
        >> "$WS/logs/agent-$i.log"
    done
  ) &
  BURST_PIDS+=("$!")
done
wait "${BURST_PIDS[@]}"

# sample server RSS while agents flush
MAX_SERVER=$SERVER_IDLE_RSS
MAX_AGENT=$AGENT_IDLE_RSS
for s in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  r=$(rss_kb "$SERVER_PID"); [ "$r" -gt "$MAX_SERVER" ] && MAX_SERVER=$r
  a=$(rss_kb "${PIDS[1]}"); [ "$a" -gt "$MAX_AGENT" ] && MAX_AGENT=$a
done

echo "== results"
echo "server peak RSS: $((MAX_SERVER / 1024)) MB (gate: <= 150 MB)"
echo "agent  peak RSS: $((MAX_AGENT / 1024)) MB (gate: <= 30 MB)"
EVENTS=$(curl -sk "https://$API/api/v1/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["events"])')
AGENTS=$(curl -sk "https://$API/api/v1/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["agents"])')
echo "db: agents=$AGENTS events=$EVENTS (expected ~${N}x2001 incl. inventory)"
# every agent must have contributed events (catches identity clobbering)
DISTINCT=$(python3 -c "
import sqlite3
c = sqlite3.connect('$DATA/sentinel.db')
print(c.execute('select count(distinct agent_id) from events').fetchone()[0])")
echo "db: distinct agents with events: $DISTINCT (expected $N)"

GATE_OK=1
[ "$MAX_SERVER" -le $((150 * 1024)) ] || { echo "FAIL: server over 150 MB"; GATE_OK=0; }
[ "$MAX_AGENT" -le $((30 * 1024)) ] || { echo "FAIL: agent over 30 MB"; GATE_OK=0; }
[ "$AGENTS" = "$N" ] || { echo "FAIL: not all agents registered"; GATE_OK=0; }
[ "$DISTINCT" = "$N" ] || { echo "FAIL: events not spread across all agents"; GATE_OK=0; }
[ "$EVENTS" -ge $((N * 2000)) ] || { echo "FAIL: event count too low"; GATE_OK=0; }
if [ "$GATE_OK" = "1" ]; then echo "M0 GATE: PASS"; else echo "M0 GATE: FAIL"; exit 1; fi
