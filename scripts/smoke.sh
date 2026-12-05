#!/usr/bin/env bash
# End-to-end smoke test: server + key + enroll + agent + log event round-trip.
# Usage: scripts/smoke.sh [workspace-dir]   (default: /tmp/sentinel-smoke)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-/tmp/sentinel-smoke}"
SERVER="$ROOT/target/debug/sentinel-server"
AGENT="$ROOT/target/debug/sentinel-agent"
API="127.0.0.1:19443"
DATA="$WS/data"

[ -x "$SERVER" ] || { echo "build first: cargo build"; exit 1; }
[ -x "$AGENT" ] || { echo "build first: cargo build"; exit 1; }

rm -rf "$WS"
mkdir -p "$WS"
SERVER_PID=""
AGENT_PID=""
cleanup() {
  [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "== starting server (api $API, agent port 127.0.0.1:18443)"
"$SERVER" run --data-dir "$DATA" --agent-listen 127.0.0.1:18443 --api-listen "$API" \
  >"$WS/server.log" 2>&1 &
SERVER_PID=$!
sleep 1

echo "== health"
curl -sk "https://$API/api/v1/health"; echo

echo "== enrollment key"
KEY="$("$SERVER" new-key --data-dir "$DATA" --uses 1 | head -1)"
echo "key: $KEY"

echo "== agent enroll"
"$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
  --enroll-key "$KEY" --config "$WS/agent.toml"

# agent config: short heartbeat + tail a test log file
python3 - "$WS/agent.toml" <<'EOF'
import re, sys
p = sys.argv[1]
s = open(p).read()
base = p.rsplit('/', 1)[0]
s = re.sub(r'(?m)^heartbeat_secs\s*=.*$', 'heartbeat_secs = 2', s)
s = re.sub(r'(?m)^log_poll_ms\s*=.*$', 'log_poll_ms = 300', s)
lf = 'log_files = ["%s/test.log"]' % base
if re.search(r'(?m)^log_files\s*=', s):
    s = re.sub(r'(?m)^log_files\s*=.*$', lf, s)
else:
    s += '\n' + lf + '\n'
open(p, 'w').write(s)
EOF

echo "== agent run (background)"
"$AGENT" run --config "$WS/agent.toml" >"$WS/agent.log" 2>&1 &
AGENT_PID=$!
sleep 2

echo "== writing test log lines"
for i in 1 2 3; do echo "sentinel smoke test line $i" >> "$WS/test.log"; done
sleep 3

echo "== agents"
curl -sk "https://$API/api/v1/agents"; echo
echo "== stats"
curl -sk "https://$API/api/v1/stats"; echo
AID="$(curl -sk "https://$API/api/v1/agents" | python3 -c 'import json,sys; a=json.load(sys.stdin); print(a[0]["agent_id"] if a else "")')"
[ -n "$AID" ] || { echo "FAIL: no agent registered"; exit 1; }
echo "== recent events for $AID"
curl -sk "https://$API/api/v1/agents/$AID/events?limit=10" | python3 -m json.tool

# assertions
LOG_LINES="$(curl -sk "https://$API/api/v1/agents/$AID/events?limit=50" | python3 -c '
import json, sys
evs = json.load(sys.stdin)
print(sum(1 for e in evs if e["kind"] == "log" and "smoke test line" in e["payload"].get("line","")))')"
INV="$(curl -sk "https://$API/api/v1/agents/$AID/events?limit=50" | python3 -c '
import json, sys
evs = json.load(sys.stdin)
print(sum(1 for e in evs if e["kind"] == "inventory"))')"
STATS_AGENTS="$(curl -sk "https://$API/api/v1/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["agents"])')"

[ "$LOG_LINES" -ge 3 ] || { echo "FAIL: expected >=3 log events, got $LOG_LINES"; exit 1; }
[ "$INV" -ge 1 ] || { echo "FAIL: no inventory event"; exit 1; }
[ "$STATS_AGENTS" = "1" ] || { echo "FAIL: stats agents != 1"; exit 1; }
echo
echo "PASS: enrolled=1, log events=$LOG_LINES (>=3), inventory=$INV"
