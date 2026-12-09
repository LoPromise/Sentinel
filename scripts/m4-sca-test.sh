#!/usr/bin/env bash
# M4 end-to-end test: SCA (§4.7) — the full round trip.
#   server installs policies at startup -> pushes them to the agent on
#   connect -> agent executes checks (sh -c, timeout, output cap) -> reports
#   -> server upserts sca_results -> API serves fleet + per-agent views.
#   A failing check is a valid result, so we assert the ROUND TRIP, not scores.
# Usage: scripts/m4-sca-test.sh [workdir]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-/tmp/sentinel-m4-sca}"
SERVER="$ROOT/target/debug/sentinel-server"
AGENT="$ROOT/target/debug/sentinel-agent"
API="127.0.0.1:19443"
DATA="$WS/data"

[ -x "$SERVER" ] || { echo "build first: cargo build"; exit 1; }
[ -x "$AGENT" ] || { echo "build first: cargo build"; exit 1; }

rm -rf "$WS"
mkdir -p "$WS/logs" "$WS/fim"
SERVER_PID=""
AGENT_PID=""
cleanup() {
  [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "== server config"
cat > "$WS/server.toml" <<EOF
data_dir = "$DATA"
agent_listen = "127.0.0.1:18443"
api_listen = "$API"
server_names = ["localhost"]
EOF

echo "== starting server (installs default SCA policies at startup)"
"$SERVER" run --config "$WS/server.toml" >"$WS/server.log" 2>&1 &
SERVER_PID=$!
sleep 1
grep -q "rules loaded" "$WS/server.log" || { echo "FAIL: rules not loaded"; tail "$WS/server.log"; exit 1; }
echo "server up"

echo "== enroll agent"
KEY="$("$SERVER" new-key --config "$WS/server.toml" --uses 1 | head -1)"
"$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
  --enroll-key "$KEY" --config "$WS/agent.toml" >/dev/null

python3 - "$WS/agent.toml" <<'EOF'
import re, sys
p = sys.argv[1]
s = open(p).read()
def setf(key, val):
    global s
    if re.search(rf'(?m)^{key}\s*=', s):
        s = re.sub(rf'(?m)^{key}\s*=.*$', f'{key} = {val}', s)
    else:
        s += f'\n{key} = {val}\n'
setf('heartbeat_secs', '2')
setf('log_files', '[]')
setf('fim_dirs', '[]')
setf('inventory_interval_secs', '3600')
open(p, 'w').write(s)
EOF

echo "== agent run (policies are pushed on connect; checks run immediately)"
"$AGENT" run --config "$WS/agent.toml" >"$WS/agent.log" 2>&1 &
AGENT_PID=$!
sleep 6

AID="$(curl -sk "https://$API/api/v1/agents" | python3 -c 'import json,sys; rows=json.load(sys.stdin); print(rows[0]["agent_id"])')"
echo "agent: $AID"

curl -sk "https://$API/api/v1/sca" > "$WS/sca-fleet.json"
curl -sk "https://$API/api/v1/sca/$AID" > "$WS/sca-agent.json"

echo "== assertions"
python3 - "$WS" "$AID" <<'EOF'
import json, sys, time

ws, aid = sys.argv[1], sys.argv[2]
FAIL = 0

def chk(name, got, want):
    global FAIL
    ok = got == want
    print(f"  {'ok: ' if ok else 'FAIL: '}{name} = {got}" + ("" if ok else f" (want {want})"))
    if not ok:
        FAIL = 1

fleet = json.load(open(f"{ws}/sca-fleet.json"))
chk("fleet summary non-empty", len(fleet) > 0, True)
cis = [r for r in fleet if r.get("policy_id") == "cis-lite" and r.get("agent_id") == aid]
chk("fleet has cis-lite row for agent", len(cis), 1)
if cis:
    chk("fleet row counts checks", cis[0].get("total", cis[0].get("checks", 0)) > 0, True)

details = json.load(open(f"{ws}/sca-agent.json"))
chk("detail rows non-empty", len(details) > 0, True)
ids = {d["check_id"] for d in details}
chk("check 1.1.1 present", "1.1.1" in ids, True)
chk("all rows policy cis-lite", all(d["policy_id"] == "cis-lite" for d in details), True)
chk("all rows have an exit_code", all(d.get("exit_code") is not None for d in details), True)
chk("results are fresh (< 120 s old)", all(time.time() * 1000 - d["ts_ms"] < 120_000 for d in details), True)
n_pass = sum(1 for d in details if d["passed"])
print(f"  info: {n_pass}/{len(details)} checks passed on this host (failing checks are valid results)")

sys.exit(1 if FAIL else 0)
EOF
PY_EXIT=$?

echo
if [ "$PY_EXIT" = 0 ]; then
  echo "M4-SCA PASS: policy installed -> pushed -> executed -> reported -> stored -> served"
else
  echo "M4-SCA FAIL (see above)"
  echo "--- server.log ---"; tail -20 "$WS/server.log"
  echo "--- agent.log ---"; tail -20 "$WS/agent.log"
  exit 1
fi