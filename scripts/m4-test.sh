#!/usr/bin/env bash
# M4 end-to-end test: anomaly detection pipeline.
#   - 100 failed ssh logins tailed from a log file -> auth_burst alert
#     (rule 8002, success criterion #4: detected well within 60 s)
#   - FIM burst (12 new files, threshold 10)      -> fim_burst alert (8005)
#   - negative control: no rate_anomaly (8001) during warmup
#   - anomaly_state rows persisted to SQLite (warm restart possible)
# Usage: scripts/m4-test.sh [workdir]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-/tmp/sentinel-m4}"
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

echo "== server config (anomaly thresholds lowered for test speed)"
cat > "$WS/server.toml" <<EOF
data_dir = "$DATA"
agent_listen = "127.0.0.1:18443"
api_listen = "$API"
server_names = ["localhost"]

[anomaly]
enabled = true
auth_burst_threshold = 10
auth_burst_window_ms = 300000
fim_burst_threshold = 10
fim_window_ms = 60000
persist_secs = 5
EOF

echo "== starting server"
"$SERVER" run --config "$WS/server.toml" >"$WS/server.log" 2>&1 &
SERVER_PID=$!
sleep 1
grep -q "anomaly state restored: 0 rows" "$WS/server.log" \
  || { echo "FAIL: anomaly restore line missing"; tail "$WS/server.log"; exit 1; }
grep -q "rules loaded" "$WS/server.log" || { echo "FAIL: rules not loaded"; tail "$WS/server.log"; exit 1; }
echo "server up, anomaly engine restored (cold start)"

echo "== enroll agent"
KEY="$("$SERVER" new-key --config "$WS/server.toml" --uses 1 | head -1)"
"$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
  --enroll-key "$KEY" --config "$WS/agent.toml" >/dev/null

python3 - "$WS/agent.toml" <<'EOF'
import re, sys
p = sys.argv[1]
s = open(p).read()
base = p.rsplit('/', 1)[0]
def setf(key, val):
    global s
    if re.search(rf'(?m)^{key}\s*=', s):
        s = re.sub(rf'(?m)^{key}\s*=.*$', f'{key} = {val}', s)
    else:
        s += f'\n{key} = {val}\n'
setf('heartbeat_secs', '2')
setf('log_poll_ms', '300')
setf('log_files', f'["{base}/logs/auth.log"]')
setf('fim_dirs', f'["{base}/fim"]')
setf('inventory_interval_secs', '3600')  # keep inventory quiet in this test
open(p, 'w').write(s)
EOF

echo "== agent run"
touch "$WS/logs/auth.log"  # tailer starts at EOF; lines appended below
"$AGENT" run --config "$WS/agent.toml" >"$WS/agent.log" 2>&1 &
AGENT_PID=$!
sleep 3

echo "== trigger: 100 failed ssh logins + 12 new FIM files"
for i in $(seq 1 100); do
  echo "sshd[$i]: Failed password for root from 10.0.0.1 port 22 ssh2" >> "$WS/logs/auth.log"
done
for i in $(seq 1 12); do
  echo "burst file $i" > "$WS/fim/f$i.txt"
done
sleep 8  # success criterion #4 allows 60 s; we have huge margin

echo "== assertions"
FAIL=0
chk() { if [ "$2" = "$3" ]; then echo "  ok: $1 = $2"; else echo "  FAIL: $1 = $2 (want $3)"; FAIL=1; fi; }

read -r N_AUTH N_FIM N_RATE AUTH_MSG_OK FIM_MSG_OK <<<"$(curl -sk "https://$API/api/v1/alerts?limit=200" | python3 -c "
import json, sys
rows = json.load(sys.stdin)
n_auth = n_fim = n_rate = 0
auth_ok = fim_ok = 'no'
for r in rows:
    rid = r.get('rule_id')
    if rid == 8002:
        n_auth += 1
        if '10.0.0.1' in json.dumps(r):
            auth_ok = 'yes'
    elif rid == 8005:
        n_fim += 1
        if 'file changes' in json.dumps(r):
            fim_ok = 'yes'
    elif rid == 8001:
        n_rate += 1
print(n_auth, n_fim, n_rate, auth_ok, fim_ok)
")"
chk "auth_burst alerts (rule 8002)" "$N_AUTH" "1"
chk "auth_burst alert carries attacker IP" "$AUTH_MSG_OK" "yes"
chk "fim_burst alerts (rule 8005)" "$N_FIM" "1"
chk "fim_burst alert mentions file changes" "$FIM_MSG_OK" "yes"
chk "no rate_anomaly during warmup (rule 8001)" "$N_RATE" "0"

echo "== anomaly_state persisted (warm restart)"
N_ROWS="$(python3 - "$DATA/sentinel.db" <<'EOF'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
print(con.execute("SELECT COUNT(*) FROM anomaly_state").fetchone()[0])
EOF
)"
[ "$N_ROWS" -ge 1 ] && echo "  ok: anomaly_state rows = $N_ROWS" \
  || { echo "  FAIL: anomaly_state rows = $N_ROWS (want >=1)"; FAIL=1; }

echo
if [ "$FAIL" = 0 ]; then
  echo "M4 PASS: auth_burst (100 logins), fim_burst, warmup negative control, persisted baselines"
else
  echo "M4 FAIL (see above)"
  echo "--- server.log ---"; tail -20 "$WS/server.log"
  echo "--- agent.log ---"; tail -20 "$WS/agent.log"
  exit 1
fi