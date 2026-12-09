#!/usr/bin/env bash
# M1 end-to-end test: detection pipeline (decoders -> rules -> alerts + dedup),
# FIM events, inventory API, FTS search. Usage: scripts/m1-test.sh [workdir]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-/tmp/sentinel-m1}"
SERVER="$ROOT/target/debug/sentinel-server"
AGENT="$ROOT/target/debug/sentinel-agent"
API="127.0.0.1:19443"
DATA="$WS/data"

[ -x "$SERVER" ] || { echo "build first: cargo build"; exit 1; }
[ -x "$AGENT" ] || { echo "build first: cargo build"; exit 1; }

rm -rf "$WS"
mkdir -p "$WS/fim"
SERVER_PID=""
AGENT_PID=""
cleanup() {
  [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "== starting server"
"$SERVER" run --data-dir "$DATA" --agent-listen 127.0.0.1:18443 --api-listen "$API" \
  >"$WS/server.log" 2>&1 &
SERVER_PID=$!
sleep 1

grep -q "rules loaded" "$WS/server.log" || { echo "FAIL: rules not loaded"; tail "$WS/server.log"; exit 1; }
[ -f "$DATA/rules/decoders.toml" ] && [ -f "$DATA/rules/rules.toml" ] \
  || { echo "FAIL: default rules not installed"; exit 1; }
echo "rules installed + loaded"

echo "== enroll agent"
KEY="$("$SERVER" new-key --data-dir "$DATA" --uses 1 | head -1)"
"$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
  --enroll-key "$KEY" --config "$WS/agent.toml" >/dev/null

# agent config: fast heartbeat/poll, tail test.log, watch fim dir, frequent inventory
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
setf('log_files', f'["{base}/test.log"]')
setf('fim_dirs', f'["{base}/fim"]')
setf('inventory_interval_secs', '3')
open(p, 'w').write(s)
EOF

echo "== agent run"
"$AGENT" run --config "$WS/agent.toml" >"$WS/agent.log" 2>&1 &
AGENT_PID=$!
sleep 3

echo "== feeding detection events"
cat >> "$WS/test.log" <<'EOF'
sshd[1234]: Failed password for invalid user root from 10.0.0.5 port 5555 ssh2
sshd[1234]: Failed password for invalid user root from 10.0.0.5 port 5555 ssh2
sshd[1235]: Failed password for root from 10.0.0.6 port 5556 ssh2
sshd[1236]: Accepted publickey for markus from 10.0.0.7 port 5557 ssh2
sudo: 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/markus ; USER=root ; COMMAND=/bin/ls
su[4321]: FAILED SU (to root) markus on pts/0
EOF
# FIM: create + modify a watched file
echo "baseline" > "$WS/fim/watched.txt"
sleep 1
echo "modified" >> "$WS/fim/watched.txt"
sleep 4

AID="$(curl -sk "https://$API/api/v1/agents" | python3 -c 'import json,sys; a=json.load(sys.stdin); print(a[0]["agent_id"] if a else "")')"
[ -n "$AID" ] || { echo "FAIL: no agent registered"; tail "$WS/agent.log"; exit 1; }

echo "== assertions"
FAIL=0
chk() { if [ "$2" = "$3" ]; then echo "  ok: $1 = $2"; else echo "  FAIL: $1 = $2 (want $3)"; FAIL=1; fi; }

# --- alerts: 5701 x2 distinct (one deduped count=2), 5703, 5702, 4101 ---
# TOTAL excludes inventory_drift (rules 8101-8107): host-environment noise
# from the agent's process/package inventory (M4 AR rules), out of M1 scope.
ALERTS_JSON="$(curl -sk "https://$API/api/v1/alerts?limit=100")"
read -r N5701 DEDUPED N5703 N5702 N4101 TOTAL <<<"$(echo "$ALERTS_JSON" | python3 -c '
import json, sys
rows = json.load(sys.stdin)
by = {}
for r in rows: by.setdefault(r["rule_id"], []).append(r)
c5701 = len(by.get(5701, []))
deduped = sum(1 for r in by.get(5701, []) if r["count"] >= 2)
print(c5701, deduped, len(by.get(5703, [])), len(by.get(5702, [])), len(by.get(4101, [])),
      sum(1 for r in rows if r.get("group") != "inventory_drift"))
')"
chk "alert rows rule 5701" "$N5701" "2"
chk "5701 rows with count>=2 (dedup)" "$DEDUPED" "1"
chk "alert rows rule 5703 (sudo)" "$N5703" "1"
chk "alert rows rule 5702 (su)" "$N5702" "1"
chk "alert rows rule 4101 (ssh accepted)" "$N4101" "1"
chk "total alert rows" "$TOTAL" "5"

# MITRE ids carried through
MITRE_OK="$(echo "$ALERTS_JSON" | python3 -c '
import json, sys
rows = json.load(sys.stdin)
ok = any(r["rule_id"] == 5701 and "T1110" in r["mitre"] and "T1078" in r["mitre"] for r in rows)
print("yes" if ok else "no")')"
chk "5701 carries MITRE T1110+T1078" "$MITRE_OK" "yes"

# --- FTS search ---
SEARCH_N="$(curl -sk "https://$API/api/v1/search?q=failed+password&limit=50" | python3 -c '
import json, sys; print(len(json.load(sys.stdin)))')"
[ "$SEARCH_N" -ge 2 ] && echo "  ok: search 'failed password' -> $SEARCH_N hits" \
  || { echo "  FAIL: search 'failed password' -> $SEARCH_N hits (want >=2)"; FAIL=1; }

# --- inventory endpoint (pacman host: packages non-empty) ---
INV_OK="$(curl -sk "https://$API/api/v1/agents/$AID/inventory" | python3 -c '
import json, sys
inv = json.load(sys.stdin)
pk = inv.get("packages", {}).get("packages", [])
ports = inv.get("ports", {}).get("sockets", [])
procs = inv.get("processes", {}).get("processes", [])
print("yes" if pk and ports and procs else "no")')"
chk "inventory has packages+ports+processes" "$INV_OK" "yes"

# --- FIM events ---
FIM_N="$(curl -sk "https://$API/api/v1/agents/$AID/events?limit=100" | python3 -c '
import json, sys
evs = json.load(sys.stdin)
print(sum(1 for e in evs if e["kind"] == "fim"))')"
[ "$FIM_N" -ge 1 ] && echo "  ok: fim events = $FIM_N" \
  || { echo "  FAIL: no fim events"; FAIL=1; }

# --- stats ---
STATS="$(curl -sk "https://$API/api/v1/stats")"
S_ALERTS="$(echo "$STATS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["alerts"])')"
[ "$S_ALERTS" -ge 5 ] && echo "  ok: stats alerts = $S_ALERTS" \
  || { echo "  FAIL: stats alerts = $S_ALERTS (want >=5)"; FAIL=1; }

echo
if [ "$FAIL" = 0 ]; then
  echo "M1 PASS: alerts+dedup, MITRE mapping, FTS search, inventory, FIM, stats"
else
  echo "M1 FAIL (see above)"
  echo "--- server.log ---"; tail -20 "$WS/server.log"
  echo "--- agent.log ---"; tail -20 "$WS/agent.log"
  exit 1
fi