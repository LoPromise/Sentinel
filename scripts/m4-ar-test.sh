#!/usr/bin/env bash
# M4 end-to-end test: active response (§4.8) — success criterion #7.
#   - the server can only reference agent-local allowlist entries by NAME:
#     unknown script, shell-injection arg, and hourly-cap excess are all
#     REJECTED agent-side (never executed, never queued) and alerted (9001)
#   - allowed requests exec with fixed argv (no shell) and are audited on
#     BOTH sides: agent NDJSON file + server active_response_log via the API
#   - offline agent -> server records 'no_agent' (requests are never queued)
# Usage: scripts/m4-ar-test.sh [workdir]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-/tmp/sentinel-m4-ar}"
SERVER="$ROOT/target/debug/sentinel-server"
AGENT="$ROOT/target/debug/sentinel-agent"
API="127.0.0.1:19444"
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

echo "== agent allowlist (provisioned file is authoritative; echo entry keeps exec harmless)"
cat > "$WS/ar-allowlist.toml" <<'EOF'
[[entry]]
name = "echo-test"
program = "/bin/echo"
arg_validator = "word"
max_args = 4
cooldown_secs = 0

[[entry]]
name = "block-ip"
program = "/usr/sbin/iptables"
prefix_args = ["-A", "INPUT", "-s"]
suffix_args = ["-j", "DROP"]
arg_validator = "ipv4"
max_args = 1
cooldown_secs = 0
EOF

echo "== server config"
cat > "$WS/server.toml" <<EOF
data_dir = "$DATA"
agent_listen = "127.0.0.1:18444"
api_listen = "$API"
server_names = ["localhost"]
EOF

echo "== starting server"
"$SERVER" run --config "$WS/server.toml" >"$WS/server.log" 2>&1 &
SERVER_PID=$!
sleep 1
grep -q "rules loaded" "$WS/server.log" || { echo "FAIL: rules not loaded"; tail "$WS/server.log"; exit 1; }
echo "server up"

echo "== enroll agent (AR enabled, hourly cap 4)"
KEY="$("$SERVER" new-key --config "$WS/server.toml" --uses 1 | head -1)"
"$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
  --enroll-key "$KEY" --config "$WS/agent.toml" >/dev/null

python3 - "$WS/agent.toml" "$WS" <<'EOF'
import re, sys
p, ws = sys.argv[1], sys.argv[2]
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
setf('inventory_interval_secs', '3600')  # keep inventory quiet
setf('allow_active_response', 'true')
setf('ar_max_per_hour', '4')
setf('ar_allowlist_path', f'"{ws}/ar-allowlist.toml"')
setf('ar_audit_path', f'"{ws}/active_response.log"')
open(p, 'w').write(s)
EOF

echo "== agent run"
"$AGENT" run --config "$WS/agent.toml" >"$WS/agent.log" 2>&1 &
AGENT_PID=$!
sleep 3

AID="$(curl -sk "https://$API/api/v1/agents" | python3 -c 'import json,sys; rows=json.load(sys.stdin); print(rows[0]["agent_id"])')"
echo "agent: $AID"

PWNED="$WS/pwned-marker"

post() { # post <key> <script> <args-json> [agent-id]
  local key="$1" script="$2" args="$3" aid="${4:-$AID}"
  curl -sk -X POST -H 'Content-Type: application/json' \
    -d "{\"agent_id\":\"$aid\",\"script\":\"$script\",\"args\":$args}" \
    "https://$API/api/v1/active_response" > "$WS/resp-$key.json"
  echo "  $key -> $(python3 -c "import json; d=json.load(open('$WS/resp-$key.json')); print(d.get('status'), d.get('request_id',''))")"
}

echo "== requests (ghost = offline agent; r1/r2/r7 = negative; r3-r6 = allowed)"
post ghost ghost-script '[]' ghost-agent
post r1    rm-rf       '[]'
post r2    echo-test   "[\"x; touch $PWNED\"]"
post r3    block-ip    '["10.0.0.1"]'
post r4    echo-test   '["alpha"]'
post r5    echo-test   '["beta"]'
post r6    echo-test   '["gamma"]'
post r7    echo-test   '["delta"]'
sleep 3

curl -sk "https://$API/api/v1/active_response/log?limit=50" > "$WS/ar-log.json"
curl -sk "https://$API/api/v1/alerts?limit=200" > "$WS/alerts.json"

echo "== assertions"
python3 - "$WS" "$AID" "$PWNED" <<'EOF'
import json, os, sys

ws, aid, pwned = sys.argv[1], sys.argv[2], sys.argv[3]
FAIL = 0

def chk(name, got, want):
    global FAIL
    ok = got == want
    print(f"  {'ok: ' if ok else 'FAIL: '}{name} = {got}" + ("" if ok else f" (want {want})"))
    if not ok:
        FAIL = 1

def chk_in(name, got, subs):
    global FAIL
    ok = all(s in got for s in subs)
    print(f"  {'ok: ' if ok else 'FAIL: '}{name}" + ("" if ok else f" = {got!r} (want all of {subs})"))
    if not ok:
        FAIL = 1

# --- POST responses ---
ghost = json.load(open(f"{ws}/resp-ghost.json"))
chk("ghost request delivered (must be false)", ghost.get("delivered"), False)
chk("ghost request status", ghost.get("status"), "no_agent")
for k in ["r1", "r2", "r3", "r4", "r5", "r6", "r7"]:
    d = json.load(open(f"{ws}/resp-{k}.json"))
    chk(f"{k} delivered", d.get("delivered"), True)

# --- server-side audit log (§4.8: every request audited server-side) ---
rows = {r["request_id"]: r for r in json.load(open(f"{ws}/ar-log.json"))}
by_key = {k: rows.get(json.load(open(f"{ws}/resp-{k}.json"))["request_id"]) for k in
          ["ghost", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]}

chk("audit rows for agent", sum(1 for r in by_key.values() if r and r["agent_id"] == aid), 7)
chk("ghost audit row status", by_key["ghost"]["status"], "no_agent")

r1, r2, r3, r4, r5, r6, r7 = (by_key[k] for k in ["r1", "r2", "r3", "r4", "r5", "r6", "r7"])

chk("r1 (unknown script) status", r1["status"], "rejected")
chk_in("r1 rejection reason", r1["reason"], ["not in allowlist"])
chk("r1 argv not staged (rejection never reaches exec)", r1["argv"], "[]")

chk("r2 (injection arg) status", r2["status"], "rejected")
chk_in("r2 rejection reason", r2["reason"], ["bad args"])
chk("injection marker file absent", os.path.exists(pwned), False)

chk_in("r3 (block-ip) status", r3["status"], ["executed"])  # iptables may exit != 0 as non-root, still "executed"
argv_str = r3["argv"]
chk_in("r3 argv = fixed iptables shape", argv_str, ["/usr/sbin/iptables", "-A", "INPUT", "-s", "10.0.0.1", "-j", "DROP"])

for k, word in [("r4", "alpha"), ("r5", "beta"), ("r6", "gamma")]:
    r = by_key[k]
    chk(f"{k} (allowed echo) status", r["status"], "executed")
    chk(f"{k} exit code", r["exit_code"], 0)
    chk_in(f"{k} output carries word", r["output"], [word])

chk("r7 (hourly cap) status", r7["status"], "rejected")
chk_in("r7 rejection reason", r7["reason"], ["hourly cap"])

# --- rejections must alert (rule 9001, §4.8 'rejected and alerted') ---
alerts = json.load(open(f"{ws}/alerts.json"))
n9001 = sum(1 for a in alerts if a.get("rule_id") == 9001)
chk("rule 9001 rejection alerts", n9001, 3)

# --- agent-local audit trail (§4.8: BOTH sides) ---
audit_lines = [json.loads(l) for l in open(f"{ws}/active_response.log") if l.strip()]
chk("agent audit NDJSON lines", len(audit_lines), 7)
audit_ids = {a["request_id"] for a in audit_lines}
expected_ids = {json.load(open(f"{ws}/resp-{k}.json"))["request_id"] for k in ["r1","r2","r3","r4","r5","r6","r7"]}
chk("agent audit covers every request", audit_ids == expected_ids, True)

sys.exit(1 if FAIL else 0)
EOF
PY_EXIT=$?

echo
if [ "$PY_EXIT" = 0 ]; then
  echo "M4-AR PASS: allowlist authoritative, injection rejected with no side effects,"
  echo "            cap excess rejected+alerted, fixed-argv exec audited on both sides, offline -> no_agent"
else
  echo "M4-AR FAIL (see above)"
  echo "--- server.log ---"; tail -20 "$WS/server.log"
  echo "--- agent.log ---"; tail -20 "$WS/agent.log"
  exit 1
fi