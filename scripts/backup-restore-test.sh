#!/usr/bin/env bash
# M12 end-to-end test: backup bundle + restore (DR rehearsal).
#   Phase A: live sandbox — server A + one enrolled agent connected.
#   Phase B: `sentinel-server backup` while A runs — assert the zip carries
#            sentinel.db + pki/* + server.toml + manifest.json.
#   Phase C: restore the bundle into a fresh data dir B, kill A, start B on
#            B, point the SAME agent identity at B — it must reconnect
#            without re-enrollment (the PKI + DB know each other).
#   Phase D: overwrite guard — restore over a populated dir refuses without
#            --force, succeeds with it.
# Usage: scripts/backup-restore-test.sh [workdir]
# Needs: cargo build (debug binaries).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-/tmp/sentinel-m12}"
SERVER="$ROOT/target/debug/sentinel-server"
AGENT="$ROOT/target/debug/sentinel-agent"

# Server A (the "production" instance) and server B (the restore target).
A_AGENT=29461; A_API=19461
B_AGENT=29462; B_API=19462

[ -x "$SERVER" ] || { echo "build first: cargo build"; exit 1; }
[ -x "$AGENT" ]  || { echo "build first: cargo build"; exit 1; }

rm -rf "$WS"
mkdir -p "$WS/logs" "$WS/agent" "$WS/dataA" "$WS/dataB"
SERVER_A_PID=""
SERVER_B_PID=""
AGENT_PID=""
cleanup() {
  [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
  [ -n "$SERVER_B_PID" ] && kill "$SERVER_B_PID" 2>/dev/null || true
  [ -n "$SERVER_A_PID" ] && kill "$SERVER_A_PID" 2>/dev/null || true
}
trap cleanup EXIT

FAIL=0
chk() { # chk <name> <got> <want>
  if [ "$2" = "$3" ]; then
    echo "  ok:   $1 = $2"
  else
    echo "  FAIL: $1 = $2 (want $3)"
    FAIL=1
  fi
}
wait_for() { # wait_for <file> <pattern> [secs]
  local f=$1 p=$2 t=${3:-25} i=0
  while [ "$i" -lt $((t * 2)) ]; do
    grep -q "$p" "$f" 2>/dev/null && return 0
    sleep 0.5; i=$((i + 1))
  done
  return 1
}

cat > "$WS/serverA.toml" <<EOF
data_dir = "$WS/dataA"
agent_listen = "127.0.0.1:$A_AGENT"
api_listen = "127.0.0.1:$A_API"
server_names = ["localhost"]
EOF
cat > "$WS/serverB.toml" <<EOF
data_dir = "$WS/dataB"
agent_listen = "127.0.0.1:$B_AGENT"
api_listen = "127.0.0.1:$B_API"
server_names = ["localhost"]
EOF

# ---------------------------------------------------------------- Phase A
echo "== Phase A: live sandbox (server A + one agent) =="
"$SERVER" run --config "$WS/serverA.toml" > "$WS/logs/serverA.log" 2>&1 &
SERVER_A_PID=$!
sleep 2
KEY=$("$SERVER" new-key --config "$WS/serverA.toml" --uses 3 | head -1)
chk "enrollment key minted" "$([ -n "$KEY" ] && echo yes)" "yes"

cd "$WS/agent"
"$AGENT" enroll --server "127.0.0.1:$A_API" --ca-cert "$WS/dataA/pki/ca-cert.pem" \
  --enroll-key "$KEY" --config sentinel-agent.toml > "$WS/logs/enroll.log" 2>&1
chk "identity written (cert+key)" "$(ls "$WS/agent/identity" 2>/dev/null | wc -l | tr -d ' ')" "2"
"$AGENT" run --config sentinel-agent.toml > "$WS/logs/agentA.log" 2>&1 &
AGENT_PID=$!
wait_for "$WS/logs/agentA.log" "connected as agent" \
  || { echo "  FAIL: agent never connected to A"; FAIL=1; }
chk "agent connected to A" "$(grep -c 'connected as agent' "$WS/logs/agentA.log")" "1"
AID=$(grep -o 'agent [0-9a-f-]*' "$WS/logs/agentA.log" | head -1 | cut -d' ' -f2)
chk "agent id parsed" "$([ -n "$AID" ] && echo yes)" "yes"
cd "$ROOT"

# ---------------------------------------------------------------- Phase B
echo "== Phase B: backup while A runs =="
"$SERVER" backup "$WS/bundle.zip" --config "$WS/serverA.toml" > "$WS/logs/backup.log" 2>&1
chk "backup exit code" "$?" "0"
chk "bundle exists" "$([ -f "$WS/bundle.zip" ] && echo yes)" "yes"
python3 - "$WS/bundle.zip" <<'PY'
import json, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
names = set(z.namelist())
want = {"sentinel.db", "manifest.json", "server.toml",
        "pki/ca-cert.pem", "pki/ca-key.pem",
        "pki/server-cert.pem", "pki/server-key.pem"}
missing = want - names
assert not missing, f"missing entries: {missing}"
man = json.loads(z.read("manifest.json"))
assert man["agents"] == 1, f"manifest agents={man['agents']}"
assert man["config_included"] is True
assert man["db_bytes"] > 0
print(f"  ok:   zip entries = {sorted(names)}")
print(f"  ok:   manifest: agents=1 version={man['version']} db={man['db_bytes']}B")
PY

# ---------------------------------------------------------------- Phase C
echo "== Phase C: restore into B, fleet continuity =="
"$SERVER" restore "$WS/bundle.zip" --data-dir "$WS/dataB" > "$WS/logs/restore.log" 2>&1
chk "restore exit code" "$?" "0"
chk "db restored" "$([ -f "$WS/dataB/sentinel.db" ] && echo yes)" "yes"
chk "pki restored (4 files)" "$(ls "$WS/dataB/pki" | wc -l | tr -d ' ')" "4"
chk "ca-key mode 0600" "$(stat -c '%a' "$WS/dataB/pki/ca-key.pem")" "600"
chk "config written" "$([ -f "$WS/dataB/server.toml" ] && echo yes)" "yes"
for f in ca-cert.pem ca-key.pem server-cert.pem server-key.pem; do
  cmp -s "$WS/dataA/pki/$f" "$WS/dataB/pki/$f" \
    && chk "pki $f identical" "same" "same" \
    || { echo "  FAIL: pki $f differs"; FAIL=1; }
done

# The real DR move: A dies, B (restored) takes over, the SAME agent
# identity reconnects — no re-enrollment.
kill "$SERVER_A_PID" 2>/dev/null || true
wait "$SERVER_A_PID" 2>/dev/null || true
SERVER_A_PID=""
"$SERVER" run --config "$WS/serverB.toml" > "$WS/logs/serverB.log" 2>&1 &
SERVER_B_PID=$!
sleep 2
kill "$AGENT_PID" 2>/dev/null || true
wait "$AGENT_PID" 2>/dev/null || true
# Point the agent at B's agent port (same identity dir — that's the point).
cd "$WS/agent"
sed -i "s/127.0.0.1:$A_AGENT/127.0.0.1:$B_AGENT/" "$WS/agent/sentinel-agent.toml"
"$AGENT" run --config sentinel-agent.toml > "$WS/logs/agentB.log" 2>&1 &
AGENT_PID=$!
cd "$ROOT"
wait_for "$WS/logs/agentB.log" "connected as agent" \
  || { echo "  FAIL: agent never reconnected to B"; FAIL=1; }
chk "agent reconnected to B (no re-enroll)" \
  "$(grep -c 'connected as agent' "$WS/logs/agentB.log")" "1"
chk "same agent id on B" \
  "$(grep -o 'agent [0-9a-f-]*' "$WS/logs/agentB.log" | head -1 | cut -d' ' -f2)" "$AID"
chk "B accepted without re-enroll" \
  "$(grep -c 'unknown agent\|rejected' "$WS/logs/serverB.log" | tr -d ' ')" "0"

# ---------------------------------------------------------------- Phase D
echo "== Phase D: overwrite guard =="
if "$SERVER" restore "$WS/bundle.zip" --data-dir "$WS/dataB" > "$WS/logs/restore2.log" 2>&1; then
  echo "  FAIL: restore over populated dir should refuse"; FAIL=1
else
  chk "refuses without --force" "$(grep -c -- '--force' "$WS/logs/restore2.log")" "1"
fi
"$SERVER" restore "$WS/bundle.zip" --data-dir "$WS/dataB" --force \
  > "$WS/logs/restore3.log" 2>&1
chk "force restore exit code" "$?" "0"
chk "config kept on force restore" \
  "$(grep -c "kept the target" "$WS/logs/restore3.log")" "1"

# ---------------------------------------------------------------- verdict
echo
if [ "$FAIL" = "0" ]; then
  echo "PASS: backup bundle + restore + fleet continuity"
else
  echo "FAIL: see above"
  exit 1
fi