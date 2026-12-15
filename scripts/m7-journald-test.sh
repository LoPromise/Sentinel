#!/usr/bin/env bash
# M7 e2e gate: journald log source — the real agent follows the systemd
# journal (journalctl -f -o json --cursor-file) and the server stores the
# rebuilt syslog-style lines. Skips gracefully (exit 0) when journalctl or
# systemd-cat are unavailable.
# Usage: scripts/m7-journald-test.sh [workspace-dir]   (default: /tmp/sentinel-m7-journald)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-/tmp/sentinel-m7-journald}"
SERVER="$ROOT/target/debug/sentinel-server"
AGENT="$ROOT/target/debug/sentinel-agent"
API="127.0.0.1:19445"
DATA="$WS/data"

[ -x "$SERVER" ] && [ -x "$AGENT" ] || { echo "build first: cargo build"; exit 1; }

# Gates: journal readable for this user + systemd-cat present.
journalctl -q -n 1 -o json >/dev/null 2>&1 || { echo "SKIP: journalctl not usable"; exit 0; }
command -v systemd-cat >/dev/null || { echo "SKIP: systemd-cat missing"; exit 0; }

rm -rf "$WS"
mkdir -p "$WS"
SERVER_PID=""
AGENT_PID=""
cleanup() {
  [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "== starting server (api $API, agent port 127.0.0.1:18445)"
"$SERVER" run --data-dir "$DATA" --agent-listen 127.0.0.1:18445 --api-listen "$API" \
  >"$WS/server.log" 2>&1 &
SERVER_PID=$!
sleep 1

echo "== enrollment key"
KEY="$("$SERVER" new-key --data-dir "$DATA" --uses 1 | head -1)"
echo "key: $KEY"

echo "== agent enroll + journald config"
"$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
  --enroll-key "$KEY" --config "$WS/agent.toml"

python3 - "$WS/agent.toml" "$WS/journal.cursor" <<'EOF'
import re, sys
p, cursor = sys.argv[1], sys.argv[2]
s = open(p).read()
s = re.sub(r'(?m)^heartbeat_secs\s*=.*$', 'heartbeat_secs = 2', s)
if re.search(r'(?m)^journald_enabled\s*=', s):
    s = re.sub(r'(?m)^journald_enabled\s*=.*$', 'journald_enabled = true', s)
    s = re.sub(r'(?m)^journald_cursor\s*=.*$', 'journald_cursor = "%s"' % cursor, s)
else:
    s += '\njournald_enabled = true\njournald_cursor = "%s"\n' % cursor
open(p, 'w').write(s)
EOF

echo "== agent run (background)"
"$AGENT" run --config "$WS/agent.toml" >"$WS/agent.log" 2>&1 &
AGENT_PID=$!
sleep 2

MARKER="sentinel-journald-e2e-$(date +%s%N)"
echo "== emitting journal entry: $MARKER"
printf '%s' "$MARKER" | systemd-cat -t sentinel-e2e

echo "== waiting for the event to reach the server db"
FOUND=""
for i in $(seq 1 15); do
  sleep 1
  FOUND="$(python3 - "$DATA/sentinel.db" "$MARKER" <<'EOF'
import sqlite3, sys
db, marker = sys.argv[1], sys.argv[2]
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
row = con.execute(
    "SELECT payload FROM events WHERE payload LIKE ? LIMIT 1",
    (f"%{marker}%",),
).fetchone()
print(row[0] if row else "")
EOF
)"
  [ -n "$FOUND" ] && break
done

if [ -z "$FOUND" ]; then
  echo "FAIL: no journald event with $MARKER within 15s"
  tail -5 "$WS/agent.log"
  exit 1
fi

echo "== stored event payload:"
echo "$FOUND"
python3 - "$FOUND" "$MARKER" <<'EOF'
import json, sys
payload, marker = sys.argv[1], sys.argv[2]
obj = json.loads(payload)
assert obj["path"] == "journald", obj
assert marker in obj["line"], obj
print("PASS: journald event round-trip (path=journald, marker in rebuilt line)")
EOF