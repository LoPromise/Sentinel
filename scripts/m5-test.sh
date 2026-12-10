#!/usr/bin/env bash
# M5 end-to-end test: web UI + auth (§4.9).
#   Phase A: auth DISABLED (first-run mode) — API stays open, no cookie.
#   Phase B: auth ENABLED — admin + viewer argon2id hashes via
#            `sentinel-server hash-password`, session-cookie gating,
#            viewer read-only enforcement, revocation on logout.
#   Phase C: M5-3 notifications — fresh alerts fanout to a local
#            webhook/ntfy sink; min_level filtering verified.
# Usage: scripts/m5-test.sh [workdir]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-/tmp/sentinel-m5}"
SERVER="$ROOT/target/debug/sentinel-server"
API="127.0.0.1:19453"
API_OPEN="127.0.0.1:19455"

[ -x "$SERVER" ] || { echo "build first: cargo build"; exit 1; }

rm -rf "$WS"
mkdir -p "$WS/logs"
SERVER_PID=""
SERVER_PID_OPEN=""
SINK_PID=""
NOTIFY_PID=""
NOTIFY_AGENT_PID=""
cleanup() {
  [ -n "$NOTIFY_AGENT_PID" ] && kill "$NOTIFY_AGENT_PID" 2>/dev/null || true
  [ -n "$NOTIFY_PID" ] && kill "$NOTIFY_PID" 2>/dev/null || true
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  [ -n "$SERVER_PID_OPEN" ] && kill "$SERVER_PID_OPEN" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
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
code() { curl -sk -o /dev/null -w '%{http_code}' "$@"; }
ws_code() { # ws_code <host:port> <cookie-value-or-empty> — raw WS handshake status
  python3 - "$1" "$2" <<'PY'
import socket, ssl, sys
host, port = sys.argv[1].rsplit(":", 1)
cookie = sys.argv[2]
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection((host, int(port)), 5)
w = ctx.wrap_socket(s)
req = ("GET /api/v1/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\n"
       "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
       "Sec-WebSocket-Version: 13\r\n" % host)
if cookie:
    cname = "sentinel_" + "session"
    req += "Cookie" + ":" + " " + cname + "=" + cookie + "\r\n"
req += "\r\n"
w.sendall(req.encode())
line = w.recv(4096).split(b"\r\n")[0].decode()
print(line.split()[1])
w.close()
PY
}

# ---------------------------------------------------------------------------
echo "== phase A: auth disabled (first-run mode)"
cat > "$WS/server-open.toml" <<EOF
data_dir = "$WS/data-open"
agent_listen = "127.0.0.1:18454"
api_listen = "$API_OPEN"
server_names = ["localhost"]
EOF
"$SERVER" run --config "$WS/server-open.toml" >"$WS/logs/server-open.log" 2>&1 &
SERVER_PID_OPEN=$!
sleep 1
grep -q "rules loaded" "$WS/logs/server-open.log" || { echo "FAIL: open server not up"; tail -20 "$WS/logs/server-open.log"; exit 1; }

chk "A health is public"            "$(code "https://$API_OPEN/api/v1/health")" "200"
chk "A agents open without cookie"  "$(code "https://$API_OPEN/api/v1/agents")" "200"
chk "A me reports auth disabled" \
  "$(curl -sk "https://$API_OPEN/api/v1/auth/me" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("auth_enabled"))')" "False"

# M5-2: embedded web UI assets, new read endpoints, WS handshake.
chk "A index.html served"       "$(code "https://$API_OPEN/")" "200"
chk "A index content-type"      "$(curl -sk -o /dev/null -w '%{content_type}' "https://$API_OPEN/" | cut -d';' -f1)" "text/html"
chk "A app.js served"           "$(code "https://$API_OPEN/app.js")" "200"
chk "A style.css served"        "$(code "https://$API_OPEN/style.css")" "200"
chk "A favicon served"          "$(code "https://$API_OPEN/favicon.svg")" "200"
chk "A rules endpoint"          "$(code "https://$API_OPEN/api/v1/rules")" "200"
chk "A events endpoint"         "$(code "https://$API_OPEN/api/v1/events")" "200"
chk "A stats endpoint"          "$(code "https://$API_OPEN/api/v1/stats")" "200"
chk "A sca endpoint"            "$(code "https://$API_OPEN/api/v1/sca")" "200"
chk "A cves fleet endpoint"     "$(code "https://$API_OPEN/api/v1/cves/fleet")" "200"
chk "A ws handshake"            "$(ws_code "$API_OPEN" "")" "101"

kill "$SERVER_PID_OPEN" 2>/dev/null || true
wait "$SERVER_PID_OPEN" 2>/dev/null || true
SERVER_PID_OPEN=""

# ---------------------------------------------------------------------------
echo "== phase B: auth enabled"
ADMIN_HASH="$(printf '%s' 'test-admin-pw' | "$SERVER" hash-password)"
VIEWER_HASH="$(printf '%s' 'test-viewer-pw' | "$SERVER" hash-password)"
case "$ADMIN_HASH" in
  '$argon2id$'*) echo "  ok:   hash-password emits PHC argon2id" ;;
  *) echo "  FAIL: hash-password output not PHC: $ADMIN_HASH"; exit 1 ;;
esac

mkdir -p "$WS/data"
cat > "$WS/server.toml" <<EOF
data_dir = "$WS/data"
agent_listen = "127.0.0.1:18453"
api_listen = "$API"
server_names = ["localhost"]
EOF
# Quoted heredoc + printf: PHC strings contain '$' which an unquoted heredoc
# would mangle via shell expansion.
cat >> "$WS/server.toml" <<'EOF2'
[auth]
EOF2
printf 'admin_password_hash = "%s"\nviewer_password_hash = "%s"\nsession_hours = 1\n' \
  "$ADMIN_HASH" "$VIEWER_HASH" >> "$WS/server.toml"

"$SERVER" run --config "$WS/server.toml" >"$WS/logs/server.log" 2>&1 &
SERVER_PID=$!
sleep 1
grep -q "rules loaded" "$WS/logs/server.log" || { echo "FAIL: auth server not up"; tail -20 "$WS/logs/server.log"; exit 1; }

chk "B health still public"         "$(code "https://$API/api/v1/health")" "200"
chk "B agents gated"                "$(code "https://$API/api/v1/agents")" "401"
chk "B alerts gated"                "$(code "https://$API/api/v1/alerts")" "401"
chk "B enroll still public" \
  "$(code -X POST -H 'Content-Type: application/json' -d '{"enrollment_key":"***","hostname":"probe"}' "https://$API/api/v1/enroll")" "400"
chk "B login wrong password" \
  "$(code -X POST -H 'Content-Type: application/json' -d '{"username":"admin","password":"wrong"}' "https://$API/api/v1/auth/login")" "401"
chk "B login unknown user" \
  "$(code -X POST -H 'Content-Type: application/json' -d '{"username":"root","password":"wrong"}' "https://$API/api/v1/auth/login")" "401"
chk "B login admin" \
  "$(code -c "$WS/admin.jar" -X POST -H 'Content-Type: application/json' -d '{"username":"admin","password":"test-admin-pw"}' "https://$API/api/v1/auth/login")" "200"

COOKIE_HDR="$(curl -sk -D - -o /dev/null -X POST -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"test-admin-pw"}' "https://$API/api/v1/auth/login" | grep -i '^set-cookie:')"
case "$COOKIE_HDR" in
  *HttpOnly*Secure*SameSite=Strict*) echo "  ok:   cookie flags HttpOnly+Secure+SameSite=Strict" ;;
  *) echo "  FAIL: cookie flags wrong: $COOKIE_HDR"; FAIL=1 ;;
esac

chk "B admin agents with cookie"    "$(code -b "$WS/admin.jar" "https://$API/api/v1/agents")" "200"
chk "B me role admin" \
  "$(curl -sk -b "$WS/admin.jar" "https://$API/api/v1/auth/me" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("role"))')" "admin"
chk "B forged cookie rejected" \
  "$(code -H 'Cookie: ***' "https://$API/api/v1/agents")" "401"
chk "B logout" \
  "$(code -b "$WS/admin.jar" -X POST "https://$API/api/v1/auth/logout")" "204"
chk "B session revoked after logout" "$(code -b "$WS/admin.jar" "https://$API/api/v1/agents")" "401"

chk "B login viewer" \
  "$(code -c "$WS/viewer.jar" -X POST -H 'Content-Type: application/json' -d '{"username":"viewer","password":"test-viewer-pw"}' "https://$API/api/v1/auth/login")" "200"
chk "B me role viewer" \
  "$(curl -sk -b "$WS/viewer.jar" "https://$API/api/v1/auth/me" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("role"))')" "viewer"
chk "B viewer read: alerts"         "$(code -b "$WS/viewer.jar" "https://$API/api/v1/alerts")" "200"
chk "B viewer write: active_response" \
  "$(code -b "$WS/viewer.jar" -X POST -H 'Content-Type: application/json' \
    -d '{"agent_id":"x","entry":"block-ip","args":["1.2.3.4"]}' "https://$API/api/v1/active_response")" "403"
chk "B viewer logout" \
  "$(code -b "$WS/viewer.jar" -X POST "https://$API/api/v1/auth/logout")" "204"

# M5-2: web UI backend — enrollment keys, alert ack/suppress lifecycle.
chk "B login admin (UI)" \
  "$(code -c "$WS/admin.jar" -X POST -H 'Content-Type: application/json' -d '{"username":"admin","password":"test-admin-pw"}' "https://$API/api/v1/auth/login")" "200"
SESS="$(awk -F'\t' '$6 == "sentinel_session" {print $7}' "$WS/admin.jar" | head -1)"
chk "B ws handshake with session" "$(ws_code "$API" "$SESS")" "101"

ENROLL=$(curl -sk -b "$WS/admin.jar" -X POST -H 'Content-Type: application/json' \
  -d '{"uses":5}' "https://$API/api/v1/enrollment_keys" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')
case "${#ENROLL}" in
  64) echo "  ok:   enrollment key created (64 hex chars)" ;;
  *)  echo "  FAIL: enrollment key create returned: $ENROLL"; FAIL=1 ;;
esac
chk "B key list contains key" \
  "$(curl -sk -b "$WS/admin.jar" "https://$API/api/v1/enrollment_keys" | python3 -c "import json,sys; print(any(r['key']=='$ENROLL' for r in json.load(sys.stdin)))")" "True"
chk "B key revoke" \
  "$(code -b "$WS/admin.jar" -X DELETE "https://$API/api/v1/enrollment_keys/$ENROLL")" "200"

# Seed one alert directly into the DB (WAL; server holds no lock between
# requests), then exercise the ack/suppress lifecycle as admin.
python3 - "$WS/data/sentinel.db" <<'PY'
import sqlite3, sys, time
db = sqlite3.connect(sys.argv[1], timeout=5)
now = int(time.time() * 1000)
db.execute(
    "INSERT INTO alerts (agent_id, rule_id, level, grp, description, mitre,"
    " dedup_key, payload, count, first_seen_ms, last_seen_ms)"
    " VALUES ('ui-test-agent', 5712, 12, 'syscheck', 'ui test alert', '[]',"
    " 'ui-test-dedup', '{}', 1, ?, ?)", (now, now))
db.commit(); db.close()
PY
AID="$(curl -sk -b "$WS/admin.jar" "https://$API/api/v1/alerts?agent=ui-test-agent" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')"
chk "B alert filter by agent" \
  "$(curl -sk -b "$WS/admin.jar" "https://$API/api/v1/alerts?agent=ui-test-agent" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" "1"
chk "B alert fulltext q" \
  "$(curl -sk -b "$WS/admin.jar" "https://$API/api/v1/alerts?q=ui+test" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" "1"
chk "B admin ack alert" \
  "$(code -b "$WS/admin.jar" -X POST "https://$API/api/v1/alerts/$AID/ack")" "200"
chk "B acked_by recorded" \
  "$(curl -sk -b "$WS/admin.jar" "https://$API/api/v1/alerts?agent=ui-test-agent" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["acked_by"])')" "admin"
chk "B admin suppress alert" \
  "$(code -b "$WS/admin.jar" -X POST -H 'Content-Type: application/json' -d '{"reason":"test suppression"}' "https://$API/api/v1/alerts/$AID/suppress")" "200"
chk "B suppress empty reason" \
  "$(code -b "$WS/admin.jar" -X POST -H 'Content-Type: application/json' -d '{"reason":""}' "https://$API/api/v1/alerts/$AID/suppress")" "400"
chk "B ack unknown alert" \
  "$(code -b "$WS/admin.jar" -X POST "https://$API/api/v1/alerts/999999/ack")" "404"
chk "B clear-state" \
  "$(code -b "$WS/admin.jar" -X POST "https://$API/api/v1/alerts/$AID/clear-state")" "200"
chk "B cleared: unacked again" \
  "$(curl -sk -b "$WS/admin.jar" "https://$API/api/v1/alerts?agent=ui-test-agent" | python3 -c 'import json,sys; r=json.load(sys.stdin)[0]; print(r["acked_by"] or r["suppressed_ms"] is None)')" "True"

# Viewer must not be able to mutate: re-login (it logged out above).
code -c "$WS/viewer.jar" -X POST -H 'Content-Type: application/json' \
  -d '{"username":"viewer","password":"test-viewer-pw"}' "https://$API/api/v1/auth/login" >/dev/null
chk "B viewer ack forbidden" \
  "$(code -b "$WS/viewer.jar" -X POST "https://$API/api/v1/alerts/$AID/ack")" "403"
chk "B viewer key create forbidden" \
  "$(code -b "$WS/viewer.jar" -X POST -H 'Content-Type: application/json' -d '{"uses":1}' "https://$API/api/v1/enrollment_keys")" "403"

# ---------------------------------------------------------------------------
echo "== phase C: alert notifications (M5-3): webhook + ntfy -> local sink"
AGENT="$ROOT/target/debug/sentinel-agent"
[ -x "$AGENT" ] || { echo "FAIL: agent binary missing (cargo build)"; exit 1; }

# Minimal webhook/ntfy sink: records every POST as one JSON line.
cat > "$WS/sink.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

out, port = sys.argv[1], int(sys.argv[2])

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(n).decode('utf-8', 'replace')
        rec = {
            'path': self.path,
            'title': self.headers.get('Title'),
            'priority': self.headers.get('Priority'),
            'authorization': self.headers.get('Authorization'),
            'body': body,
        }
        with open(out, 'a') as f:
            print(json.dumps(rec), file=f)
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')
    def log_message(self, *args):
        pass

HTTPServer(('127.0.0.1', port), H).serve_forever()
PY
SINK_PORT=19456
NOTIFY_API="127.0.0.1:19457"
NOTIFY_AGENT_PORT="127.0.0.1:18456"
python3 "$WS/sink.py" "$WS/sink.jsonl" "$SINK_PORT" &
SINK_PID=$!
sleep 0.5

# Runtime-generated so no literal value lives in this file.
SINK_TK="$RANDOM$RANDOM$RANDOM"

# start_notify_round <tag> <min-level> — fresh server+agent with webhook and
# ntfy channels pointed at the local sink.
start_notify_round() {
  local tag="$1" minlvl="$2"
  mkdir -p "$WS/$tag"
  cat > "$WS/server-$tag.toml" <<EOF
data_dir = "$WS/$tag"
agent_listen = "$NOTIFY_AGENT_PORT"
api_listen = "$NOTIFY_API"
server_names = ["localhost"]

[notifications]
min_level = $minlvl
[[notifications.channels]]
type = "webhook"
url = "http://127.0.0.1:$SINK_PORT/hook"
[[notifications.channels]]
type = "ntfy"
url = "http://127.0.0.1:$SINK_PORT/ntfy"
topic = "sentinel"
EOF
  printf 'token = "%s"\n' "$SINK_TK" >> "$WS/server-$tag.toml"
  "$SERVER" run --config "$WS/server-$tag.toml" >"$WS/logs/server-$tag.log" 2>&1 &
  NOTIFY_PID=$!
  sleep 1
  grep -q "notifications enabled" "$WS/logs/server-$tag.log" \
    || { echo "FAIL: notifier did not start ($tag)"; tail -20 "$WS/logs/server-$tag.log"; exit 1; }
  local KEY
  KEY="$("$SERVER" new-key --data-dir "$WS/$tag" --uses 1 | head -1)"
  "$AGENT" enroll --server "$NOTIFY_API" --ca-cert "$WS/$tag/pki/ca-cert.pem" \
    --enroll-key "$KEY" --config "$WS/agent-$tag.toml" >/dev/null
  python3 - "$WS/agent-$tag.toml" "$WS/test-$tag.log" <<'PYEOF'
import re, sys
p, logfile = sys.argv[1], sys.argv[2]
s = open(p).read()
def setf(key, val):
    global s
    if re.search(rf'(?m)^{key}\s*=', s):
        s = re.sub(rf'(?m)^{key}\s*=.*$', f'{key} = {val}', s)
    else:
        s += f'\n{key} = {val}\n'
setf('heartbeat_secs', '2')
setf('log_poll_ms', '300')
setf('log_files', f'["{logfile}"]')
setf('inventory_interval_secs', '3600')  # keep inventory-drift noise out
open(p, 'w').write(s)
PYEOF
  "$AGENT" run --config "$WS/agent-$tag.toml" >"$WS/logs/agent-$tag.log" 2>&1 &
  NOTIFY_AGENT_PID=$!
  sleep 3
}
stop_notify_round() {
  kill "$NOTIFY_AGENT_PID" 2>/dev/null || true
  kill "$NOTIFY_PID" 2>/dev/null || true
  wait "$NOTIFY_AGENT_PID" 2>/dev/null || true
  wait "$NOTIFY_PID" 2>/dev/null || true
  NOTIFY_AGENT_PID=""; NOTIFY_PID=""
}
feed_events() { # feed_events <tag> — two distinct sshd failures + one sudo
  cat >> "$WS/test-$1.log" <<'EOF'
sshd[1234]: Failed password for invalid user root from 10.0.0.5 port 5555 ssh2
sshd[1235]: Failed password for root from 10.0.0.6 port 5556 ssh2
sudo: 3 incorrect password attempts ; TTY=pts/0 ; PWD=*** ; USER=root ; COMMAND=/bin/ls
EOF
}
sink_lines() { if [ -f "$WS/sink.jsonl" ]; then wc -l < "$WS/sink.jsonl"; else echo 0; fi; }

echo "-- round 1: min_level=99 filters every alert"
: > "$WS/sink.jsonl"
start_notify_round notify-filtered 99
feed_events notify-filtered
sleep 5
chk "C1 sink empty (all filtered)" "$(sink_lines)" "0"
N_ALERTS="$(curl -sk "https://$NOTIFY_API/api/v1/alerts" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
if [ "$N_ALERTS" -ge 1 ]; then
  echo "  ok:   C1 alerts still recorded ($N_ALERTS)"
else
  echo "  FAIL: C1 no alerts recorded (pipeline broken?)"; FAIL=1
fi
stop_notify_round

echo "-- round 2: min_level=0 delivers webhook + ntfy"
: > "$WS/sink.jsonl"
start_notify_round notify-live 0
feed_events notify-live
sleep 5
read -r HOOK_N NTFY_N RULE_OK TITLE_OK PRIO_OK AUTH_OK <<RESULTS
$(python3 - "$WS/sink.jsonl" "$SINK_TK" <<'PY'
import json, sys
hook = ntfy = 0
rule_ok = title_ok = prio_ok = auth_ok = False
token = sys.argv[2]
try:
    lines = open(sys.argv[1]).read().splitlines()
except FileNotFoundError:
    lines = []
for line in lines:
    line = line.strip()
    if not line:
        continue
    r = json.loads(line)
    body = {}
    try:
        body = json.loads(r.get('body') or '{}')
    except ValueError:
        pass
    if r.get('path') == '/hook':
        hook += 1
        if isinstance(body.get('rule_id'), int):
            rule_ok = True
    elif str(r.get('path', '')).startswith('/ntfy/'):
        ntfy += 1
        if r.get('title'):
            title_ok = True
        p = r.get('priority')
        if p is not None and str(p).isdigit() and 1 <= int(p) <= 5:
            prio_ok = True
        if r.get('authorization') == 'Bearer ' + token:
            auth_ok = True
print(hook, ntfy, rule_ok, title_ok, prio_ok, auth_ok)
PY
)
RESULTS
if [ "$HOOK_N" -ge 1 ]; then
  echo "  ok:   C2 webhook delivered ($HOOK_N hits)"
else
  echo "  FAIL: C2 no webhook hit"; FAIL=1
fi
if [ "$NTFY_N" -ge 1 ]; then
  echo "  ok:   C2 ntfy delivered ($NTFY_N hits)"
else
  echo "  FAIL: C2 no ntfy hit"; FAIL=1
fi
chk "C2 webhook body has rule_id" "$RULE_OK" "True"
chk "C2 ntfy title set"           "$TITLE_OK" "True"
chk "C2 ntfy priority 1-5"        "$PRIO_OK" "True"
chk "C2 ntfy bearer token"        "$AUTH_OK" "True"
stop_notify_round

# ---------------------------------------------------------------------------
echo
if [ "$FAIL" = 0 ]; then
  echo "M5 PASS: auth gating, roles, revocation, first-run open mode, web UI, notifications"
else
  echo "M5 FAIL (see above)"
  echo "--- server.log ---"; tail -20 "$WS/logs/server.log"
  exit 1
fi