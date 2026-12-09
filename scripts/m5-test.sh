#!/usr/bin/env bash
# M5 end-to-end test: web UI + auth (§4.9).
#   Phase A: auth DISABLED (first-run mode) — API stays open, no cookie.
#   Phase B: auth ENABLED — admin + viewer argon2id hashes via
#            `sentinel-server hash-password`, session-cookie gating,
#            viewer read-only enforcement, revocation on logout.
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
cleanup() {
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

# ---------------------------------------------------------------------------
echo
if [ "$FAIL" = 0 ]; then
  echo "M5 PASS: auth gating, roles, revocation, first-run open mode"
else
  echo "M5 FAIL (see above)"
  echo "--- server.log ---"; tail -20 "$WS/logs/server.log"
  exit 1
fi