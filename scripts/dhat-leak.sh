#!/usr/bin/env bash
# M6 leak check (dhat heap profiling): N-agent churn against a dhat-instrumented
# server, then a clean SIGINT shutdown dumps dhat-heap.json — every allocation
# still live at exit. dhat-analyze.py reports the allocation sites retaining
# memory after all agents disconnected (leak candidates).
#
# Build first:  cargo build -p sentinel-server --features dhat
# Usage:        scripts/dhat-leak.sh [workdir]        (default /tmp/sentinel-dhat)
# Env:          N_AGENTS (default 50), ROUNDS (default 3)
set -euo pipefail
ROOT="/Games/dev/wazuh replacement/sentinel"
WS="${1:-/tmp/sentinel-dhat}"
SERVER="$ROOT/target/debug/sentinel-server"
AGENT="$ROOT/target/debug/sentinel-agent"
N="${N_AGENTS:-50}"
ROUNDS="${ROUNDS:-3}"
API="127.0.0.1:29447"
AGENT_PORT="127.0.0.1:28447"
DATA="$WS/data"

[ -x "$SERVER" ] && [ -x "$AGENT" ] || { echo "FAIL: build first (cargo build -p sentinel-server --features dhat)"; exit 1; }
rm -rf "$WS"; mkdir -p "$WS"
cd "$WS"   # dhat-heap.json lands in the server CWD

"$SERVER" run --data-dir "$DATA" --agent-listen "$AGENT_PORT" --api-listen "$API" \
  >"$WS/server.log" 2>&1 &
SPID=$!
sleep 3
kill -0 "$SPID" || { echo "FAIL: server died:"; tail -5 "$WS/server.log"; exit 1; }
echo "server up (pid $SPID, dhat build), enrolling $N agents"

# --- enroll N agents ---
KEY_OUT="$("$SERVER" new-key --data-dir "$DATA" --uses "$N")"
KEY="${KEY_OUT%%$'\n'*}"
for i in $(seq 1 "$N"); do
  "$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
    --enroll-key "$KEY" --config "$WS/agent-$i.toml" >/dev/null 2>&1
done
echo "enrolled $N agents"

# --- churn: connect, heartbeat/events, disconnect (rss-churn workload) ---
for r in $(seq 1 "$ROUNDS"); do
  APIDS=()
  for i in $(seq 1 "$N"); do
    "$AGENT" run --config "$WS/agent-$i.toml" >"$WS/agent-$i.out" 2>&1 &
    APIDS+=("$!")
  done
  sleep 4
  echo "round $r up (rss $(awk '/VmRSS/{print $2}' /proc/$SPID/status) kB)"
  for p in "${APIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait "${APIDS[@]}" 2>/dev/null || true   # NOT bare `wait`: that would also wait for the background server
  sleep 4
  echo "round $r down (rss $(awk '/VmRSS/{print $2}' /proc/$SPID/status) kB)"
done

# --- clean shutdown: ctrl_c -> writer flush -> dhat dump ---
kill -INT "$SPID"
for _ in $(seq 1 60); do grep -q 'bye' "$WS/server.log" && break; sleep 1; done
grep -q 'bye' "$WS/server.log" || echo "WARN: no clean shutdown logged"
# "bye" logs before the dhat guard drops and writes the dump — wait for exit.
wait "$SPID" 2>/dev/null || true
[ -s "$WS/dhat-heap.json" ] || { echo "FAIL: no dhat-heap.json"; tail -5 "$WS/server.log"; exit 1; }
echo
python3 "$ROOT/scripts/dhat-analyze.py" "$WS"