#!/usr/bin/env bash
# M6 churn test: N agents connect/disconnect R rounds. If RSS climbs per
# round => per-cycle leak; if flat => bounded retention (arena high-water).
set -euo pipefail
ROOT="/Games/dev/wazuh replacement/sentinel"
WS="$HOME/.hermes/cache/scratch/sentinel-churn"
SERVER="$ROOT/target/release/sentinel-server"
AGENT="$ROOT/target/release/sentinel-agent"
N="${N_AGENTS:-50}"
ROUNDS="${ROUNDS:-3}"
API="127.0.0.1:29446"; AGENT_PORT="127.0.0.1:28446"
DATA="$WS/data"

rm -rf "$WS"; mkdir -p "$WS/logs"
PIDS=(); APIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

sf() { awk -v k="$2:" '$1==k{print $2}' /proc/"$1"/status 2>/dev/null || echo 0; }
sample() { printf '%-18s rss=%7s KB  hwm=%7s KB  thr=%2s\n' "$1" "$(sf "$2" VmRSS)" "$(sf "$2" VmHWM)" "$(sf "$2" Threads)"; }

"$SERVER" run --data-dir "$DATA" --agent-listen "$AGENT_PORT" --api-listen "$API" \
  >"$WS/server.log" 2>&1 &
PIDS+=("$!"); SPID=$!
sleep 3
sample "0-idle" "$SPID"

KEY_OUT="$("$SERVER" new-key --data-dir "$DATA" --uses "$N")"
KEY="${KEY_OUT%%$'\n'*}"
for i in $(seq 1 "$N"); do
  "$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
    --enroll-key "$KEY" --config "$WS/agent-$i.toml" >/dev/null 2>&1
done
sample "1-enrolled" "$SPID"

for r in $(seq 1 "$ROUNDS"); do
  for i in $(seq 1 "$N"); do
    "$AGENT" run --config "$WS/agent-$i.toml" >"$WS/agent-$i.out" 2>&1 &
    APIDS+=("$!")
  done
  sleep 4
  sample "2-round$r-up" "$SPID"
  for p in "${APIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  APIDS=()
  sleep 4
  sample "3-round$r-down" "$SPID"
done