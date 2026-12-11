#!/usr/bin/env bash
# M6 RSS-growth profiler: where does the server's memory go?
# Samples RSS/VmHWM/threads + smaps_rollup at each lifecycle phase and prints
# the top memory mappings, so idle-RSS growth (40 -> 59 -> 127 MB across
# milestones) can be attributed: startup vs connections vs load vs API.
# Usage: scripts/rss-profile.sh [workdir]   (env: N_AGENTS, BURST_LINES)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-$HOME/.hermes/cache/scratch/sentinel-rss}"
SERVER="$ROOT/target/release/sentinel-server"
AGENT="$ROOT/target/release/sentinel-agent"
N="${N_AGENTS:-20}"
BURST="${BURST_LINES:-2000}"
API="127.0.0.1:29444"
AGENT_PORT="127.0.0.1:28444"
DATA="$WS/data"
AGENT_PIDS=()

[ -x "$SERVER" ] && [ -x "$AGENT" ] || { echo "cargo build --release first"; exit 1; }
rm -rf "$WS"; mkdir -p "$WS/logs"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

sf() { awk -v k="$2:" '$1==k{print $2}' /proc/"$1"/status 2>/dev/null || echo 0; }

sample() { # name pid
  local pid="$2"
  printf '%-16s rss=%7s KB  hwm=%7s KB  thr=%2s\n' \
    "$1" "$(sf "$pid" VmRSS)" "$(sf "$pid" VmHWM)" "$(sf "$pid" Threads)"
  grep -E '^(Rss|Private_Dirty|Anonymous):' /proc/"$pid"/smaps_rollup 2>/dev/null \
    | sed 's/^/                 /' || true
}

top_maps() { # pid
  python3 - "$1" <<'EOF'
import sys
pid = sys.argv[1]
maps, name, rss = [], "[anon]", 0
for line in open(f"/proc/{pid}/smaps"):
    f = line.split()
    if len(f) >= 5 and "-" in f[0] and len(f[1]) == 4:
        maps.append((rss, name)); name = f[5] if len(f) > 5 else "[anon]"; rss = 0
    elif line.startswith("Rss:"):
        rss += int(f[1])
maps.append((rss, name))
maps.sort(reverse=True)
for r, n in maps[:8]:
    if r:
        print(f"  {r/1024:9.1f} MB  {n}")
EOF
}

echo "== starting server (data-dir $DATA, $N agents planned, burst ${BURST}/agent)"
"$SERVER" run --data-dir "$DATA" --agent-listen "$AGENT_PORT" --api-listen "$API" \
  >"$WS/server.log" 2>&1 &
SERVER_PID=$!; PIDS+=("$SERVER_PID")
sleep 3
sample "0-true-idle" "$SERVER_PID"

echo "== enrolling $N agents"
# no pipe into head: with pipefail a SIGPIPE from head kills the pipeline
KEY_OUT="$("$SERVER" new-key --data-dir "$DATA" --uses "$N")"
KEY="${KEY_OUT%%$'\n'*}"
for i in $(seq 1 "$N"); do
  "$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
    --enroll-key "$KEY" --config "$WS/agent-$i.toml" >/dev/null 2>&1
  python3 - "$WS/agent-$i.toml" "$WS/logs/agent-$i.log" <<'EOF'
import re, sys
p, logfile = sys.argv[1], sys.argv[2]
s = open(p).read()
s = re.sub(r'(?m)^heartbeat_secs\s*=.*$', 'heartbeat_secs = 5', s)
s = re.sub(r'(?m)^log_poll_ms\s*=.*$', 'log_poll_ms = 200', s)
lf = 'log_files = ["%s"]' % logfile
if re.search(r'(?m)^log_files\s*=', s):
    s = re.sub(r'(?m)^log_files\s*=.*$', lf, s)
else:
    s += '\n' + lf + '\n'
open(p, 'w').write(s)
EOF
  touch "$WS/logs/agent-$i.log"
done
sample "1a-enrolled" "$SERVER_PID"   # server-side cost of enrollments only

for i in $(seq 1 "$N"); do
  "$AGENT" run --config "$WS/agent-$i.toml" >"$WS/agent-$i.out" 2>&1 &
  PIDS+=("$!"); AGENT_PIDS+=("$!")
done
sleep 3
sample "1-${N}-agents" "$SERVER_PID"

burst() { # label
  local bp=()
  for i in $(seq 1 "$N"); do
    ( for j in $(seq 1 "$BURST"); do
        echo "burst line $j host-$i level=info msg=ev-$1-$i-$j" >> "$WS/logs/agent-$i.log"
      done ) &
    bp+=("$!")
  done
  wait "${bp[@]}"
  sample "2-burst-$1" "$SERVER_PID"
  sleep 10
  sample "3-quiet-$1" "$SERVER_PID"
}
burst a
burst b   # second identical burst: growth => accumulation, flat => steady state

echo "== api queries"
for q in stats agents alerts events; do
  curl -sk "https://$API/api/v1/$q" >/dev/null 2>&1 || true
done
sample "4-api" "$SERVER_PID"

echo "== disconnecting agents (retention check)"
for p in "${AGENT_PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
sleep 5
sample "5-disconnected" "$SERVER_PID"

echo "== top mappings (final)"
top_maps "$SERVER_PID"
echo "== smaps by category"
python3 - "$SERVER_PID" <<'EOF'
import sys
pid = sys.argv[1]
cats = {}
name = None; rss = 0
def flush():
    if name is None: return
    if name == "[heap]": c = "heap"
    elif name == "[anon]": c = "anon"
    elif name.startswith("[stack"): c = "thread-stack"
    else: c = "file:" + name.rsplit("/", 1)[-1][:24]
    r, n = cats.get(c, (0, 0)); cats[c] = (r + rss, n + 1)
for line in open(f"/proc/{pid}/smaps"):
    f = line.split()
    if len(f) >= 5 and "-" in f[0] and len(f[1]) == 4:
        flush(); name = f[5] if len(f) > 5 else "[anon]"; rss = 0
    elif line.startswith("Rss:"):
        rss += int(f[1])
flush()
for c, (r, n) in sorted(cats.items(), key=lambda kv: -kv[1][0]):
    print(f"  {r/1024:9.1f} MB in {n:4d} maps  {c}")
EOF
echo "== db rows"
python3 - "$DATA/sentinel.db" <<'EOF'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
for t in ("agents", "events", "alerts"):
    try:
        print(f"  {t}: {c.execute(f'select count(*) from {t}').fetchone()[0]}")
    except sqlite3.OperationalError:
        pass
EOF