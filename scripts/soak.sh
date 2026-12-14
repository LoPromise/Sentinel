#!/usr/bin/env bash
# M6 soak (#8): 30 days of continuous operation with retention enabled and a
# steady synthetic event load, plus N real agents. Success criterion:
# SQLite files stay bounded (sweeper + incremental_vacuum keep working),
# WAL never runs away.
#
# What runs:
#   - release server, [retention] enabled (days=RET_DAYS so the sweep actually
#     cycles during the soak: steady state ~day RET_DAYS, then plateau)
#   - N_AGENTS real sentinel-agent processes (heartbeats, rootcheck, inventory)
#   - soak-load.py: enrolled mTLS load agent streaming RATE events/sec through
#     the full decoder/rule/anomaly path
#   - hourly stats row -> stats.csv, watchdog restarts dead components
#
# Usage:   scripts/soak.sh [workdir] [--fresh]     (default ~/sentinel-soak)
#          kill -TERM <soak.sh pid>  -> clean stop + FINAL-REPORT.txt
# Env:     N_AGENTS=5 RATE=20 RET_DAYS=7 SOAK_DAYS=30 SAMPLE_SECS=3600
# Resume:  re-run with the same workdir (no --fresh) to continue after a
#          reboot/kill; --fresh wipes the workdir and starts from zero.
set -u
ROOT="/Games/dev/wazuh replacement/sentinel"
WS="${1:-$HOME/sentinel-soak}"
FRESH=0
[ "${2:-}" = "--fresh" ] && FRESH=1
N_AGENTS="${N_AGENTS:-5}"
RATE="${RATE:-20}"
RET_DAYS="${RET_DAYS:-7}"
SOAK_DAYS="${SOAK_DAYS:-30}"
SAMPLE_SECS="${SAMPLE_SECS:-3600}"
API="127.0.0.1:29448"
APORT="127.0.0.1:28448"
DATA="$WS/data"
ST="$WS/state"
SERVER="$ROOT/target/release/sentinel-server"
AGENT="$ROOT/target/release/sentinel-agent"
LOAD="$ROOT/scripts/soak-load.py"

log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$WS/soak.log"; }

start_server() {
  "$SERVER" run --config "$WS/server.toml" >>"$WS/server.log" 2>&1 &
  echo $! >"$ST/server.pid"
  for _ in $(seq 1 40); do
    grep -q "rules loaded" "$WS/server.log" && return 0
    sleep 0.5
  done
  log "WARN: server did not log 'rules loaded' in 20s"
}

start_agent() {  # $1 = index
  "$AGENT" run --config "$WS/agent-$1.toml" >>"$WS/agent-$1.out" 2>&1 &
  echo $! >"$ST/agent-$1.pid"
}

start_load() {
  python3 "$LOAD" --port "${APORT#*:}" --ca "$DATA/pki/ca-cert.pem" \
    --cert "$ST/load-client-cert.pem" --key "$ST/load-client-key.pem" \
    --agent-id "$(grep '^agent_id' "$WS/agent-$((N_AGENTS+1)).toml" | cut -d'"' -f2)" \
    --rate "$RATE" --counter "$ST/load-counter.json" \
    >>"$WS/load.out" 2>&1 &
  echo $! >"$ST/load.pid"
}

alive() { kill -0 "$1" 2>/dev/null; }

# ---------------------------------------------------------------- fresh setup
if [ ! -d "$WS" ] || [ "$FRESH" = 1 ]; then
  [ "$FRESH" = 1 ] && rm -rf "$WS"
  mkdir -p "$WS" "$ST"
  [ -x "$SERVER" ] && [ -x "$AGENT" ] || { echo "FAIL: release build missing"; exit 1; }

  cat >"$WS/server.toml" <<EOF
data_dir = "$DATA"
agent_listen = "$APORT"
api_listen = "$API"
server_names = ["localhost"]

[retention]
enabled = true
days = $RET_DAYS
sweep_interval_secs = 3600
checkpoint_interval_secs = 300
vacuum_pages = 65536
EOF

  start_server
  SPID="$(cat "$ST/server.pid")"
  alive "$SPID" || { echo "FAIL: server died:"; tail -5 "$WS/server.log"; exit 1; }
  log "=== soak start: server pid $SPID, $N_AGENTS agents @ ${RATE}ev/s, retention days=$RET_DAYS ==="

  KEY="$("$SERVER" new-key --config "$WS/server.toml" --uses "$((N_AGENTS + 1))")"
  KEY="${KEY%%$'\n'*}"
  for i in $(seq 1 "$((N_AGENTS + 1))"); do
    "$AGENT" enroll --server "$API" --ca-cert "$DATA/pki/ca-cert.pem" \
      --enroll-key "$KEY" --config "$WS/agent-$i.toml" >/dev/null 2>&1 \
      || log "WARN: enroll $i failed"
  done
  # Quiet the agents down to the soak profile: fast heartbeats, no log tailing
  # or FIM watching (the load generator supplies the event volume).
  for i in $(seq 1 "$((N_AGENTS + 1))"); do
    sed -i 's/^heartbeat_secs = .*/heartbeat_secs = 10/;
            s/^log_files = .*/log_files = []/;
            s/^fim_dirs = .*/fim_dirs = []/' "$WS/agent-$i.toml"
  done

  # Load agent identity -> stable names for the stats/watchdog.
  cp "$(grep '^client_cert_path' "$WS/agent-$((N_AGENTS+1)).toml" | sed 's/.*= *"\(.*\)"/\1/')" "$ST/load-client-cert.pem"
  cp "$(grep '^client_key_path' "$WS/agent-$((N_AGENTS+1)).toml" | sed 's/.*= *"\(.*\)"/\1/')" "$ST/load-client-key.pem"
  chmod 600 "$ST/load-client-key.pem"

  for i in $(seq 1 "$N_AGENTS"); do start_agent "$i"; done
  sleep 3
  start_load
  date +%s >"$ST/started.epoch"
  echo "ts,uptime_h,server_rss_kb,db_bytes,wal_bytes,events,alerts,anomalies,malware,ar_log,sca,load_sent,restarts" >"$WS/stats.csv"
  log "enrolled $((N_AGENTS + 1)) agents, load agent up"
fi

SPID="$(cat "$ST/server.pid")"
STARTED="$(cat "$ST/started.epoch")"
RESTARTS=0
SAPID=""
[ -f "$ST/restarts" ] && RESTARTS="$(cat "$ST/restarts")"

# ------------------------------------------------------------------ watchdog
# A server restart recycles agents + load too (clean slate: the load agent
# re-enrolls its connection state via HELLO; agents reconnect on their own but
# restarting avoids half-open connection churn).
watchdog() {
  if ! alive "$(cat "$ST/server.pid")"; then
    log "server down — restarting (recycling agents + load)"
    start_server
    SPID="$(cat "$ST/server.pid")"
    for i in $(seq 1 "$N_AGENTS"); do start_agent "$i"; done
    start_load
    RESTARTS=$((RESTARTS + 1)); echo "$RESTARTS" >"$ST/restarts"
    sleep 10
  else
    for i in $(seq 1 "$N_AGENTS"); do
      alive "$(cat "$ST/agent-$i.pid")" || { log "agent $i down — restart"; start_agent "$i"; }
    done
    alive "$(cat "$ST/load.pid")" || { log "load agent down — restart"; start_load; }
  fi
}

# Resume path: catch components left down by a previous session immediately
# instead of waiting for the first sample tick.
watchdog

# ------------------------------------------------------------------ shutdown
stop_components() {
  kill -INT "$(cat "$ST/server.pid")" 2>/dev/null
  kill "$(cat "$ST/load.pid")" 2>/dev/null
  for i in $(seq 1 "$N_AGENTS"); do kill "$(cat "$ST/agent-$i.pid")" 2>/dev/null; done
  sleep 3
}

final_report() {  # $1 = reason
  {
    echo "SOAK FINAL REPORT — $(date -u +%FT%TZ)"
    echo "reason: $1 | planned_days: $SOAK_DAYS | restarts: $RESTARTS | retention_days: $RET_DAYS"
    echo "db_bytes: $(stat -c%s "$DATA/sentinel.db" 2>/dev/null) | wal_bytes: $(stat -c%s "$DATA/sentinel.db-wal" 2>/dev/null || echo 0)"
    echo "--- last 24 stats rows ---"
    tail -24 "$WS/stats.csv"
    echo "--- peak server RSS (kB) ---"
    tail -n +2 "$WS/stats.csv" | cut -d, -f3 | sort -n | tail -1
    echo "--- max WAL bytes ---"
    tail -n +2 "$WS/stats.csv" | cut -d, -f5 | sort -n | tail -1
  } >"$WS/FINAL-REPORT.txt"
  log "final report -> $WS/FINAL-REPORT.txt"
  cat "$WS/FINAL-REPORT.txt"
}

# SIGTERM/SIGINT on the script itself: clean stop + report. The main loop
# sleeps via `wait` so the trap fires immediately (a plain `sleep N` would
# only be interrupted once it ended).
shutdown() {
  log "=== shutdown signal — stopping ==="
  kill "$SAPID" 2>/dev/null || true   # orphaned sleep from the interrupted wait
  stop_components
  final_report "manual stop (signal)"
  exit 0
}
trap shutdown TERM INT

# ------------------------------------------------------------------ main loop
while :; do
  sleep "$SAMPLE_SECS" &
  SAPID=$!
  wait "$SAPID" || true
  NOW="$(date +%s)"

  watchdog

  # --- stats row ---
  ROW="$(python3 - "$WS" "$SPID" "$DATA" "$ST" "$RESTARTS" "$STARTED" <<'PYEOF'
import json, os, sqlite3, sys, time
ws, spid, data, st, restarts, started = sys.argv[1:7]
rss = 0
try:
    for l in open(f"/proc/{spid}/status"):
        if l.startswith("VmRSS"):
            rss = int(l.split()[1]); break
except OSError:
    pass
db = wal = 0
if os.path.exists(f"{data}/sentinel.db"):
    db = os.path.getsize(f"{data}/sentinel.db")
    if os.path.exists(f"{data}/sentinel.db-wal"):
        wal = os.path.getsize(f"{data}/sentinel.db-wal")
counts = {}
try:
    con = sqlite3.connect(f"file:{data}/sentinel.db?mode=ro", uri=True, timeout=10)
    for t in ("events", "alerts", "anomaly_state", "malware_scans",
              "active_response_log", "sca_results"):
        counts[t] = con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    con.close()
except sqlite3.Error:
    pass
sent = "?"
try:
    sent = json.load(open(f"{st}/load-counter.json"))["sent"]
except (OSError, ValueError, KeyError):
    pass
uptime_h = (time.time() - float(started)) / 3600
print(f"{time.strftime('%F %T')},{uptime_h:.1f},{rss},{db},{wal},"
      f"{counts.get('events',0)},{counts.get('alerts',0)},{counts.get('anomaly_state',0)},"
      f"{counts.get('malware_scans',0)},{counts.get('active_response_log',0)},"
      f"{counts.get('sca_results',0)},{sent},{restarts}")
PYEOF
)"
  echo "$ROW" >>"$WS/stats.csv"

  # --- deadline ---
  ELAPSED=$((NOW - STARTED))
  if awk "BEGIN{exit !($ELAPSED >= $SOAK_DAYS * 86400)}"; then
    log "=== soak deadline reached ($SOAK_DAYS days) — shutting down ==="
    stop_components
    final_report "deadline ($SOAK_DAYS days)"
    exit 0
  fi
done
