#!/usr/bin/env bash
# M2 end-to-end test: vulnerability detection.
#   1. unit tests (incl. debsecan parser/matcher + dpkgver fuzz-validated cases)
#   2. refresh-feeds ingests a local debsecan curated feed (offline)
#   3. cves matches a dpkg status snapshot against the stored feed
#   4. optional: exact diff against debsecan's own output
#
# Usage: scripts/m2-test.sh [workdir]
#
# Env overrides:
#   DEBSECAN_FEED  debsecan release/1/<suite> feed, zlib or plain
#                  (default: ~/.hermes/cache/scratch/debsecan-trixie.z)
#   DPKG_STATUS    /var/lib/dpkg/status snapshot
#                  (default: ~/.hermes/cache/scratch/pve13-dpkg-status)
#   DEBSECAN_OUT   ground truth: one "<CVE> <binary-pkg>" pair per line, e.g.
#                  from `debsecan --format simple | sort` (optional)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WS="${1:-/tmp/sentinel-m2}"
SERVER="$ROOT/target/release/sentinel-server"

SCRATCH="${SCRATCH:-$HOME/.hermes/cache/scratch}"
FEED="${DEBSECAN_FEED:-$SCRATCH/debsecan-trixie.z}"
STATUS="${DPKG_STATUS:-$SCRATCH/pve13-dpkg-status}"
THEIRS="${DEBSECAN_OUT:-}"

[ -x "$SERVER" ] || { echo "build first: cargo build --release"; exit 1; }
[ -f "$FEED" ]   || { echo "missing feed: $FEED"; exit 1; }
[ -f "$STATUS" ] || { echo "missing dpkg status: $STATUS"; exit 1; }

rm -rf "$WS"
mkdir -p "$WS"

echo "== unit tests"
(cd "$ROOT" && cargo test --release -q) || { echo "FAIL: unit tests"; exit 1; }

echo "== refresh-feeds (offline debsecan ingestion)"
"$SERVER" refresh-feeds --data-dir "$WS" --debsecan-file "$FEED" --no-nvd

echo "== cves (match dpkg status against stored feed)"
OUT="$WS/cves.txt"
"$SERVER" cves --data-dir "$WS" --dpkg-status "$STATUS" >"$OUT"

FAIL=0
chk() { if [ "$2" = "$3" ]; then echo "  ok: $1 = $2"; else echo "  FAIL: $1 = $2 (want $3)"; FAIL=1; fi; }

HITS="$(awk 'NR>1 && $1 ~ /^(CVE|TEMP)-/' "$OUT" | wc -l)"
MALFORMED="$(grep -o 'malformed versions skipped: [0-9]*' "$OUT" | grep -o '[0-9]*$')"
CHECKED="$(grep -o 'packages checked: [0-9]*' "$OUT" | grep -o '[0-9]*$')"

[ "$HITS" -gt 0 ] && echo "  ok: $HITS CVE hits" || { echo "  FAIL: no CVE hits"; FAIL=1; }
[ "$CHECKED" -gt 0 ] && echo "  ok: $CHECKED packages checked" || { echo "  FAIL: nothing checked"; FAIL=1; }
chk "malformed versions skipped" "$MALFORMED" "0"

if [ -n "$THEIRS" ] && [ -f "$THEIRS" ]; then
  echo "== exact diff against debsecan ground truth"
  awk 'NR>1 && $1 ~ /^(CVE|TEMP)-/ {print $1, $3}' "$OUT" | sort > "$WS/ours.txt"
  awk 'NF>=2 {print $1, $2}' "$THEIRS" | sort > "$WS/theirs.txt"
  ONLY_US="$(comm -23 "$WS/ours.txt" "$WS/theirs.txt" | wc -l)"
  ONLY_THEM="$(comm -13 "$WS/ours.txt" "$WS/theirs.txt" | wc -l)"
  chk "pairs only in ours" "$ONLY_US" "0"
  chk "pairs only in debsecan" "$ONLY_THEM" "0"
  N_OURS="$(wc -l < "$WS/ours.txt")"
  chk "pair count" "$N_OURS" "$(wc -l < "$WS/theirs.txt")"
else
  echo "== no DEBSECAN_OUT ground truth given; skipping exact diff"
fi

echo
if [ "$FAIL" = 0 ]; then
  echo "M2 PASS: debsecan ingestion + dpkg-status matching ($HITS hits, $CHECKED packages)"
else
  echo "M2 FAIL (see above)"
  tail -5 "$OUT"
  exit 1
fi