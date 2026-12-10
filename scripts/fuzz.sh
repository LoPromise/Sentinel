#!/usr/bin/env bash
# M6 fuzz gate: short libFuzzer (ASan) sessions over the rule/decoder TOML
# parser, the decode+evaluate pipeline, and the dpkg version comparator.
#
# Usage: bash scripts/fuzz.sh          (30s per target)
#        FUZZ_SECS=120 bash scripts/fuzz.sh
#
# Pass = every target survives its session with no crash artifact.
set -euo pipefail
cd "$(dirname "$0")/.."

SECS="${FUZZ_SECS:-30}"
FAIL=0
chk() { # chk <name> <got> <want>
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2' want '$3'"; FAIL=1; fi
}

export PATH="$HOME/.cargo/bin:$PATH"
command -v cargo-fuzz >/dev/null || { echo "cargo-fuzz missing (cargo install cargo-fuzz)"; exit 1; }
cd fuzz

for t in rules_toml evaluate dpkgver; do
  echo "=== fuzz $t (${SECS}s) ==="
  rm -rf "artifacts/$t"
  if cargo +nightly fuzz run "$t" -- -max_total_time="$SECS" -timeout=10 >"/tmp/sentinel-fuzz-$t.log" 2>&1; then
    chk "$t exit0" 0 0
  else
    chk "$t exit0" 1 0
    tail -25 "/tmp/sentinel-fuzz-$t.log" || true
  fi
  if [ -d "artifacts/$t" ] && [ -n "$(ls -A "artifacts/$t" 2>/dev/null)" ]; then
    chk "$t no-crash-artifact" present absent
    ls -la "artifacts/$t"
  else
    chk "$t no-crash-artifact" absent absent
  fi
done

if [ "$FAIL" -eq 0 ]; then
  echo "FUZZ PASS: 3 targets, ${SECS}s each, no crashes"
else
  echo "FUZZ FAIL"
  exit 1
fi