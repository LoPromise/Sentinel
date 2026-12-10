#!/usr/bin/env bash
# package-test.sh — M5-4 packaging gate.
#
# Builds the .deb packages, then verifies their contents WITHOUT installing:
#   - file list (usr/bin binary, systemd unit, example config, README)
#   - the shipped binary actually runs (--help exits 0)
#   - systemd units pass `systemd-analyze verify` (warnings tolerated)
#   - example configs parse as TOML
#   - maintainer scripts (control.tar) pass `sh -n`
# .rpm files are built and existence-checked; payload extraction needs rpm
# tooling which is not assumed on the test host.
#
# Usage: scripts/package-test.sh               (builds release artifacts)
#        SKIP_BUILD=1 scripts/package-test.sh  (reuse existing artifacts)
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
REPO="$PWD"

FAIL=0
chk() { # chk <name> <got> <want>
    if [ "$2" = "$3" ]; then
        echo "ok   - $1"
    else
        echo "FAIL - $1: got '$2', want '$3'"
        FAIL=1
    fi
}

if [ "${SKIP_BUILD:-0}" != "1" ]; then
    echo "== building release binaries + packages =="
    (cd crates/server && cargo deb --profile release >/dev/null)
    (cd crates/agent && cargo deb --profile release >/dev/null)
    (cd crates/server && cargo generate-rpm >/dev/null)
    (cd crates/agent && cargo generate-rpm >/dev/null)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

find_deb() { find "$REPO/target" -name "$1" -type f | head -1; }

verify_deb() { # verify_deb <pkg-prefix> <binary> <unit> [example-config-path-in-pkg]
    local prefix="$1" bin="$2" unit="$3" conf="${4:-}"
    local deb root
    deb="$(find_deb "${prefix}_*.deb")"
    if [ -z "$deb" ]; then
        echo "FAIL - ${prefix}: no .deb found under target/"
        FAIL=1
        return
    fi
    echo "== verifying $deb =="
    root="$WORK/$prefix"
    mkdir -p "$root"
    (cd "$root" && ar x "$deb")

    local data ctrl
    data="$(ls "$root"/data.tar.* 2>/dev/null | head -1)"
    ctrl="$(ls "$root"/control.tar.* 2>/dev/null | head -1)"
    if [ -z "$data" ] || [ -z "$ctrl" ]; then
        echo "FAIL - $prefix: missing data/control member (data='$data' ctrl='$ctrl')"
        FAIL=1
        return
    fi
    bsdtar -xf "$data" -C "$root"
    bsdtar -xf "$ctrl" -C "$root"

    # binary present + executable + runs
    chk "$prefix: binary installed" "$(test -x "$root/usr/bin/$bin" && echo yes)" "yes"
    chk "$prefix: binary runs" "$("$root/usr/bin/$bin" --help >/dev/null 2>&1 && echo yes)" "yes"
    # unit present + mode
    chk "$prefix: unit installed" "$(test -f "$root/usr/lib/systemd/system/$unit" && echo yes)" "yes"
    chk "$prefix: unit mode 644" "$(stat -c %a "$root/usr/lib/systemd/system/$unit")" "644"
    # unit syntax (warnings ok, errors not)
    local vout
    vout="$(systemd-analyze verify "$root/usr/lib/systemd/system/$unit" 2>&1 || true)"
    if echo "$vout" | grep -qi "error\|Failed to load"; then
        echo "FAIL - $prefix: unit verify errors:"
        echo "$vout"
        FAIL=1
    else
        echo "ok   - $prefix: unit verify (no errors)"
    fi
    # example config (server package only)
    if [ -n "$conf" ]; then
        chk "$prefix: example config installed" "$(test -f "$root$conf" && echo yes)" "yes"
        chk "$prefix: example config parses" \
            "$(python3 -c "import tomllib; tomllib.load(open('$root$conf','rb'))" 2>/dev/null && echo yes)" "yes"
    fi
    # maintainer scripts
    for s in postinst postrm; do
        if [ -f "$root/$s" ]; then
            chk "$prefix: $s present" "yes" "yes"
            chk "$prefix: $s syntax" "$(sh -n "$root/$s" && echo yes)" "yes"
        fi
    done
}

verify_deb "sentinel-server" "sentinel-server" "sentinel-server.service" "/etc/sentinel/server.toml.example"
verify_deb "sentinel-agent" "sentinel-agent" "sentinel-agent.service"

# RPMs: build + existence check only (no rpm tooling assumed).
# cargo-generate-rpm writes to <crate>/target/generate-rpm/.
echo "== rpm artifacts =="
for p in sentinel-server sentinel-agent; do
    rpm="$(find "$REPO" -path "*/target/generate-rpm/*" -name "${p}-*.rpm" -type f | head -1)"
    chk "$p: .rpm built" "$(test -n "$rpm" && echo yes)" "yes"
done

if [ "$FAIL" = "0" ]; then
    echo "PACKAGE PASS: .deb contents, units, configs, scripts + .rpm artifacts"
else
    echo "PACKAGE FAIL"
    exit 1
fi