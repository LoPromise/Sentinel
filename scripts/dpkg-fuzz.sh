#!/usr/bin/env bash
# Differential fuzz: our dpkgver comparator vs real `dpkg --compare-versions`
# on the Debian test target (default root@192.168.117.13).
#
# Generates random + curated version pairs, gets dpkg's verdict from the
# target, computes ours locally, reports mismatches. Pairs dpkg rejects
# (verdict "err") are counted and skipped. Exit 1 on any mismatch.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-root@192.168.117.13}"
N="${N:-4000}"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "[1/4] building vercmp_cli..."
cargo build --release --example vercmp_cli -q --manifest-path "$HERE/Cargo.toml"
OURS="$HERE/target/release/examples/vercmp_cli"

echo "[2/4] generating $N random + curated pairs..."
python3 - "$N" > "$WORK/pairs.txt" <<'PYEOF'
import random, sys
random.seed(20261204)
n = int(sys.argv[1])

# curated edge cases first (some intentionally invalid — they exercise the
# oracle's err detection and must never be compared)
curated = [
    ("1.0","1.0"), ("",""), ("0","1"), ("1","01"), ("1.0","1.0-0"),
    ("1.0-0","1.0"), ("1:0","0:1"), ("0:1.0","1.0"), ("1:1.0","2.0"),
    ("1.0~","1.0"), ("1.0~rc1","1.0"), ("1.0~rc1","1.0~rc2"),
    ("1.0~~","1.0~"), ("1.0-1~bpo1","1.0-0"), ("1.0-0","1.0-1~bpo1"),
    ("2:1","1:2"), ("1:2","2:1"), ("10.0","9.0"), ("1.10","1.9"),
    ("1.02","1.1"), ("1.0:x","1.0"), ("::","0"), (":","0"),
    ("1.0-1-2","1.0-1-1"), ("a","A"), ("A","a"), ("~",""), ("~~","~"),
    ("3.1.2+dfsg1-1","3.1.2+dfsg1-1+deb13u1"),
    ("5.2.1-1","5.2.1-1+deb13u1"), ("1.30-1.1","1.30-1.1+deb12u1"),
    ("00001","1"), ("0:0:1","0:1"), ("1.0-","1.0"), ("1.0","1.0-"),
    ("-1","1"), ("1.0-1~","1.0-1"), ("1e5","100000"), ("1.0+","1.0"),
    ("1.0--1","1.0-1"), ("1:2:3","1:2.3"), ("a-","b"), ("1.0:","1.0"),
    ("99999999999999999999:1","1:9"), ("00:1.0","0:1.0"),
]

alph = "abcXYZ~.-+_"
digits = "0123456789"
def rnd_ver():
    kind = random.random()
    if kind < 0.25:
        # structured: epoch:upstream-revision
        ep = str(random.randint(0, 3)) if random.random() < 0.7 else ""
        up = "".join(random.choice(digits + alph) for _ in range(random.randint(1, 6)))
        rev = "".join(random.choice(digits + alph) for _ in range(random.randint(1, 4))) if random.random() < 0.8 else ""
        s = f"{ep}:{up}"
        if rev: s += f"-{rev}"
        return s
    if kind < 0.45:
        # numeric-heavy
        return ".".join(str(random.randint(0, 10**random.randint(1, 20))) for _ in range(random.randint(1, 4)))
    if kind < 0.6:
        # tilde-heavy
        base = "".join(random.choice(digits) for _ in range(random.randint(1, 3)))
        tilde = "".join(random.choice("~" + alph) for _ in range(random.randint(1, 4)))
        return f"{base}{tilde}"
    # pure random soup
    return "".join(random.choice(digits + alph) for _ in range(random.randint(0, 8)))

pairs = list(curated)
while len(pairs) < n:
    pairs.append((rnd_ver(), rnd_ver()))
for a, b in pairs:
    if "\t" in a or "\t" in b or "\n" in a or "\n" in b:
        continue
    print(f"{a}\t{b}")
PYEOF

echo "[3/4] asking dpkg on $TARGET for verdicts..."
scp -q "$HERE/scripts/dpkg-oracle.sh" "$TARGET:/tmp/sentinel-oracle.sh"
scp -q "$WORK/pairs.txt" "$TARGET:/tmp/sentinel-fuzz-pairs.txt"
ssh -o BatchMode=yes "$TARGET" 'bash /tmp/sentinel-oracle.sh < /tmp/sentinel-fuzz-pairs.txt' > "$WORK/theirs.txt"
ssh -o BatchMode=yes "$TARGET" 'rm -f /tmp/sentinel-oracle.sh /tmp/sentinel-fuzz-pairs.txt'

echo "[4/4] comparing..."
"$OURS" < "$WORK/pairs.txt" > "$WORK/ours.txt"
python3 - "$WORK/theirs.txt" "$WORK/ours.txt" <<'PYEOF'
import sys
theirs = [l.strip() for l in open(sys.argv[1]) if l.strip()]
ours = [l.rstrip("\n") for l in open(sys.argv[2]) if l.strip()]
if len(theirs) != len(ours):
    print(f"PAIR COUNT MISMATCH: theirs={len(theirs)} ours={len(ours)}")
    sys.exit(2)
bad = checked = rejected = 0
for t_line, o_line in zip(theirs, ours):
    parts = o_line.split("\t")
    if len(parts) != 3:
        print(f"BAD OURS LINE: {o_line!r}")
        sys.exit(2)
    a, b, rel = parts
    # dpkg rejects == we must reject ("err"/"inv" symmetry)
    if t_line == "err" or rel == "inv":
        if t_line == "err" and rel == "inv":
            rejected += 1
            continue
        bad += 1
        if bad <= 20:
            print(f"VALIDITY MISMATCH: {a!r} vs {b!r}: ours={rel} dpkg={t_line}")
        continue
    checked += 1
    if t_line != rel:
        bad += 1
        if bad <= 20:
            print(f"MISMATCH: {a!r} vs {b!r}: ours={rel} dpkg={t_line}")
print(f"checked={checked} rejected_both={rejected} mismatches={bad}")
sys.exit(1 if bad else 0)
PYEOF
echo "DPKG FUZZ PASS"