#!/usr/bin/env bash
# dpkg oracle: reads "A\tB" pairs from stdin (one pair per line), prints one
# verdict per line: eq | lt | gt | err (err = dpkg rejects the syntax).
# Runs ON the Debian test target. Uses `--` so versions starting with '-'
# are not mistaken for options. Fields are split manually on TAB so that
# empty version strings ("", ":1.0", "1.0-") survive intact.
TAB=$'\t'
while IFS= read -r line || [ -n "$line" ]; do
    [ -z "$line" ] && continue
    a="${line%%"$TAB"*}"
    b="${line#*"$TAB"}"
    if [ "$a" = "$line" ]; then
        echo "err"   # no TAB separator: malformed input line
        continue
    fi
    if dpkg --compare-versions -- "$a" eq "$b" >/dev/null 2>&1; then
        echo "eq"
    elif dpkg --compare-versions -- "$a" lt "$b" >/dev/null 2>&1; then
        echo "lt"
    elif dpkg --compare-versions -- "$a" gt "$b" >/dev/null 2>&1; then
        echo "gt"
    else
        echo "err"
    fi
done