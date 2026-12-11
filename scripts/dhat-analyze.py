#!/usr/bin/env python3
"""dhat-heap.json leak report.

dhat resolves backtraces to symbol strings at dump time, so no addr2line
needed: `pps[].eb`/`ebk` are bytes/blocks still live at termination (the
leak set), `fs` indexes into `ftbl` (frame strings, innermost first).
"""
import json
import sys

ws = sys.argv[1] if len(sys.argv) > 1 else "/tmp/sentinel-dhat"
with open(f"{ws}/dhat-heap.json") as f:
    d = json.load(f)

pps, ftbl = d["pps"], d["ftbl"]
tot_b = sum(p.get("tb", 0) for p in pps)
tot_k = sum(p.get("tbk", 0) for p in pps)
max_b = sum(p.get("mb") or 0 for p in pps)
live_b = sum(p.get("eb") or 0 for p in pps)
live_k = sum(p.get("ebk") or 0 for p in pps)

print(f"mode={d['mode']}  cmd={d['cmd']}")
print(f"total allocated: {tot_b / 2**20:>10.1f} MiB in {tot_k:>9,} blocks ({len(pps)} sites)")
print(f"peak:            {max_b / 2**20:>10.1f} MiB")
print(f"live at exit:    {live_b / 2**20:>10.1f} MiB in {live_k:>9,} blocks")
print()

live = sorted((p for p in pps if (p.get("eb") or 0) > 0), key=lambda p: -p["eb"])
print(f"{'live MiB':>9} {'blocks':>8} {'total MiB':>10}  allocation site (innermost frame)")
for p in live[:25]:
    frames = [ftbl[i] for i in p["fs"] if i < len(ftbl)]
    top = frames[0].splitlines()[0] if frames else "?"
    at = ""
    if len(frames) > 1:
        at = frames[1].strip().removeprefix("at ")
    print(f"{p['eb'] / 2**20:>9.2f} {p['ebk']:>8} {p['tb'] / 2**20:>10.2f}  {top}")
    if at:
        print(f"{'':>29}  {at}")
if len(live) > 25:
    rest = sum(p["eb"] for p in live[25:])
    print(f"... {len(live) - 25} more sites, {rest / 2**20:.2f} MiB live")