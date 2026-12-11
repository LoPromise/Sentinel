#!/usr/bin/env python3
"""Steady mTLS NDJSON event load generator for the Sentinel 30-day soak (#8).

Enrolled as a normal agent (real client cert), speaks the agent-port wire
protocol by hand and streams `kind: "log"` events through the full server
path: decoder -> rule engine (occasional sshd-failure lines trip rules ->
alerts), anomaly engine, events table + FTS. Reconnects forever; the soak
watchdog only restarts it if the process itself dies.

Usage:
  soak-load.py --port P --ca CA --cert C --key K --agent-id ID \
      --rate 20 --counter /path/load-counter.json
"""
import argparse
import json
import os
import random
import socket
import ssl
import time

HOSTNAMES = ["soak-node-01", "soak-node-02", "soak-node-03"]
# Plain syslog noise (no rule match) — the bulk of the stream.
PLAIN = [
    "CRON[{pid}]: (root) CMD (run-parts /etc/cron.hourly)",
    "systemd[1]: Started Session {n} of user u{u}.",
    "kernel: TCP: request_sock_TCP: Possible SYN flooding on port 443",
    "sudo:  u{u} : {n} TTY=pts/{t} ; PWD=/home/u{u} ; COMMAND=/usr/bin/uptime",
    "NetworkManager[{pid}]: dhcp4 state change on enp3s0: timeout < done",
    "audit[1234]: audit_type=DAEMON_START audit_type=start reason=init",
]
# ~2% trip sshd auth-failure rules -> alert material.
AUTH = [
    "sshd[{pid}]: Failed password for invalid user admin from 10.13.37.{o} port {p} ssh2",
    "sshd[{pid}]: Connection closed by authenticating user root 10.13.37.{o} port {p} [preauth]",
]


def make_line(rnd: random.Random) -> str:
    ts = time.strftime("%b %d %H:%M:%S")
    host = rnd.choice(HOSTNAMES)
    pid = rnd.randint(300, 65000)
    if rnd.random() < 0.02:
        tpl = rnd.choice(AUTH)
    else:
        tpl = rnd.choice(PLAIN)
    line = tpl.format(pid=pid, n=rnd.randint(1, 999), u=rnd.randint(100, 999),
                      t=rnd.randint(0, 9), o=rnd.randint(2, 254), p=rnd.randint(1024, 65000))
    return f"{ts} {host} {line}"


def connect(ctx, host, port):
    sock = ctx.wrap_socket(socket.create_connection((host, port), timeout=15),
                           server_hostname=host)
    sock.settimeout(None)
    wf = sock.makefile("wb")
    rbuf = b""

    def read_frame(timeout):
        nonlocal rbuf
        end = time.monotonic() + timeout
        while True:
            nl = rbuf.find(b"\n")
            if nl >= 0:
                line, rbuf = rbuf[:nl], rbuf[nl + 1:]
                return json.loads(line)
            left = end - time.monotonic()
            if left <= 0:
                return None
            st, _, _ = __import__("select").select([sock], [], [], left)
            if st:
                chunk = sock.recv(65536)
                if not chunk:
                    raise OSError("eof")
                rbuf += chunk
            # timeout -> keep looping (server may push frames anytime)

    return sock, wf, read_frame


def send(wf, obj):
    wf.write((json.dumps(obj, separators=(",", ":")) + "\n").encode())
    wf.flush()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--agent-id", required=True)
    ap.add_argument("--rate", type=int, default=20)
    ap.add_argument("--counter", default="load-counter.json")
    args = ap.parse_args()

    rnd = random.Random()
    ctx = ssl.create_default_context(cafile=args.ca)
    ctx.load_cert_chain(args.cert, args.key)

    sent = batches = restarts = 0
    last_hb = last_count = time.monotonic()
    while True:
        try:
            sock, wf, read_frame = connect(ctx, args.host, args.port)
            send(wf, {"type": "hello", "agent_id": args.agent_id,
                      "hostname": HOSTNAMES[0], "version": 1})
            # Wait for hello_ack (skip any other frame; SCA commands may follow).
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                msg = read_frame(5)
                if msg is None:
                    break
                if msg.get("type") == "hello_ack":
                    break
            print(f"{time.strftime('%F %T')} load agent connected "
                  f"(rate={args.rate}/s, restarts={restarts})", flush=True)

            while True:
                now = time.monotonic()
                # --- batch of events every second ---
                events = []
                ts_ms = int(time.time() * 1000)
                for _ in range(args.rate):
                    ev = {"agent_id": args.agent_id, "kind": "log",
                          "ts_ms": ts_ms, "payload": {"line": make_line(rnd)}}
                    if rnd.random() < 0.0005:  # rare FIM event for table variety
                        ev["kind"] = "fim"
                        ev["payload"] = {"path": f"/etc/soak/f{rnd.randint(1, 99)}.conf",
                                         "change": rnd.choice(["modified", "added"])}
                    events.append(ev)
                send(wf, {"type": "batch", "events": events})
                sent += len(events)
                batches += 1

                if now - last_hb >= 30:
                    last_hb = now
                    send(wf, {"type": "heartbeat", "agent_id": args.agent_id,
                              "ts_ms": ts_ms, "rss_kb": 12000})
                if now - last_count >= 60:
                    last_count = now
                    tmp = args.counter + ".tmp"
                    with open(tmp, "w") as f:
                        json.dump({"sent": sent, "batches": batches,
                                  "restarts": restarts,
                                  "ts": time.strftime("%F %T")}, f)
                    os.replace(tmp, args.counter)
                time.sleep(max(0.0, 1.0 - (time.monotonic() - now)))
        except (OSError, ValueError) as e:
            restarts += 1
            print(f"{time.strftime('%F %T')} load agent reconnect "
                  f"#{restarts}: {e}", flush=True)
            try:
                sock.close()
            except Exception:
                pass
            time.sleep(5)


if __name__ == "__main__":
    main()
