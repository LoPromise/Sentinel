# Operations

## Deploy recipe (proven)

The fleet runs musl static binaries, rotated in place with a health check:

    # 1. build (zig as the musl linker/cross toolchain)
    PATH=$HOME/.local/opt/zig:$PATH cargo zigbuild --release --workspace \
      --target x86_64-unknown-linux-musl \
      --features sentinel-server/hardened-memory,sentinel-agent/hardened-memory

    # 2. upload + verify
    scp target/x86_64-unknown-linux-musl/release/sentinel-server \
      root@<server>:/opt/sentinel/bin/sentinel-server.new
    md5sum   # both ends must match

    # 3. rotate + restart + health
    ssh root@<server> 'b=/opt/sentinel/bin/sentinel-server;
      mv $b $b.prev2; mv $b.new $b;
      systemctl restart sentinel-server; sleep 2;
      systemctl is-active sentinel-server;
      curl -sk https://127.0.0.1:9443/api/v1/health'

`.prev`/`.prev2` are kept for rollback. The unit is
`sentinel-server.service` (`ExecStart=/opt/sentinel/bin/sentinel-server
run --config server.toml`); agents run as `sentinel-agent.service`.

## Backup & restore (DR)

    sentinel-server backup /var/backups/sentinel-$(date +%F).zip --data-dir /opt/sentinel/data

One zip with everything a restore needs:

    manifest.json   created timestamp, version, agent count, db size
    sentinel.db     VACUUM INTO snapshot — consistent while the server runs
    pki/            CA cert+key and server cert+key
    server.toml     the config the backup was taken with, when known

The PKI rides along because the DB alone isn't enough: agent certs chain to
the server CA, so restoring the DB on a fresh host without the CA orphans
every agent cert and the fleet re-enrolls by hand. Bundle both and the
agents reconnect as-is. The destination must not exist; safe against the
running server.

### Restore

    sentinel-server restore /var/backups/sentinel-2026-12-21.zip --data-dir /opt/sentinel/data

Writes `sentinel.db` + `pki/` into the data dir (keys 0600) and the
bundle's `server.toml` when the target has none. Refuses to overwrite an
existing DB or PKI unless `--force`; stale `-wal`/`-shm` sidecars are
removed. Then start the server — the agents reconnect with their existing
identities, no re-enrollment:

    systemctl start sentinel-server

Rehearse the whole cycle (enroll → backup → restore into a fresh instance
→ same agent reconnects without re-enrolling) with
`scripts/backup-restore-test.sh`. A bundle without `pki/` (a legacy
DB-only snapshot) restores with a loud warning instead: the agents would
need re-enrolling.

## Retention

Hourly sweep deletes rows older than `[retention] days` (default 30;
per-table overrides via `tables`), WAL checkpoints every 5 min, incremental
vacuum keeps the file bounded. Soak-tested: 68.6 h @ 20 ev/s, 4.2M
events, RSS flat 38–54 MB, WAL ≤ 4.7 MiB.

## Upgrading rules/policies

Rules and decoders live in `<data-dir>/rules/` (copied from the binary on
first run, never overwritten). Edit the local copy, then:

    sentinel-server check-rules --rules-dir <data-dir>/rules
    systemctl restart sentinel-server

No hot reload (by design — a bad rule set must not wedge a running
server; startup validation refuses bad rules instead).

## Cert lifecycle & revocation

Agent certs are issued with an explicit 365-day lease. The agent checks
its cert's age on every connect and, once it passes 30 days
(`renew_after_days` in agent.toml), requests a fresh cert over the live
mTLS session: the server issues a new ML-DSA-87 keypair + cert, the agent
writes both atomically and reconnects. No enrollment key is consumed and
the agent needs no inbound access.

An agent offline past the lease is refused at the TLS handshake (rustls
validity check) and must re-enroll.

Revocation lives in the `revoked_certs` table and is checked on every
Hello (and every cert renewal):

- `DELETE /api/v1/agents/{id}` — delete the agent and revoke its cert.
- `sentinel-server revoke-agent --agent-id <ID> --reason <WHY>` — revoke
  without deleting data (compromise response).

A fresh enrollment of the same agent id lifts the revocation. Two caveats:
revocation takes effect on the agent's *next* connect — a currently
connected session is not kicked — and `sentinel-agent enroll` proposes a
fresh agent id (the old revocation entry is then harmless residue).

## Feed management

- Automatic: `[feeds] refresh_hours = 12`.
- Manual: UI button or `sentinel-server refresh-feeds`.
- Historical CVSS scores: `sentinel-server backfill-nvd` (once; years are
  recorded in `feed_meta`).
- Old snapshot buckets: `sentinel-server backfill-vuln-stats`.
- Fresh install shows a 503 on the vuln endpoints until the first
  ingestion — the UI catches it.

## Auth setup

    printf '%s' "$PASSWORD" | sentinel-server hash-password
    # paste the $argon2id$… into server.toml [auth]

`admin_password_hash` alone ⇒ admin-only logins; both hashes ⇒ admin +
viewer. No hashes ⇒ open API (first-run/localhost mode).

## Resource profile

- Server idle ~28 MB RSS; ~2 MB per connected agent.
- `MALLOC_ARENA_MAX=4` in the systemd unit caps churn creep.
- Agent port + API on separate ports so a UI restart doesn't drop agent
  sessions (and vice versa).

## Observability

- `GET /api/v1/health` — liveness probe.
- Heartbeats carry agent RSS (fleet observability).
- `feed_meta` — last refresh timestamps + row counts per feed.
- AR request log + patch run history are queryable via the API.