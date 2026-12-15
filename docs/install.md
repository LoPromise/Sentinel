# Installing Sentinel

Sentinel ships as two packages (Debian `.deb` and RPM `.rpm`):

| package          | role                                       | typical host        |
|------------------|--------------------------------------------|---------------------|
| `sentinel-server`| agent mTLS port + HTTPS API + web UI       | the server (1x)     |
| `sentinel-agent` | endpoint collector                         | every monitored host|

Both packages are built from the same repo; the server holds the alert
database, PKI, rules and policies, the agent only ever talks to the server.

## Build the packages

```sh
# from crates/server and crates/agent respectively:
cargo deb --profile release     # .deb
cargo generate-rpm              # .rpm (release profile by default)
```

Artifacts: `.deb` in the repo-root `target/debian/`, `.rpm` in
`crates/<crate>/target/generate-rpm/`.

## Server

```sh
sudo dpkg -i sentinel-server_0.1.0_amd64.deb     # or: rpm -i / dnf install .
```

The post-install step:

- creates the system user/group `sentinel` (nologin, no home),
- creates `/var/lib/sentinel` (data: SQLite DB, PKI, rules, policies),
- copies `/etc/sentinel/server.toml.example` to
  `/etc/sentinel/server.toml` (first run only — upgrades never clobber it),
- **enables but does not start** `sentinel-server.service`.

> **First-run warning:** a fresh server has no `[auth]` hashes configured
> and runs in OPEN mode — anyone who can reach `:9443` can administer it.
> Configure auth before starting on anything but a trusted LAN:
>
> ```sh
> printf '%s' '<admin password>' | sentinel-server hash-password
> ```
>
> put the printed `$argon2id$...` strings into `/etc/sentinel/server.toml`
> under `[auth]` (admin + optional read-only viewer), then:

```sh
sudo systemctl start sentinel-server
```

On first start the server generates its PKI (CA + server + agent CA),
installs default rules/policies into `/var/lib/sentinel/`, and listens on:

- `:8443` — agent mTLS port (`agent_listen`)
- `:9443` — HTTPS API + web UI (`api_listen`)

Open these in the firewall **toward the server only**:

```sh
sudo ufw allow from 192.168.0.0/24 to any port 8443 proto tcp
sudo ufw allow from 192.168.0.0/24 to any port 9443 proto tcp
```

### Enrollment keys

```sh
sudo -u sentinel sentinel-server new-key --uses 5    # one key, 5 agents
```

Keys are single-purpose and counted; `--uses 0` = unlimited. The CA cert
agents need is at `/var/lib/sentinel/pki/ca-cert.pem` — copy it to each
agent host before enrolling.

## Agent (per monitored host)

```sh
sudo dpkg -i sentinel-agent_0.1.0_amd64.deb
sudo sentinel-agent enroll \
  --server sentinel.example.internal:9443 \
  --ca-cert /path/to/ca-cert.pem \
  --enroll-key <KEY> \
  --config /var/lib/sentinel/agent.toml
sudo chown -R sentinel:sentinel /var/lib/sentinel
sudo systemctl start sentinel-agent
```

Enrollment writes the identity (CA + client cert/key) into
`/var/lib/sentinel/identity/` and generates `agent.toml`. Edit that file to
turn on collection (log tails, FIM dirs, rescan cadences — see the
comments in the file), then `systemctl restart sentinel-agent`.

**Active response is OFF by default** (`allow_active_response = false`).
Enabling it is a deliberate admin act; even when on, only allowlisted
commands can ever run, capped by `ar_max_per_hour`.

## Operations

```sh
systemctl status sentinel-server        # / sentinel-agent
journalctl -u sentinel-server -f
sentinel-server check-rules             # validate rules/decoders before restart
sentinel-server refresh-feeds           # distro CVE feeds (debsecan + NVD);
                                        # feed failure keeps last-good rows, exits 1
```

Rule/decoder edits in `/var/lib/sentinel/rules/` take effect on restart
(there is no hot reload); `check-rules` validates first.

## Upgrades / removal

- Upgrades replace binaries only; `/etc/sentinel/server.toml` and
  `/var/lib/sentinel` are preserved.
- `purge` removes the config but **keeps** `/var/lib/sentinel` (alert DB +
  PKI) and the `sentinel` user — deleting security history should be a
  deliberate act: `rm -rf /var/lib/sentinel`.

## From source

```sh
cargo build --release    # target/release/sentinel-server, sentinel-agent
```

The server self-contains everything else (embedded web UI via rust-embed,
default rules/policies, YARA rules) — no external web server, no separate
asset directories required.