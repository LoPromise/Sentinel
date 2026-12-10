#!/bin/sh
# sentinel-server RPM %post — $1: 1 = install, 2 = upgrade.
set -e

if ! getent group sentinel >/dev/null 2>&1; then
    groupadd --system sentinel
fi
if ! getent passwd sentinel >/dev/null 2>&1; then
    useradd --system --gid sentinel --no-create-home \
        --home-dir /var/lib/sentinel --shell /sbin/nologin sentinel
fi

mkdir -p /var/lib/sentinel /etc/sentinel
chown sentinel:sentinel /var/lib/sentinel
chmod 750 /var/lib/sentinel

if [ ! -e /etc/sentinel/server.toml ]; then
    cp /etc/sentinel/server.toml.example /etc/sentinel/server.toml
fi
chown root:sentinel /etc/sentinel/server.toml
chmod 640 /etc/sentinel/server.toml

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    # enable only — a fresh server without [auth] runs in OPEN first-run
    # mode; starting it is a deliberate admin act.
    systemctl enable sentinel-server.service >/dev/null 2>&1 || true
fi

exit 0