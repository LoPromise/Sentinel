#!/bin/sh
# sentinel-agent RPM %post — $1: 1 = install, 2 = upgrade.
# Config + identity are created by `sentinel-agent enroll`, not here.
set -e

if ! getent group sentinel >/dev/null 2>&1; then
    groupadd --system sentinel
fi
if ! getent passwd sentinel >/dev/null 2>&1; then
    useradd --system --gid sentinel --no-create-home \
        --home-dir /var/lib/sentinel --shell /sbin/nologin sentinel
fi

mkdir -p /var/lib/sentinel
chown sentinel:sentinel /var/lib/sentinel
chmod 750 /var/lib/sentinel

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable sentinel-agent.service >/dev/null 2>&1 || true
fi

exit 0