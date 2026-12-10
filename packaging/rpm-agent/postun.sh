#!/bin/sh
# sentinel-agent RPM %postun — $1: 0 = erase.
# Keep /var/lib/sentinel (identity + audit log); an admin removes it on
# decommission.
set -e

if [ "$1" = "0" ] && [ -d /run/systemd/system ]; then
    systemctl disable --now sentinel-agent.service >/dev/null 2>&1 || true
fi

exit 0