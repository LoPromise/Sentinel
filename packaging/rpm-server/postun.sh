#!/bin/sh
# sentinel-server RPM %postun — $1: 0 = erase.
# Keep /var/lib/sentinel (alert DB + PKI) and the config; an admin removes
# them deliberately on decommission.
set -e

if [ "$1" = "0" ] && [ -d /run/systemd/system ]; then
    systemctl disable --now sentinel-server.service >/dev/null 2>&1 || true
fi

exit 0