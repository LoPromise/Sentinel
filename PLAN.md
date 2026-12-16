
## Deployment — BlackNas .13 (2026-12-16, commit 6cf9bce)
Real deployment + soak on the PVE node (14 GiB RAM, x86_64):
- **Server**: static musl binary -> `/opt/sentinel/bin/sentinel-server`, systemd
  unit, `/opt/sentinel/server.toml` (data `/opt/sentinel/data`, 8443/9443,
  auth + 30d retention). GUI: https://192.168.117.13:9443
- **Deploy agent**: `sentinel-agent` unit, agent 5e4f0506 — whole-journal
  journald + FIM `/etc` (hourly full, watcher on). 824-file baseline.
- **Soak**: `/root/sentinel-soak-run/soak.sh` -> workdir `/root/sentinel-soak`
  (5 agents @ 20ev/s, retention 7d, soak server 127.0.0.1:28448/29448).
- **Pitfall (cost an hour)**: soak.sh's fresh setup only runs when the workdir
  does NOT exist. Pre-creating the workdir (to push scripts into it) skips
  server.toml + keys + enrollment entirely. Scripts live in their own dir;
  the workdir must be script-created.
- **First real-world bugs (pmxcfs/FUSE-specific, fixed in 6cf9bce)**:
  1. pmxcfs stats size 0 for files with content -> declared!=received on
     every /etc/pve file (pvestatd's lrm_status.tmp, 83 bytes, every ~5s).
     Fix: declare the actually-read size (short first read = exact total).
  2. Watcher queued pmxcfs lock *directories* -> EISDIR on upload.
     Fix: `metadata().is_file()` guard.
