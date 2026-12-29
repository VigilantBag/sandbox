#!/bin/sh
# clamd only: no internet (internal network). Signatures come from clamav_update via the shared
# clamav_db volume; clamd's SelfCheck (every 600 s) reloads them when they change.
set -u
mkdir -p /run/clamav && chown clamav:clamav /run/clamav 2>/dev/null || true
until [ -f /var/lib/clamav/main.cvd ] || [ -f /var/lib/clamav/main.cld ]; do
  echo "waiting for signatures from clamav_update"; sleep 10
done
exec clamd --foreground=true
