#!/bin/sh
# Signature updates without a persistent install ID: ClamAV's official CDN requires its own
# User-Agent, which carries a random UUID stored in freshclam.dat. Deleting that file before
# each run gives every update a fresh UUID, so updates cannot be linked to one install.
set -u
INTERVAL="${FRESHCLAM_INTERVAL_S:-7200}"
while true; do
  rm -f /var/lib/clamav/freshclam.dat
  freshclam --foreground --stdout --checks=0 > /tmp/freshclam.out 2>&1
  rc=$?
  grep -vE '^\s*$' /tmp/freshclam.out | sed 's/^/[freshclam] /'
  # success marker for the healthcheck and the Sandbox Console (clamd ignores this file)
  [ "$rc" -eq 0 ] && date -u +%s > /var/lib/clamav/last-update
  # clamd (separate container, no internet) reloads changed signatures on its own SelfCheck
  sleep "$INTERVAL"
done
