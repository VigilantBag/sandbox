#!/bin/sh
# Scans the worker's persistent workspace with the always-updating clamd every SCAN_INTERVAL_S.
# Infected files are moved to /quarantine and listed in /var/log/clamav-scan/detections.log,
# which the EDR responder watches (it then stops code_worker).
set -u
INTERVAL="${SCAN_INTERVAL_S:-300}"
mkdir -p /var/log/clamav-scan /quarantine
printf 'TCPSocket 3310\nTCPAddr clamav\nMaxDirectoryRecursion 64\nFollowDirectorySymlinks no\nFollowFileSymlinks no\n' > /tmp/clamdscan.conf
until clamdscan --config-file=/tmp/clamdscan.conf --ping 5:5 >/dev/null 2>&1; do echo "[clamav-scan] waiting for clamd"; sleep 10; done
while true; do
  # workspaces and the template, regular files only (the worker's /tmp holds proxy sockets)
  find /scan/conversations /scan/workspace-template -type f 2>/dev/null > /tmp/scan-list
  out=$(clamdscan --config-file=/tmp/clamdscan.conf --stream --infected --no-summary --move=/quarantine --file-list=/tmp/scan-list 2>&1)
  rc=$?
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if [ "$rc" -eq 1 ]; then
    printf '%s\n' "$out" | grep 'FOUND' | sed "s|^|$ts |" >> /var/log/clamav-scan/detections.log
    echo "$ts [clamav-scan] DETECTION, files quarantined:"; printf '%s\n' "$out"
  elif [ "$rc" -ge 2 ]; then
    echo "$ts [clamav-scan] scan error: $(printf '%s' "$out" | tail -3)"
  else
    echo "$ts [clamav-scan] clean"
  fi
  [ "$rc" -le 1 ] && date -u +%s > /var/log/clamav-scan/last-scan   # healthcheck: a scan completed
  sleep "$INTERVAL"
done
