#!/bin/sh
# EDR kill switch for the internet-only code worker.
# Follows Falco's JSON events and ClamAV detections; on a qualifying event inside
# code_worker it stops that container (and only that container) through the Docker API.
# It stays stopped until a human starts it again: docker start code_worker
set -u
TARGET="${TARGET_CONTAINER:-code_worker}"
KILL_RULES="${KILL_RULES:-Redirect STDOUT/STDIN to Network Connection in Container|Linux Kernel Module Injection Detected|Detect release_agent File Container Escapes|PTRACE attached to process|Fileless execution via memfd_create|Execution from /dev/shm|Netcat Remote Code Execution in Container|Packet socket created in container|Debugfs Launched in Privileged Container}"
LOG=/var/log/edr/actions.log
ALERT_ONLY="${ALERT_ONLY_FILE:-/rules/edr-alert-only.txt}"
mkdir -p /var/log/edr

stop_target() {
  reason="$1"
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  code=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket /var/run/docker.sock \
         -X POST "http://docker/containers/${TARGET}/stop?t=3")
  echo "$ts STOPPED ${TARGET} (docker API ${code}) reason: ${reason}" | tee -a "$LOG"
}

follow() { tail -n 0 -F "$1" 2>/dev/null; }

echo "[edr-responder] watching Falco and ClamAV for ${TARGET}" | tee -a "$LOG"

follow /var/log/falco/events.json | while IFS= read -r line; do
  printf '%s' "$line" | jq -e --arg t "$TARGET" --arg kr "$KILL_RULES" '
    (.output_fields["container.name"] == $t) and
    ( ((.tags // []) | index("librechat_sandbox_kill") != null)
      or (.rule as $r | ($kr | split("|") | index($r)) != null)
      or (.priority | IN("Critical","Alert","Emergency")) )' >/dev/null 2>&1 || continue
  # rules the user set to "alert only" in the Sandbox Console (Rules tab); read at every event, so changes apply at once
  rule=$(printf '%s' "$line" | jq -r '.rule // ""' 2>/dev/null)
  if [ -n "$rule" ] && [ -r "$ALERT_ONLY" ] && grep -Fxq -- "$rule" "$ALERT_ONLY"; then
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) ALERT-ONLY ${TARGET} rule: ${rule} (set to alert only in the Sandbox Console; not stopped)" | tee -a "$LOG"
    continue
  fi
  stop_target "falco: $(printf '%s' "$line" | jq -r '.rule + " :: " + .output' 2>/dev/null | cut -c1-400)"
done &

follow /var/log/clamav-scan/detections.log | while IFS= read -r line; do
  stop_target "clamav: ${line}"
done &

wait
