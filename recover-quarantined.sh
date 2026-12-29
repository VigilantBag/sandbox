#!/bin/sh
# Recover every quarantined workspace of the internet-only worker after the EDR kill switch
# stopped it mid-command (or after any other interrupted command). Run on the host:
#
#   ~/code-interpreter/attached/recover-quarantined.sh
#
# For each quarantine the worker recorded, it clears the local guard and resets the bridge fence
# for exactly that workspace (a conversation checkout, or the shared template root), then starts
# the worker again. Conversations keep their files, unless the workspace was also wiped. One
# workspace at a time: "Release" in the Sandbox Console. Wait for the bridge's 7-minute job deadline after the
# kill before running it (the script refuses earlier, with a clear message).
set -eu
cd "$(dirname "$0")/.."
C="-f docker-compose.yaml -f attached/docker-compose.attached.yml -f attached/docker-compose.edr.yml"
ARGS="--worker-dir /home/librechat-code/workspace-template --workspace-id primary --workspace-lease-slots 4 --conversation-worktree-root /home/librechat-code/conversations --conversation-worktree-max 256 --allow-workspace-writes --allow-workspace-commands --command-policy-preset trusted-vm"
run() { docker compose $C run --rm --no-deps -T code_worker "$@" 2>&1 | grep -E 'librechat-code|FAILED' || true; }

echo "Stopping the worker..."
docker stop code_worker >/dev/null 2>&1 || true

list=$(docker run --rm -u 100:101 -v /srv/code-workspaces:/h alpine sh -c \
  'find /h/.local/state/librechat/code/quarantines -name "*.json" -exec cat {} \; 2>/dev/null' \
  | sed -n 's/.*"workspaceId": *"\([^"]*\)".*/\1/p')
if [ -z "$list" ]; then
  echo "No quarantined workspaces. Starting the worker."; docker start code_worker >/dev/null; exit 0
fi

echo "$list" | while IFS= read -r ws; do
  inst=$(printf '%s' "$ws" | sed -n 's/.*git-worktree\\u0000primary\\u0000\([a-f0-9]\{64\}\)$/\1/p')
  if [ -n "$inst" ]; then
    path=$(docker run --rm -u 100:101 -v /srv/code-workspaces:/h alpine sh -c \
      "ls -d /h/conversations/*/$inst 2>/dev/null | head -1 | sed 's|^/h|/home/librechat-code|'")
    echo "Conversation workspace $inst"
    [ -n "$path" ] && run clear-workspace-quarantine --worker-dir "$path"
    run run $ARGS --reset-workspace-quarantine primary --reset-workspace-instance "$inst"
  else
    echo "Shared template workspace"
    run clear-workspace-quarantine --worker-dir /home/librechat-code/workspace-template --workspace-id primary
    run run $ARGS --reset-workspace-quarantine primary
  fi
done

echo "Starting the worker..."
docker start code_worker >/dev/null
echo "Done. If a line above says 'requires an idle registered root' or 'active assignment',"
echo "the 7-minute deadline has not passed yet: wait and run this again."
