#!/bin/sh
# Workspace reaper for the internet-only code worker (add-on).
#
# Every conversation has a private git checkout under $ROOT/<source-hash>/<checkout-hash>.
# Falco reports each sandboxed command's start with its working directory (rule
# "Sandbox command started"); this follows those events to know when each checkout was last
# used. A checkout unused for IDLE_HOURS is WIPED IN PLACE: every file, untracked and ignored
# file, extra branch, stash and git history beyond the template commit is removed, but the
# directory itself (its inode) is kept, because the running worker caches each checkout by
# inode and would otherwise fail that conversation's next command once. A "<checkout>.wiped"
# marker is left; the worker entrypoint deletes wiped checkouts completely at its next start
# (when nothing is cached), which also frees their slot in the 256-checkout quota.
#
# Runs as the worker's uid, with no network and no capabilities.
set -u
ROOT="${CONVERSATION_ROOT:-/home/librechat-code/conversations}"
TEMPLATE="${WORKSPACE_TEMPLATE:-/home/librechat-code/workspace-template}"
EVENTS="${FALCO_EVENTS:-/var/log/falco/events.json}"
STATE_DIR="${STATE_DIR:-/home/librechat-code/.local/state/workspace-reaper}"
IDLE_S="${IDLE_SECONDS:-$(( ${IDLE_HOURS:-24} * 3600 ))}"   # IDLE_SECONDS: testing override
SCAN_S="${SCAN_INTERVAL_S:-600}"
REQ_DIR="${WIPE_REQUESTS_DIR:-/requests}"   # "wipe now" requests from the Sandbox Console
mkdir -p "$STATE_DIR/last-used"
log() { echo "[reaper] $(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }

# checkout path for a working directory, or empty
checkout_of() {
  case "$1" in
    "$ROOT"/*/*) rest=${1#"$ROOT"/}; src=${rest%%/*}; rest=${rest#*/}; co=${rest%%/*}
                 case "$co" in *[!a-f0-9]*|"") ;; *) echo "$ROOT/$src/$co";; esac ;;
  esac
}

key_of() { echo "$1" | sed "s|^$ROOT/||; s|/|_|"; }

mark_used() {   # checkout [epoch-seconds]
  co=$1; [ -d "$co" ] || return
  echo "${2:-$(date -u +%s)}" > "$STATE_DIR/last-used/$(key_of "$co")"
  if [ -f "$co.wiped" ]; then rm -f "$co.wiped"; log "in use again, keeping: ${co#"$ROOT"/}"; fi
  :
}

# 0. startup: back-fill last use from Falco's history, then give every checkout that is still
#    unknown a full idle period from now (never wipe something just because the reaper is new)
grep -h '"rule":"Sandbox command started"' "$EVENTS" 2>/dev/null | while IFS= read -r line; do
  cwd=$(printf '%s' "$line" | sed -n 's/.*"proc\.cwd":"\([^"]*\)".*/\1/p')
  t=$(printf '%s' "$line" | sed -n 's/.*"time":"\([0-9-]*\)T\([0-9:]*\).*/\1 \2/p')
  co=$(checkout_of "${cwd%/}"); [ -n "$co" ] && [ -n "$t" ] || continue
  ts=$(date -u -d "$t" +%s 2>/dev/null) && echo "${ts} $(key_of "$co")"
done | sort -n | while read -r ts key; do echo "$ts" > "$STATE_DIR/last-used/$key"; done
now=$(date -u +%s)
for co in "$ROOT"/*/*; do
  [ -d "$co" ] || continue
  f="$STATE_DIR/last-used/$(key_of "$co")"
  [ -f "$f" ] || echo "$now" > "$f"
done
log "started: idle limit ${IDLE_S} s, $(ls "$STATE_DIR/last-used" | wc -l) workspaces tracked"

# 1. follow Falco: one event per sandboxed command, with its cwd
( tail -n 0 -F "$EVENTS" 2>/dev/null | while IFS= read -r line; do
    case "$line" in *'"rule":"Sandbox command started"'*) ;; *) continue;; esac
    cwd=$(printf '%s' "$line" | sed -n 's/.*"proc\.cwd":"\([^"]*\)".*/\1/p')
    co=$(checkout_of "${cwd%/}")
    [ -n "$co" ] && mark_used "$co"
  done ) &

wipe() {
  co=$1; why=${2:-"after ${IDLE_HOURS:-24} h unused"}
  base=$(git -C "$TEMPLATE" rev-parse HEAD 2>/dev/null) || { log "template unreadable; skip ${co#"$ROOT"/}"; return 1; }
  branch=$(git -C "$co" symbolic-ref --short -q HEAD 2>/dev/null || echo main)
  git -C "$co" -c core.hooksPath=/dev/null checkout -q --detach "$base" 2>/dev/null \
    || git -C "$co" -c core.hooksPath=/dev/null checkout -q -f --detach "$base" || return 1
  git -C "$co" for-each-ref --format='%(refname)' refs/heads refs/tags refs/stash refs/remotes \
    | while read -r ref; do git -C "$co" update-ref -d "$ref"; done
  git -C "$co" -c core.hooksPath=/dev/null checkout -q -B "$branch" "$base" || return 1
  git -C "$co" reset -q --hard "$base" && git -C "$co" clean -qffdx || return 1
  git -C "$co" reflog expire --expire=now --all && git -C "$co" gc -q --prune=now 2>/dev/null
  touch "$co.wiped"
  log "wiped $why: ${co#"$ROOT"/}"
}

# 2. every 10 s: wipe-now requests from the console (a file named <source>_<checkout>);
#    every SCAN_S: wipe checkouts idle longer than IDLE_S
next_scan=0
while true; do
  for req in "$REQ_DIR"/*; do
    [ -f "$req" ] || continue
    key=${req##*/}; src=${key%%_*}; hash=${key#*_}
    rm -f "$req"
    case "$src$hash" in *[!a-f0-9]*|"") log "ignored malformed wipe request: $key"; continue;; esac
    co="$ROOT/$src/$hash"
    if [ -d "$co" ] && [ -f "$co.complete" ] && [ ! -f "$co.wiped" ]; then
      wipe "$co" "on request from the console"
    fi
  done
  now=$(date -u +%s)
  if [ "$now" -ge "$next_scan" ]; then
    next_scan=$(( now + SCAN_S ))
    for co in "$ROOT"/*/*; do
      [ -d "$co" ] || continue
      case "${co##*/}" in *[!a-f0-9]*) continue;; esac
      [ -f "$co.complete" ] || continue          # still provisioning or not a finished checkout
      if [ -n "${ONLY_CHECKOUTS:-}" ]; then        # testing: restrict to the named checkouts
        case " $ONLY_CHECKOUTS " in *" ${co##*/} "*) ;; *) continue;; esac
      fi
      [ -f "$co.wiped" ] && continue             # already wiped, waiting for full deletion
      key=$(key_of "$co")
      if [ -f "$STATE_DIR/last-used/$key" ]; then last=$(cat "$STATE_DIR/last-used/$key")
      else last=$(stat -c %Y "$co.complete"); fi   # never seen in use: count from creation
      [ $(( now - last )) -ge "$IDLE_S" ] && wipe "$co"
    done
  fi
  sleep 10
done
