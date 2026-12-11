#!/bin/bash
# Key handover 2C-2b, task 4: stop the room units in a fixed order, and put them back.
#   sealed-data-quiesce.sh stop <seconds>   stop the active units in order; on the first failure undo and exit 10
#   sealed-data-quiesce.sh rollback         start the units named in the state file, in boot order
#   sealed-data-quiesce.sh check            read only: are all units down and no process on the two mounts (0 quiet, 20 not)
# Exit: 0 ok, 2 bad use, 20 check: not quiet, 10 a stop failed and every stopped unit came back, 11 a start failed too
# (state file kept), 12 an old state file is still there (run rollback first).
# The quiet check is here; unmount, close and status come in a later task.
# Log lines hold unit names and exit codes only.
set -euo pipefail

STATE_FILE=${QUIESCE_STATE_FILE:-/run/sealed-data-quiesce.units}
ROOM_ENV=${QUIESCE_ROOM_ENV:-/etc/pool-room/room.env}
START_SECONDS=${QUIESCE_START_SECONDS:-150}   # each rollback start gets this long; it is outside the stop budget

if [ -z "${ROOM_ID:-}" ] && [ -r "$ROOM_ENV" ]; then
  ROOM_ID=$(sed -n 's/^ROOM_ID="\(.*\)"$/\1/p' "$ROOM_ENV" | head -n 1)
fi
ROOM_ID=${ROOM_ID:-}
case "$ROOM_ID" in ''|*[!A-Za-z0-9_.-]*) echo "quiesce: ROOM_ID missing or not a plain name" >&2; exit 2;; esac

# STOP order (install.sh line numbers: room API 501, room docker 354, reaper 571-588, image-gc 599-623, egress 628-635):
#   image-gc.timer, reaper.timer, image-gc.service, reaper.service, room API, egress, room docker.
# Reason 1: image-gc.service has Requires= room docker (install.sh:602). A timer that fires after docker is
#   stopped would START docker again, so both timers go first, then any tick that is running right now.
# Reason 2: egress is Before= the room API (install.sh:635). At stop the API goes first, so there is never a
#   moment with the API up and egress down.
# The two oneshot services are stopped when running but are never written to the state file: rollback never
# starts them (the timers do that).
STOP_UNITS=("$ROOM_ID-image-gc.timer" "$ROOM_ID-reaper.timer" "$ROOM_ID-image-gc.service" "$ROOM_ID-reaper.service" \
            "$ROOM_ID.service" "$ROOM_ID-egress.service" "$ROOM_ID-docker.service")
STOP_RECORDED=(1 1 0 0 1 1 1)
# START order on rollback is the boot order, not the reverse of the stop list. Only names found in the state file start.
START_UNITS=("$ROOM_ID-docker.service" "$ROOM_ID-egress.service" "$ROOM_ID.service" "$ROOM_ID-reaper.timer" "$ROOM_ID-image-gc.timer")

# ROOM_DATA_DIR the way room-data.sh gets it: from room.env (it sources that file). Here the value is read
# with sed, as ROOM_ID is, so nothing in the file runs. An environment value wins, as for ROOM_ID.
if [ -z "${ROOM_DATA_DIR:-}" ] && [ -r "$ROOM_ENV" ]; then
  ROOM_DATA_DIR=$(sed -n 's/^ROOM_DATA_DIR=\(.*\)$/\1/p' "$ROOM_ENV" | head -n 1)
  ROOM_DATA_DIR=${ROOM_DATA_DIR#\"}; ROOM_DATA_DIR=${ROOM_DATA_DIR%\"}
fi
ROOM_DATA_DIR=${ROOM_DATA_DIR:-}
SEALED_DATA_MNT=${SEALED_DATA_MNT:-/srv/sealed-data}     # same variable and default as sealed-data.sh
PROC_DIR=${QUIESCE_PROC_DIR:-/proc}
SELF_PID=${QUIESCE_SELF_PID:-$$}

log() { echo "quiesce: $*" >&2; }

# Only inactive and failed need no stop. is-active alone would miss a unit in a restart loop (activating).
needs_stop() {
  local st
  st=$(systemctl show -p ActiveState --value "$1" 2>/dev/null || true)
  case "$st" in active|activating|reloading|deactivating) return 0;; *) return 1;; esac
}

# Start the units in the state file in boot order. Returns 0 only if every start worked.
rollback_units() {
  [ -f "$STATE_FILE" ] || return 0
  local u bad=0 rc st
  for u in "${START_UNITS[@]}"; do
    grep -qxF -- "$u" "$STATE_FILE" || continue
    rc=0
    timeout "$START_SECONDS" systemctl start "$u" || rc=$?
    if [ "$rc" = 124 ]; then
      st=$(systemctl show -p ActiveState --value "$u" 2>/dev/null || true)   # read once
      [ "$st" = active ] && rc=0
    fi
    if [ "$rc" = 0 ]; then
      log "started $u"
    else
      log "start $u failed rc=$rc"
      bad=1
    fi
  done
  [ "$bad" = 0 ] || return 1
  rm -f "$STATE_FILE"
}

do_rollback() {
  [ -f "$STATE_FILE" ] || exit 0
  rollback_units || exit 11
  exit 0
}

do_stop() {
  local total=$1 left n u i share rc
  case "$total" in ''|*[!0-9]*|0) echo "usage: $0 stop <seconds>" >&2; exit 2;; esac
  [ ! -e "$STATE_FILE" ] || { log "state file present; run rollback first"; exit 12; }
  : > "$STATE_FILE"
  SECONDS=0
  n=${#STOP_UNITS[@]}
  for i in "${!STOP_UNITS[@]}"; do
    u=${STOP_UNITS[$i]}
    if needs_stop "$u"; then
      # the name goes in the state file BEFORE the stop, so a unit whose stop failed or timed out is started again too
      [ "${STOP_RECORDED[$i]}" = 0 ] || echo "$u" >> "$STATE_FILE"
      left=$((total - SECONDS))
      share=$((left / n))
      [ "$share" -ge 1 ] || share=1
      rc=0
      if [ "$left" -le 0 ]; then rc=124; else timeout "$share" systemctl stop "$u" || rc=$?; fi
      if [ "$rc" != 0 ]; then
        log "stop $u failed rc=$rc"
        rollback_units || exit 11
        exit 10
      fi
      log "stopped $u"
    fi
    n=$((n - 1))
  done
  exit 0
}

# ---- check: read only. No stop, no start, no unmount, no close, no file written. ----
# Log lines hold a unit name and its state, or "pid <n> holds <kind>". Never a path, file name or command line.

# true if pid $1 is this script or one of its children (walk the parent chain)
is_own() {
  local p=$1 s n=0
  while [ "$p" -gt 1 ] && [ "$n" -lt 64 ]; do
    [ "$p" = "$SELF_PID" ] && return 0
    [ -r "$PROC_DIR/$p/stat" ] || return 1
    IFS= read -r s < "$PROC_DIR/$p/stat" 2>/dev/null || return 1
    s=${s##*) }
    set -- $s
    p=${2:-0}
    n=$((n + 1))
  done
  return 1
}

# true if path $1 is a mount point or below it. /srv/sealed-data-old is not under /srv/sealed-data.
under() {
  local path=$1 m
  for m in "${CHECK_MNTS[@]}"; do
    case "$path" in "$m"|"$m"/*) return 0;; esac
  done
  return 1
}

# the process is gone, or a zombie (a zombie has no cwd or root to read)
gone() {
  local s
  [ -e "$PROC_DIR/$1" ] || return 0
  [ -r "$PROC_DIR/$1/stat" ] || return 0
  IFS= read -r s < "$PROC_DIR/$1/stat" 2>/dev/null || return 0
  s=${s##*) }
  [ "${s%% *}" = Z ]
}

# scan pid $1; sets HELD to the kinds found; returns 0 clean or gone, 1 holds something, 2 read error
scan_pid() {
  local p=$1 d t f hit=0 a b c d2 e rest
  HELD=""
  for d in cwd root; do
    if t=$(readlink "$PROC_DIR/$p/$d" 2>/dev/null); then
      if under "$t"; then HELD="$HELD $d"; hit=1; fi
    else
      gone "$p" || return 2
      return 0
    fi
  done
  if [ -d "$PROC_DIR/$p/fd" ]; then
    { [ -r "$PROC_DIR/$p/fd" ] && [ -x "$PROC_DIR/$p/fd" ]; } || { gone "$p" || return 2; }
    for f in "$PROC_DIR/$p"/fd/*; do
      [ -e "$f" ] || [ -L "$f" ] || continue
      if t=$(readlink "$f" 2>/dev/null); then
        if under "$t"; then HELD="$HELD fd"; hit=1; break; fi
      else
        # an fd closed during the read is fine; an entry that exists but is no link cannot be read
        if [ -L "$f" ]; then gone "$p" || return 2; elif [ -e "$f" ]; then return 2; fi
      fi
    done
  else
    gone "$p" || return 2
    return 0
  fi
  if [ -e "$PROC_DIR/$p/maps" ]; then
    # fields: address perms offset dev inode path. The 6th field on is the path (it may hold spaces).
    if { while read -r a b c d2 e rest; do
           [ -n "$rest" ] || continue
           if under "$rest"; then HELD="$HELD map"; hit=1; break; fi
         done; } < "$PROC_DIR/$p/maps" 2>/dev/null; then :; else
      gone "$p" || return 2
    fi
  else
    gone "$p" || return 2
  fi
  [ "$hit" = 0 ] || return 1
  return 0
}

do_check() {
  local bad=0 u st e pid rc k
  case "$ROOM_DATA_DIR" in /*) ;; *) echo "quiesce: ROOM_DATA_DIR missing or not an absolute path" >&2; exit 2;; esac
  CHECK_MNTS=("${SEALED_DATA_MNT%/}" "${ROOM_DATA_DIR%/}/workspaces")
  for u in "${STOP_UNITS[@]}"; do
    st=$(systemctl show -p ActiveState --value "$u" 2>/dev/null || true)
    case "$st" in
      inactive|failed) ;;
      *) log "unit $u state ${st:-unknown}"; bad=1;;
    esac
  done
  for e in "$PROC_DIR"/[0-9]*; do
    pid=${e##*/}
    case "$pid" in ''|*[!0-9]*) continue;; esac
    [ "$pid" = "$SELF_PID" ] && continue
    is_own "$pid" && continue
    rc=0
    scan_pid "$pid" || rc=$?
    case "$rc" in
      0) ;;
      1) for k in $HELD; do log "pid $pid holds $k"; done; bad=1;;
      *) log "pid $pid unreadable"; bad=1;;
    esac
  done
  if [ "$bad" = 0 ]; then log "quiet"; exit 0; fi
  exit 20
}

case "${1:-}" in
  check) do_check;;
  stop) do_stop "${2:-}";;
  rollback) do_rollback;;
  *) echo "usage: $0 stop <seconds> | rollback | check" >&2; exit 2;;
esac
