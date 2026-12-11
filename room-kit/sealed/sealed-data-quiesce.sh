#!/bin/bash
# Key handover 2C-2b, task 4: stop the room units in a fixed order, and put them back.
#   sealed-data-quiesce.sh stop <seconds>   stop the active units in order; on the first failure undo and exit 10
#   sealed-data-quiesce.sh rollback         start the units named in the state file, in boot order
#   sealed-data-quiesce.sh check            read only: are all units down and no process on the two mounts (0 quiet, 20 not)
#   sealed-data-quiesce.sh close            check, unmount the workspaces bind and the data mount, close the volume, write status
# Exit: 0 ok, 2 bad use, 10 a stop failed and every stopped unit came back, 11 a start failed too
# (state file kept), 12 an old state file is still there (run rollback first).
#   check: 20 not quiet.
#   close: 0 closed (status handed_over); 20 not quiet or unmount failed, put back done (mounted as before);
#          21 close failed, put back done (open and mounted again); 22 put back failed too (status broken, no rollback).
# close never starts or stops a unit. The units come back by `rollback` (the hook calls it after 20 or 21, never after 22).
# What health shows today for the state handed_over: room_health.py workspaces_storage() copies state, persistent,
# key_id and detail from the status file as they are and has no rule for this state. So health shows
# state handed_over, persistent false and the detail text; it does not mark the room degraded for it.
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
SEALED_DATA_SH=${QUIESCE_SEALED_DATA_SH:-/usr/local/sbin/sealed-data.sh}      # as guest-boot.sh calls it
ROOM_DATA_SH=${QUIESCE_ROOM_DATA_SH:-/opt/pool-room/bin/room-data.sh}         # as install.sh writes the unit
STATUS=${SEALED_DATA_STATUS:-/run/sealed-data.status}                         # same variable and default as sealed-data.sh
SEALED_ROOM_ENV=${SEALED_DATA_ROOM_ENV:-/opt/room-kit/room.env}               # same variable and default as sealed-data.sh
MAP_NAME=sealed-data
SEALED_DATA_MNT=${SEALED_DATA_MNT:-/srv/sealed-data}     # same variable and default as sealed-data.sh
PROC_DIR=${QUIESCE_PROC_DIR:-/proc}
SELF_PID=${QUIESCE_SELF_PID:-$$}

log() { echo "quiesce: $*" >&2; }

# Only inactive and failed need no stop. is-active alone would miss a unit in a restart loop (activating).
# An empty answer (systemctl itself failed) counts as "needs stop", and so does any state not known as quiet.
needs_stop() {
  local st
  st=$(systemctl show -p ActiveState --value "$1" 2>/dev/null || true)
  case "$st" in inactive|failed) return 1;; *) return 0;; esac
}

# Start the units in the state file in boot order. Returns 0 only if every start worked.
rollback_units() {
  [ -e "$STATE_FILE" ] || return 0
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
  rm "$STATE_FILE"
}

do_rollback() {
  [ -e "$STATE_FILE" ] || exit 0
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

# 0 quiet, 1 not quiet. Exit 2 when ROOM_DATA_DIR is not usable. Used by check and by close.
quiet_check() {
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
  if [ "$bad" = 0 ]; then log "quiet"; return 0; fi
  return 1
}

do_check() {
  quiet_check || exit 20
  exit 0
}

# ---- close: unmount, close the map, write status. Never starts or stops a unit. ----
# Log lines hold a step name and an exit code only. The children run with stdout and stderr thrown away, because
# their own lines hold paths.
INTEGRITY=0
grep -qxE 'ROOM_DISK_INTEGRITY=(data|all)' "$SEALED_ROOM_ENV" 2>/dev/null && INTEGRITY=1   # same test as sealed-data.sh

# write_status <state> <persistent 0|1> <detail>: same JSON shape as status() in sealed-data.sh. key_id is kept from the
# file that is there (this script has no key); "integrity" only with the setting on.
write_status() {
  python3 -c 'import json,os,sys
s,p,d,i,path=sys.argv[1:]
k=None
try:
    k=json.load(open(path)).get("key_id")
except (OSError, ValueError, AttributeError):
    pass
doc={"state": s, "persistent": p=="1", "key_id": k or None, "detail": d}
if i=="1": doc["integrity"]="hmac-sha256"
tmp=path+".tmp"
with open(tmp,"w") as f:
    f.write(json.dumps(doc, sort_keys=True)+"\n")
os.replace(tmp, path)' "$1" "$2" "$3" "$INTEGRITY" "$STATUS" >/dev/null 2>&1
}

# is the path a mount point (quiet)
is_mnt() { mountpoint -q "$1" >/dev/null 2>&1; }

# Put back what this run undid, by the scripts that made it: sealed-data.sh (opens or finds the map, mounts), then
# room-data.sh up (the bind). BIND_UNDONE / DATA_UNDONE say what this run undid. Returns 0 only if every part is back.
put_back() {
  local rc ok=0
  if [ "$DATA_UNDONE" = 1 ]; then
    rc=0
    "$SEALED_DATA_SH" >/dev/null 2>&1 || rc=$?
    # sealed-data.sh exits 0 in most of its failure states, so the mount itself is checked
    if [ "$rc" = 0 ] && is_mnt "${SEALED_DATA_MNT%/}"; then log "put back: data volume ok"; else log "put back: data volume failed rc=$rc"; ok=1; fi
  fi
  if [ "$ok" = 0 ] && [ "$BIND_UNDONE" = 1 ]; then
    rc=0
    "$ROOM_DATA_SH" up "$ROOM_ENV" >/dev/null 2>&1 || rc=$?
    if [ "$rc" = 0 ] && is_mnt "${ROOM_DATA_DIR%/}/workspaces"; then log "put back: workspaces bind ok"; else log "put back: workspaces bind failed rc=$rc"; ok=1; fi
  fi
  return "$ok"
}

# close_failed <exit code if put back works>: put back, then 20/21 or 22 with status broken.
close_failed() {
  if put_back; then exit "$1"; fi
  if [ "$DATA_UNDONE" = 1 ]; then
    write_status broken 0 "key handover: volume closed and not reopened; run reopen" || log "status write failed"
  else
    write_status broken 0 "key handover: workspaces bind not mounted again; run reopen" || log "status write failed"
  fi
  exit 22
}

do_close() {
  local rc ws mnt out
  BIND_UNDONE=0; DATA_UNDONE=0
  quiet_check || exit 20                # step 1: not quiet, nothing touched
  ws=${ROOM_DATA_DIR%/}/workspaces
  mnt=${SEALED_DATA_MNT%/}
  # step 2: plain unmounts, never a second try
  if is_mnt "$ws"; then
    rc=0; umount "$ws" >/dev/null 2>&1 || rc=$?
    if [ "$rc" != 0 ]; then log "unmount workspaces failed rc=$rc"; exit 20; fi
    BIND_UNDONE=1
    log "unmounted workspaces"
  fi
  rc=0; umount "$mnt" >/dev/null 2>&1 || rc=$?
  if [ "$rc" != 0 ]; then log "unmount data failed rc=$rc"; close_failed 20; fi
  DATA_UNDONE=1
  log "unmounted data"
  # step 3: nobody holds the map
  rc=0; out=$(dmsetup info -c --noheadings -o open "$MAP_NAME" 2>/dev/null) || rc=$?
  out=${out//[[:space:]]/}
  if [ "$rc" != 0 ] || [ "$out" != 0 ]; then log "open count check failed rc=$rc"; close_failed 20; fi
  # step 4: close, every exit code counts
  rc=0; cryptsetup close "$MAP_NAME" >/dev/null 2>&1 || rc=$?
  if [ "$rc" != 0 ]; then log "close failed rc=$rc"; close_failed 21; fi
  if [ "$INTEGRITY" = 1 ]; then
    rc=0; dmsetup remove "${MAP_NAME}_dif" >/dev/null 2>&1 || rc=$?
    # cryptsetup close may already have removed the integrity layer; only a layer that is still there is a failure
    if [ "$rc" != 0 ] && dmsetup info "${MAP_NAME}_dif" >/dev/null 2>&1; then log "remove integrity layer failed rc=$rc"; close_failed 21; fi
  fi
  log "closed"
  # step 5: the only place that writes handed_over
  if ! write_status handed_over 0 "key handover: the data volume is closed and handed over; the room is not serving until reopen"; then
    log "status write failed"; close_failed 21
  fi
  log "handed_over"
  exit 0
}

case "${1:-}" in
  check) do_check;;
  close) do_close;;
  stop) do_stop "${2:-}";;
  rollback) do_rollback;;
  *) echo "usage: $0 stop <seconds> | rollback | check | close" >&2; exit 2;;
esac
