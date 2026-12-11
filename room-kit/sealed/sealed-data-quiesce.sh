#!/bin/bash
# Key handover 2C-2b, task 4: stop the room units in a fixed order, and put them back.
#   sealed-data-quiesce.sh stop <seconds>   stop the active units in order; on the first failure undo and exit 10
#   sealed-data-quiesce.sh rollback         start the units named in the state file, in boot order
#   sealed-data-quiesce.sh check            read only: are all units down and no process on the two mounts (0 quiet, 20 not)
#   sealed-data-quiesce.sh close            check, unmount the workspaces bind and the data mount, close the volume, write status
#   sealed-data-quiesce.sh reopen           put the volume and the bind back if missing, fix the status, start the units (as rollback)
#   sealed-data-quiesce.sh mark-broken      write status broken (third text) and nothing else; 0 written, 1 write failed
# Exit: 0 ok, 2 bad use, 10 a stop failed and every stopped unit came back, 11 a start failed too
# (state file kept), 12 an old state file is still there (run rollback first), 13 stop found a room container
# (or could not list them) right after the room API stopped; every stopped unit came back (rollback done).
#   check: 20 not quiet.
#   close: 0 closed (status handed_over); 20 not quiet or unmount failed, put back done (mounted as before);
#          21 close failed, put back done (open and mounted again); 22 put back failed too (status broken, no rollback).
# close never starts or stops a unit. The units come back by `rollback` (the hook calls it after 20 or 21, never after 22).
# What health shows today for the state handed_over: room_health.py workspaces_storage() copies state, persistent,
# key_id and detail from the status file as they are and has no rule for this state. So health shows
# state handed_over, persistent false and the detail text; it does not mark the room degraded for it.
# reopen: 0 reopened and units started (or no state file: nothing to start); 11 a start failed (state file kept);
#   22 the volume or the bind could not be put back (status broken, no unit started).
# reopen never stops a unit, never unmounts, never closes.
# WHO CALLS reopen: ONLY the hook, in its finally, when something fails after a good `close` and before any 200 answer
# has left the guest. reopen must NEVER run after a 200 has left, because the successor may then hold the disk.
# Nobody can run a command inside a sealed guest by hand: after a 22, or later, the way back is a guest restart from
# the host (the boot runs sealed-data.sh). That belongs in the runbook, not in this script.
# mark-broken: the hook calls it after answer 125 (a timed-out step was cut off and a child may still run). It does ONE
# thing: write_status broken 0 BROKEN_CHILD_TEXT. No stop, no unmount, no close, no start, no check. Exit 0, or 1 when
# the write fails. status_is_stale does not know this text on purpose: reopen must not correct it (the volume state is
# not proved; the way back is a guest restart from the host).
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
# ROOM_DOCKER_SOCK: the environment value wins, else room.env (read with sed, never sourced), else the install default.
if [ -z "${ROOM_DOCKER_SOCK:-}" ] && [ -r "$ROOM_ENV" ]; then
  ROOM_DOCKER_SOCK=$(sed -n 's/^ROOM_DOCKER_SOCK=\(.*\)$/\1/p' "$ROOM_ENV" | head -n 1)
  ROOM_DOCKER_SOCK=${ROOM_DOCKER_SOCK#\"}; ROOM_DOCKER_SOCK=${ROOM_DOCKER_SOCK%\"}
fi
ROOM_DOCKER_SOCK=${ROOM_DOCKER_SOCK:-/run/pool-room/docker.sock}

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
# ROOM_WORKSPACES: room-data.sh makes the workspaces bind only when room.env has exactly 1 (room-data.sh line 29).
# Read from the file only (never from the environment, never sourced). reopen expects the bind only when it is 1.
ROOM_WORKSPACES=
if [ -r "$ROOM_ENV" ]; then
  ROOM_WORKSPACES=$(sed -n 's/^ROOM_WORKSPACES=\(.*\)$/\1/p' "$ROOM_ENV" | head -n 1)
  ROOM_WORKSPACES=${ROOM_WORKSPACES#\"}; ROOM_WORKSPACES=${ROOM_WORKSPACES%\"}
fi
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
  local total=$1 left n u i share rc out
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
    # The room API is down, so no new room can start now, and the room docker is still up (it stops last). A room
    # made after the hook's last check is still running: this stop did not end it (the room API unit has its own
    # cgroup, KillMode=mixed; room containers live under the room docker unit). Any room, or a list that cannot be
    # read, undoes the stops and exits 13; after the rollback the room API is back and the room still runs. Runs even when the API unit was already stopped. The log has a count, never an id.
    if [ "$u" = "$ROOM_ID.service" ]; then
      rc=0; out=$(timeout 30 docker -H "unix://$ROOM_DOCKER_SOCK" ps -q 2>/dev/null) || rc=$?
      if [ "$rc" != 0 ]; then
        log "rooms after api stop: unreadable"
      elif [ -n "$out" ]; then
        log "rooms after api stop: $(printf '%s\n' "$out" | grep -c .)"
        rc=1
      fi
      if [ "$rc" != 0 ]; then
        rollback_units || exit 11
        exit 13
      fi
    fi
    n=$((n - 1))
  done
  exit 0
}

# ---- check: read only. No stop, no start, no unmount, no close, no file written. ----
# Log lines hold a unit name and its state, or "pid <n> holds <kind>" / "pid <n> unreadable". Never a path, file name
# or command line. The process scan is one python3 process (handover_quiet_scan.py, beside this script): one readlink
# per entry in bash cost one fork each, too slow on a big /proc. The rules (cwd, root, fd, map; gone or zombie is
# fine; self and its children skipped, its parents count) live in that file only.
SELF_DIR=${0%/*}; [ "$SELF_DIR" != "$0" ] || SELF_DIR=.
SCAN_PY=${QUIESCE_SCAN_PY:-$SELF_DIR/handover_quiet_scan.py}

# 0 quiet, 1 not quiet. Exit 2 when ROOM_DATA_DIR is not usable. Used by check and by close.
quiet_check() {
  local bad=0 u st rc out line
  case "$ROOM_DATA_DIR" in /*) ;; *) echo "quiesce: ROOM_DATA_DIR missing or not an absolute path" >&2; exit 2;; esac
  CHECK_MNTS=("${SEALED_DATA_MNT%/}" "${ROOM_DATA_DIR%/}/workspaces")
  for u in "${STOP_UNITS[@]}"; do
    st=$(systemctl show -p ActiveState --value "$u" 2>/dev/null || true)
    case "$st" in
      inactive|failed) ;;
      *) log "unit $u state ${st:-unknown}"; bad=1;;
    esac
  done
  # the scan prints only lines of the two exact forms below; anything else (or a failed scan) is not quiet
  rc=0; out=$(python3 -I "$SCAN_PY" "$PROC_DIR" "$SELF_PID" "${CHECK_MNTS[@]}" 2>/dev/null) || rc=$?
  case "$rc" in 0|20) ;; *) log "scan failed rc=$rc"; bad=1;; esac
  while IFS= read -r line; do
    if [[ "$line" =~ ^pid\ [0-9]+\ (holds\ (cwd|root|fd|map)|unreadable)$ ]]; then log "$line"; bad=1; fi
  done <<< "$out"
  [ "$rc" != 20 ] || bad=1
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
  PB_FAILED=""
  if [ "$DATA_UNDONE" = 1 ]; then
    rc=0
    "$SEALED_DATA_SH" >/dev/null 2>&1 || rc=$?
    # sealed-data.sh exits 0 in most of its failure states, so the mount itself is checked
    if [ "$rc" = 0 ] && is_mnt "${SEALED_DATA_MNT%/}"; then log "put back: data volume ok"; else log "put back: data volume failed rc=$rc"; ok=1; PB_FAILED=data; fi
  fi
  if [ "$ok" = 0 ] && [ "$BIND_UNDONE" = 1 ]; then
    rc=0
    "$ROOM_DATA_SH" up "$ROOM_ENV" >/dev/null 2>&1 || rc=$?
    if [ "$rc" = 0 ] && is_mnt "${ROOM_DATA_DIR%/}/workspaces"; then log "put back: workspaces bind ok"; else log "put back: workspaces bind failed rc=$rc"; ok=1; PB_FAILED=bind; fi
  fi
  return "$ok"
}

# The two broken texts. reopen looks for exactly these when it fixes the status.
BROKEN_DATA_TEXT="key handover: volume closed and not reopened; run reopen"
BROKEN_BIND_TEXT="key handover: workspaces bind not mounted again; run reopen"
# Third text, written by mark-broken only. NOT in status_is_stale: reopen leaves it alone.
BROKEN_CHILD_TEXT="key handover: a timed-out step left a process running; volume state not proved; restart the guest from the host"

# put back failed: status broken (the text says which part), exit 22
put_back_failed() {
  if [ "$PB_FAILED" = data ]; then
    write_status broken 0 "$BROKEN_DATA_TEXT" || log "status write failed"
  else
    write_status broken 0 "$BROKEN_BIND_TEXT" || log "status write failed"
  fi
  exit 22
}

# close_failed <exit code if put back works>: put back, then 20/21 or 22 with status broken.
close_failed() {
  if put_back; then exit "$1"; fi
  put_back_failed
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

# ---- reopen: put back what is missing, correct the status, start the units. Never stops, unmounts or closes. ----
# Reuses put_back (sealed-data.sh, then room-data.sh up) and rollback_units. sealed-data.sh writes its own status when
# it runs. When the volume was already mounted it did not run, so a status of handed_over or one of the two broken
# texts is corrected here.
status_is_stale() {
  python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1]))
    st,de=d.get("state"),d.get("detail")
except (OSError, ValueError, AttributeError):
    sys.exit(1)
sys.exit(0 if st=="handed_over" or (st=="broken" and de in sys.argv[2:]) else 1)' "$STATUS" "$BROKEN_DATA_TEXT" "$BROKEN_BIND_TEXT" >/dev/null 2>&1
}

do_reopen() {
  local mnt ws was_mounted=0
  case "$ROOM_DATA_DIR" in /*) ;; *) echo "quiesce: ROOM_DATA_DIR missing or not an absolute path" >&2; exit 2;; esac
  mnt=${SEALED_DATA_MNT%/}
  ws=${ROOM_DATA_DIR%/}/workspaces
  BIND_UNDONE=0; DATA_UNDONE=0
  if is_mnt "$mnt"; then was_mounted=1; else DATA_UNDONE=1; fi
  # the bind exists only when room.env has ROOM_WORKSPACES=1; otherwise its absence is normal, not a failure
  if [ "$ROOM_WORKSPACES" = 1 ]; then is_mnt "$ws" || BIND_UNDONE=1; fi
  if [ "$DATA_UNDONE" = 1 ] || [ "$BIND_UNDONE" = 1 ]; then
    put_back || put_back_failed
  fi
  if [ "$was_mounted" = 1 ] && status_is_stale; then
    write_status open 1 "key handover: reopened" || log "status write failed"
    log "status corrected"
  fi
  [ -e "$STATE_FILE" ] || { log "no state file"; exit 0; }
  rollback_units || exit 11
  exit 0
}

# ---- mark-broken: one status write, nothing else. ----
do_mark_broken() {
  if write_status broken 0 "$BROKEN_CHILD_TEXT"; then exit 0; fi
  log "status write failed"
  exit 1
}

case "${1:-}" in
  reopen) do_reopen;;
  mark-broken) do_mark_broken;;
  check) do_check;;
  close) do_close;;
  stop) do_stop "${2:-}";;
  rollback) do_rollback;;
  *) echo "usage: $0 stop <seconds> | rollback | check | close | reopen | mark-broken" >&2; exit 2;;
esac
