#!/bin/bash
# Key handover 2C-2b, task 4: stop the room units in a fixed order, and put them back.
#   sealed-data-quiesce.sh stop <seconds>   stop the active units in order; on the first failure undo and exit 10
#   sealed-data-quiesce.sh rollback         start the units named in the state file, in boot order
# Exit: 0 ok, 2 bad use, 10 a stop failed and every stopped unit came back, 11 a start failed too
# (state file kept), 12 an old state file is still there (run rollback first).
# This task does the unit part only. The quiet check, unmount, close and status come in a later task.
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

case "${1:-}" in
  stop) do_stop "${2:-}";;
  rollback) do_rollback;;
  *) echo "usage: $0 stop <seconds> | rollback" >&2; exit 2;;
esac
