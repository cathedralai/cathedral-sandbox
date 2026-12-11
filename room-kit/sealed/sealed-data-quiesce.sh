#!/bin/bash
# Key handover 2C-2b, task 4: stop the room units in a fixed order, and put them back.
#   sealed-data-quiesce.sh stop <seconds>   stop the active units in order; on the first failure undo and exit 10
#   sealed-data-quiesce.sh rollback         start the units named in the state file, last stopped first
# Exit: 0 ok, 2 bad use, 10 a stop failed and every stopped unit came back, 11 a start failed too
# (state file kept), 12 an old state file is still there (run rollback first).
# This task does the unit part only. The quiet check, unmount, close and status come in a later task.
# Log lines hold unit names and exit codes only.
set -euo pipefail

STATE_FILE=${QUIESCE_STATE_FILE:-/run/sealed-data-quiesce.units}
ROOM_ENV=${QUIESCE_ROOM_ENV:-/etc/pool-room/room.env}
START_SECONDS=${QUIESCE_START_SECONDS:-30}   # each rollback start gets this long; it is outside the stop budget

if [ -z "${ROOM_ID:-}" ] && [ -r "$ROOM_ENV" ]; then
  ROOM_ID=$(sed -n 's/^ROOM_ID="\(.*\)"$/\1/p' "$ROOM_ENV" | head -n 1)
fi
ROOM_ID=${ROOM_ID:-}
case "$ROOM_ID" in ''|*[!A-Za-z0-9_.-]*) echo "quiesce: ROOM_ID missing or not a plain name" >&2; exit 2;; esac

# Stop order. Names as install.sh writes them: egress 628, room API 501, room docker 354, reaper timer 576, image-gc timer 611.
UNITS=("$ROOM_ID-egress.service" "$ROOM_ID.service" "$ROOM_ID-docker.service" "$ROOM_ID-reaper.timer" "$ROOM_ID-image-gc.timer")

log() { echo "quiesce: $*" >&2; }

# Start the units in the state file, last stopped first. Returns 0 only if every start worked.
rollback_units() {
  [ -f "$STATE_FILE" ] || return 0
  local -a done_units=()
  local u i bad=0
  while IFS= read -r u; do [ -z "$u" ] || done_units+=("$u"); done < "$STATE_FILE"
  for ((i = ${#done_units[@]} - 1; i >= 0; i--)); do
    u=${done_units[$i]}
    if timeout "$START_SECONDS" systemctl start "$u"; then
      log "started $u"
    else
      log "start $u failed rc=$?"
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
  local total=$1 left n u share rc
  case "$total" in ''|*[!0-9]*|0) echo "usage: $0 stop <seconds>" >&2; exit 2;; esac
  [ ! -e "$STATE_FILE" ] || { log "state file present; run rollback first"; exit 12; }
  : > "$STATE_FILE"
  SECONDS=0
  n=${#UNITS[@]}
  for u in "${UNITS[@]}"; do
    if systemctl is-active --quiet "$u"; then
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
      echo "$u" >> "$STATE_FILE"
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
