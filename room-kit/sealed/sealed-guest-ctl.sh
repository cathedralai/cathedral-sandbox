#!/bin/bash
# Host restart lock for one sealed hotel: check / stop / restart / disable-now.
# No flags. With /etc/cathedral/restart-lock-<hotel>.env present, every action
# takes the host lock, asks the broker restart-check?live=1 (key never in argv),
# and proceeds only on HTTP 200 with restart_ok and list_ok true. Without the
# lock file, check is a no-op success and stop/restart/disable-now use systemctl
# as before (today's behaviour).
#
# Stop / restart / disable-now stop an active guest through a transient unit that
# Conflicts= the hotel unit, so RefuseManualStop=yes on the hotel unit cannot
# be overridden by a direct manual stop or restart. Restart starts with
# systemctl start (never systemctl restart, which RefuseManualStop=yes refuses
# even on an inactive unit), and disable-now disables without --now. If the unit
# is already inactive, stop/restart/disable-now skip the live-rooms check so
# rollback and recovery can bring a stopped hotel back up.
set -euo pipefail

usage() {
  echo "usage: sealed-guest-ctl.sh <hotel> {check|stop|restart|disable-now}" >&2
  exit 2
}

HOTEL=${1:-}
ACTION=${2:-}
[ -n "$HOTEL" ] && [ -n "$ACTION" ] || usage
[[ "$HOTEL" =~ ^[a-z0-9][a-z0-9-]{0,58}$ ]] || { echo "sealed-guest-ctl: bad hotel id" >&2; exit 2; }

case "$ACTION" in
  check|stop|restart|disable-now) ;;
  *) usage ;;
esac

# ROOM_DESTDIR prefixes /etc in installer behaviour tests; empty on a real host.
LOCK_ENV=${ROOM_DESTDIR:-}/etc/cathedral/restart-lock-$HOTEL.env
UNIT=room-sealed-$HOTEL.service
KIT_DIR=$(dirname "$(readlink -f "$0")")
# shellcheck disable=SC1091
source "$KIT_DIR/host-lock.sh"

broker_restart_ok() {
  # Reads LOCK_ENV: BROKER_URL and GUARD_KEY_FILE (path). Key never reaches argv.
  # shellcheck disable=SC1090
  source "$LOCK_ENV"
  [ -n "${BROKER_URL:-}" ] || { echo "sealed-guest-ctl: BROKER_URL unset in $LOCK_ENV" >&2; return 1; }
  [ -n "${GUARD_KEY_FILE:-}" ] && [ -f "$GUARD_KEY_FILE" ] || {
    echo "sealed-guest-ctl: GUARD_KEY_FILE missing in $LOCK_ENV" >&2
    return 1
  }
  local base=${BROKER_URL%/}
  curl -sS -m 20 -w '\n%{http_code}' \
    -H @<(printf 'Authorization: Bearer %s\n' "$(tr -d ' \r\n' < "$GUARD_KEY_FILE")") \
    "$base/v1/broker/hotels/$HOTEL/restart-check?live=1" |
    python3 -I -c '
import json, sys
raw = sys.stdin.read().rsplit("\n", 1)
code = raw[-1].strip() if len(raw) == 2 else ""
try:
    d = json.loads(raw[0] if raw else "")
except Exception:
    d = None
ok = (
    code == "200"
    and isinstance(d, dict)
    and d.get("restart_ok") is True
    and d.get("list_ok") is True
)
sys.exit(0 if ok else 1)
'
}

conflicts_stop() {
  # Transient unit Conflicts= the hotel unit so RefuseManualStop cannot block us.
  local transient=cathedral-restart-lock-stop-$HOTEL.service
  # A guest still in start-pre (kvm wait, host-net up) has a start job queued, and a Conflicts= run
  # against a unit with a queued start is a destructive transaction that systemd refuses. Cancel the
  # queued job first; RefuseManualStop does not gate cancel.
  local job
  for job in $(systemctl list-jobs --no-legend --plain 2>/dev/null | awk -v u="$UNIT" '$2 == u {print $1}'); do
    systemctl cancel "$job" 2>/dev/null || true
  done
  systemd-run --unit="$transient" --property="Conflicts=$UNIT" --property="Before=$UNIT" \
    --wait --collect /bin/true >/dev/null
}

if [ ! -f "$LOCK_ENV" ]; then
  case "$ACTION" in
    check) exit 0 ;;
    stop) systemctl stop "$UNIT"; exit $? ;;
    restart) systemctl restart "$UNIT"; exit $? ;;
    disable-now) systemctl disable --now "$UNIT"; exit $? ;;
  esac
fi

# Locked hotel: never honour SEALED_RESTART_WITH_ROOMS or any other override.
if [ "${SEALED_RESTART_WITH_ROOMS:-0}" = 1 ]; then
  echo "sealed-guest-ctl: SEALED_RESTART_WITH_ROOMS is refused on a locked hotel ($HOTEL)" >&2
  exit 1
fi

snp_lock_take sealed-guest-ctl "$ACTION" "$HOTEL" - - || exit 1
trap snp_lock_release EXIT

require_broker_ok() {
  if ! broker_restart_ok; then
    echo "sealed-guest-ctl: broker restart-check?live=1 refused for $HOTEL (need restart_ok and list_ok)" >&2
    exit 1
  fi
}

unit_is_active() {
  systemctl is-active --quiet "$UNIT"
}

case "$ACTION" in
  check)
    require_broker_ok
    exit 0
    ;;
  stop)
    # The live-room check only applies to a running guest; a guest that is
    # activating (auto-restart, kvm wait) holds no rooms but must still be
    # stopped, so conflicts_stop always runs.
    if unit_is_active; then
      require_broker_ok
    fi
    conflicts_stop
    ;;
  restart)
    # The live-room check only applies to a running guest; a guest that is
    # activating (auto-restart, kvm wait) holds no rooms but must still be
    # stopped, so conflicts_stop always runs.
    if unit_is_active; then
      require_broker_ok
    fi
    conflicts_stop
    systemctl start "$UNIT"
    ;;
  disable-now)
    # The live-room check only applies to a running guest; a guest that is
    # activating (auto-restart, kvm wait) holds no rooms but must still be
    # stopped, so conflicts_stop always runs.
    if unit_is_active; then
      require_broker_ok
    fi
    conflicts_stop
    systemctl disable "$UNIT"
    ;;
esac
