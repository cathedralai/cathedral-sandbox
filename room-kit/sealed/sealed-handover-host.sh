#!/bin/bash
# Key handover, the host's side (piece 10, part a): `attached` and `check` only.
#   attached <installed sealed.env>   who holds data.raw (read only)
#   check <installed sealed.env> <new sealed.env> <staged image dir> <approval file> <signature file>
#                                     the dry run: every refusal, one line each, exit 1; all good: the plan, exit 0
# This part starts no guest, stops no guest, and writes nothing outside a temp folder it makes itself.
# Parts b (the carry) and c (stop the old guest, proof, installer, cleanup) come later and start with
# handover_check, the same function.
# Test seams (as in the kit): ROOM_DESTDIR (fake root for /etc), HANDOVER_PROC (default /proc).
set -euo pipefail
umask 077
KIT=$(cd "$(dirname "$0")/.." && pwd)
PROC=${HANDOVER_PROC:-/proc}
ETC_CATHEDRAL=${ROOM_DESTDIR:-}/etc/cathedral
HTTP_TIMEOUT=10
TMP=""

refuse() { echo "key handover: $*" >&2; exit 1; }
cleanup() { [ -z "$TMP" ] || rm -rf -- "$TMP"; }   # only the folder this run made
trap cleanup EXIT

# envval <env file> <VAR>: the value of one named setting after sourcing the env file and the
# kit's link defaults (as host-net.sh does). Only the named variable is printed.
envval() {
  ( set +eu; # shellcheck disable=SC1090,SC1091
    source "$1" >/dev/null 2>&1; source "$KIT/sealed/guest-constants.sh" >/dev/null 2>&1
    printf '%s' "${!2:-}" )
}

# ---------------------------------------------------------------- attached
cmd_attached() {
  local env=${1:-}
  [ -n "$env" ] && [ -r "$env" ] || { echo "usage: sealed-handover-host.sh attached <installed sealed.env>" >&2; return 1; }
  local dir data lock p fd t n=0 unreadable=0 ino
  dir=$(envval "$env" SEALED_DIR)
  [ -n "$dir" ] || { echo "attached: SEALED_DIR is not set in $env" >&2; return 1; }
  data=$dir/data.raw
  [ -d "$PROC" ] && [ -r "$PROC" ] || { echo "attached: cannot read $PROC" >&2; return 1; }
  if [ ! -e "$data" ]; then echo "data.raw: missing ($data)"; return 0; fi
  data=$(readlink -f "$data")
  echo "data.raw: $data"
  for p in "$PROC"/[0-9]*; do
    [ -d "$p" ] || continue
    if [ ! -r "$p/fd" ]; then [ -e "$p/fd" ] && unreadable=$((unreadable + 1)); continue; fi
    for fd in "$p"/fd/*; do
      [ -L "$fd" ] || continue
      t=$(readlink "$fd" 2>/dev/null) || continue
      [ "$t" = "$data" ] || continue
      echo "held by: pid ${p##*/} $(tr -d '\n' < "$p/comm" 2>/dev/null || echo '?')"
      n=$((n + 1)); break
    done
  done
  echo "processes with data.raw open: $n"
  # The flock file beside it (launch-guest.sh): held when /proc/locks lists a lock on its inode. Read only.
  lock=$dir/data.raw.lock
  if [ ! -e "$lock" ]; then
    echo "flock file: none"
  elif [ ! -r "$PROC/locks" ]; then
    echo "attached: cannot read $PROC/locks" >&2; return 1
  else
    ino=$(stat -c %i "$lock")
    if awk -v i="$ino" '{ n = split($6, a, ":"); if (a[n] == i) f = 1 } END { exit !f }' "$PROC/locks"; then
      echo "flock file: HELD ($lock)"
    else
      echo "flock file: free ($lock)"
    fi
  fi
  if [ "$unreadable" -gt 0 ]; then echo "attached: $unreadable processes could not be read (run as root)" >&2; return 1; fi
  return 0
}

# ---------------------------------------------------------------- check
# Sets (globals): HOTEL OLD_ENV NEW_ENV SDIR OLD_IMG NEW_IMG OLD_M NEW_M H_NAME H_DIR H_TAP H_HOST_IP H_GUEST_IP
# H_MAC BLOB_FILE. Every refusal exits 1 with one line. Nothing is written but the temp folder.
handover_check() {
  [ "$#" = 5 ] || refuse "usage: check <installed sealed.env> <new sealed.env> <staged image dir> <approval file> <signature file>"
  OLD_ENV=$1; NEW_ENV=$2; local staged=$3 approval=$4 sig=$5
  local t
  # 1. root, tools
  [ "$(id -u)" = 0 ] || refuse "must run as root"
  for t in curl python3 cryptsetup flock; do
    command -v "$t" >/dev/null 2>&1 || refuse "needed tool missing: $t"
  done
  for t in "$OLD_ENV" "$NEW_ENV" "$approval" "$sig"; do
    [ -r "$t" ] || refuse "cannot read $t"
  done
  HOTEL=$(envval "$OLD_ENV" SEALED_NAME)
  [[ "$HOTEL" =~ ^[a-z0-9][a-z0-9-]{0,58}$ ]] || refuse "SEALED_NAME in the installed sealed.env is missing or not valid"
  SDIR=$(envval "$OLD_ENV" SEALED_DIR)
  [ -n "$SDIR" ] || refuse "SEALED_DIR is not set in the installed sealed.env"
  # 2. locked hotel
  [ ! -e "$ETC_CATHEDRAL/restart-lock-$HOTEL.env" ] || refuse "key handover is not built for a locked hotel yet ($HOTEL)"
  # 3. the switch, installed and new
  [ "$(envval "$OLD_ENV" SEALED_ROOM_KEY_HANDOVER)" = 1 ] || refuse "SEALED_ROOM_KEY_HANDOVER is not 1 in the installed sealed.env"
  [ "$(envval "$NEW_ENV" SEALED_ROOM_KEY_HANDOVER)" = 1 ] || refuse "SEALED_ROOM_KEY_HANDOVER is not 1 in the new sealed.env"
  # 4. unit, booted image, staged image
  systemctl is-active -q "room-sealed-$HOTEL.service" || refuse "unit room-sealed-$HOTEL.service is not active"
  [ -e "$SDIR/run/booted-image" ] || refuse "run/booted-image is missing ($SDIR/run/booted-image): the old image is not known"
  OLD_IMG=$(readlink -f "$SDIR/run/booted-image")
  [ -d "$staged" ] || refuse "staged image dir is missing: $staged"
  NEW_IMG=$(readlink -f "$staged")
  [ -s "$NEW_IMG/expected-measurement" ] || refuse "staged image has no expected-measurement: $NEW_IMG"
  [ "$NEW_IMG" != "$OLD_IMG" ] || refuse "staged image dir is the same directory as the booted image"
  NEW_M=$(tr -d ' \r\n' < "$NEW_IMG/expected-measurement")
  [ -s "$OLD_IMG/expected-measurement" ] || refuse "booted image has no expected-measurement: $OLD_IMG"
  # 5. a data volume
  local gib; gib=$(envval "$OLD_ENV" SEALED_DATA_GIB)
  { [ -n "$gib" ] && [ "$gib" != 0 ] && [ -f "$SDIR/data.raw" ]; } || refuse "no data volume (SEALED_DATA_GIB 0 or no data.raw): nothing to hand over"
  # 6. leftovers of an earlier run: the operator decides, nothing is deleted here
  H_DIR=$SDIR/handover-h
  BLOB_FILE=$SDIR/handover-blob
  [ ! -e "$SDIR/data-on-new-build" ] || refuse "$SDIR/data-on-new-build exists: an earlier choice is still there; the operator decides (nothing was deleted)"
  [ ! -e "$BLOB_FILE" ] || refuse "blob file $BLOB_FILE exists from an earlier run; the operator decides (nothing was deleted)"
  [ -z "$(envval "$OLD_ENV" SEALED_HANDOVER_BLOB_FILE)" ] || refuse "the installed sealed.env names SEALED_HANDOVER_BLOB_FILE from an earlier run; the operator decides"
  [ ! -e "$H_DIR" ] || refuse "H folder $H_DIR exists from an earlier run; the operator decides (nothing was deleted)"
  TMP=$(mktemp -d "${TMPDIR:-/tmp}/handover-check.XXXXXX")
  # 7. the approval, offline, by the kit's own checker
  handover_check_approval "$approval" "$sig"
  # 8. H's values
  handover_check_h
  # 9. SNP slot: the kit has no read-only check that fits (see the status file); none is written here.
  SLOT_NOTE="not checked (the kit has no read-only SNP slot check; Spock decides)"
}

handover_check_approval() {
  local approval=$1 sig=$2 pub guest_ip body rid chip m verdict now
  pub=$(envval "$OLD_ENV" SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY)
  [[ "$pub" =~ ^[0-9a-f]{64}$ ]] || refuse "SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY is missing or not 64 hex in the installed sealed.env: the pinned approval key cannot be read"
  guest_ip=$(envval "$OLD_ENV" SEALED_GUEST_IP)
  [ -n "$guest_ip" ] || refuse "the old guest's IP (SEALED_GUEST_IP) cannot be read"
  body=$TMP/attestation.json
  curl -sS --fail --max-time "$HTTP_TIMEOUT" --connect-timeout 5 -o "$body" "http://$guest_ip:18090/room/attestation" 2>/dev/null \
    || refuse "the old guest did not answer /room/attestation on http://$guest_ip:18090 (within ${HTTP_TIMEOUT}s)"
  # REPORT_ID, measurement and chip come from the old guest's boot report (report_b64), the same
  # fields the guest itself checks: REPORT_ID 0x140..0x160, measurement 0x90..0xC0, chip 0x1A0..0x1E0.
  # shellcheck disable=SC2016
  read -r rid m chip < <(python3 -I -c '
import base64, json, sys
try:
    r = base64.b64decode(json.load(open(sys.argv[1]))["report_b64"], validate=True)
    if len(r) < 0x1E0 or not any(r[0x140:0x160]):
        raise ValueError
    print(r[0x140:0x160].hex(), r[0x90:0xC0].hex(), r[0x1A0:0x1E0].hex())
except Exception:
    sys.exit(1)' "$body") || refuse "the old guest's attestation has no usable report (REPORT_ID, measurement or chip cannot be read)"
  printf '%s' "$pub" | python3 -I -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' > "$TMP/approval.pub"
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  verdict=$(PYTHONDONTWRITEBYTECODE=1 python3 "$KIT/verify_handover_approval.py" "$approval" "$sig" "$TMP/approval.pub" \
      --hotel "$HOTEL" --own-measurement "$m" --own-report-id "$rid" --successor-measurement "$NEW_M" \
      --chip "$chip" --now "$now" --watermark 0 2>/dev/null) || true
  [ "$verdict" = ok ] || refuse "the approval does not verify offline: ${verdict:-no answer from the checker}"
  OLD_M=$m
}

handover_check_h() {
  H_NAME=$HOTEL-h
  [ "${#H_NAME}" -le 59 ] || refuse "H's name $H_NAME is over 59 bytes (hotel name too long)"
  local v
  for v in SEALED_HANDOVER_TAP SEALED_HANDOVER_HOST_IP SEALED_HANDOVER_GUEST_IP SEALED_HANDOVER_GUEST_MAC; do
    [ -n "$(envval "$NEW_ENV" "$v")" ] || refuse "$v is missing in the new sealed.env (no defaults in v1)"
  done
  H_TAP=$(envval "$NEW_ENV" SEALED_HANDOVER_TAP); H_HOST_IP=$(envval "$NEW_ENV" SEALED_HANDOVER_HOST_IP)
  H_GUEST_IP=$(envval "$NEW_ENV" SEALED_HANDOVER_GUEST_IP); H_MAC=$(envval "$NEW_ENV" SEALED_HANDOVER_GUEST_MAC)
  # Not the hotel's own link (the old env's values, with the kit's defaults).
  [ "$H_TAP" != "$(envval "$OLD_ENV" SEALED_TAP)" ] || refuse "H's tap $H_TAP is the hotel's own tap"
  [ "$H_HOST_IP" != "$(envval "$OLD_ENV" SEALED_HOST_IP)" ] || refuse "H's host IP $H_HOST_IP is the hotel's own host IP"
  [ "$H_GUEST_IP" != "$(envval "$OLD_ENV" SEALED_GUEST_IP)" ] || refuse "H's guest IP $H_GUEST_IP is the hotel's own guest IP"
  [ "$H_MAC" != "$(envval "$OLD_ENV" SEALED_GUEST_MAC)" ] || refuse "H's MAC $H_MAC is the hotel's own MAC"
  ! ip link show "$H_TAP" >/dev/null 2>&1 || refuse "a link named $H_TAP already exists on this host (H's tap)"
  # H's own sealed.env text, in the temp folder only, and the kit's own clash check on it.
  {
    printf 'source %q\n' "$NEW_ENV"   # the new settings first; H's own lines below win
    printf 'SEALED_DIR=%q\n' "$H_DIR"
    printf 'SEALED_NAME=%q\n' "$H_NAME"
    printf 'SEALED_HOTEL_NAME=%q\n' "$HOTEL"
    printf 'SEALED_HANDOVER_MODE=successor\n'
    printf 'SEALED_DATA_GIB=0\n'
    printf 'SEALED_TAP=%q\nSEALED_HOST_IP=%q\nSEALED_GUEST_IP=%q\nSEALED_GUEST_MAC=%q\n' "$H_TAP" "$H_HOST_IP" "$H_GUEST_IP" "$H_MAC"
    # H takes no public port and no cache: no DNAT, so the clash check takes no host lock file.
    printf 'SEALED_MINER=0\nSEALED_GUEST_INGRESS=0\nSEALED_ROOM_IMAGE_CACHE=0\nunset SEALED_HANDOVER_BLOB_FILE\n'
  } > "$TMP/h.env"
  "$KIT/sealed/host-net.sh" clash "$TMP/h.env" >"$TMP/clash.out" 2>&1 \
    || refuse "H's link clashes with another guest or link: $(tr '\n' ' ' < "$TMP/clash.out" | cut -c1-300)"
}

cmd_check() {
  handover_check "$@"
  cat <<EOF
key handover: dry run passed. Nothing was started, stopped or written.
  hotel:               $HOTEL
  old image:           $OLD_IMG
  new image:           $NEW_IMG
  old measurement:     $OLD_M
  new measurement:     $NEW_M
  H name:              $H_NAME
  H folder:            $H_DIR
  H tap, host, guest:  $H_TAP, $H_HOST_IP, $H_GUEST_IP (MAC $H_MAC)
  blob will be:        $BLOB_FILE
  SNP slot:            $SLOT_NOTE
EOF
}

case "${1:-}" in
attached) shift; cmd_attached "$@" ;;
check) shift; cmd_check "$@" ;;
*) echo "usage: sealed-handover-host.sh attached <sealed.env> | check <installed env> <new env> <staged image dir> <approval> <signature>" >&2; exit 1 ;;
esac
