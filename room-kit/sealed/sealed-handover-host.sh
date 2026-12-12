#!/bin/bash
# Key handover, the host's side (piece 10, part a): `attached` and `check` only.
#   attached <installed sealed.env>   who holds data.raw (read only)
#   check <installed sealed.env> <new sealed.env> <staged image dir> <approval file> <signature file>
#                                     the dry run: every refusal, one line each, exit 1; all good: the plan, exit 0
#   h-test <the same 5 arguments>     check, then start H (the successor guest) alone, read its measurement, stop it,
#                                     remove its folder. Never calls the old guest's handover routes, never touches data.raw.
#   h-boot-test <installed sealed.env> <new sealed.env> <staged image dir>
#                                     only H's own checks, the host lock, H's start, the measurement compare, ONE
#                                     POST /handover/prepare with an empty JSON body (any HTTP answer = H's front is up;
#                                     the status is printed), then H stopped. No approval, no call to the old guest.
#   carry <the same 5 arguments>      check, h_start, then the carry (function `carry`): challenge on O, prepare on H,
#                                     /handover on O, receive on H, the blob file written, H stopped.
#                                     Exit 0 = blob file on the host and H stopped. Exit 1 = nothing changed on the old
#                                     guest. Exit 3 = the old guest may be or is quiesced: it needs a guest restart
#                                     (runbook key-handover-old-guest.md section 5); this script does NOT restart it.
#   run <the same 5 arguments>        (part c1) check, state folder, H, carry, stop O, proof, then the way back; see below.
#   restore <installed sealed.env>    the way back alone, from the state folder $SDIR/handover-run.
# `check` starts no guest, stops no guest, and writes nothing outside a temp folder it makes itself.
# Parts b (the carry) and c (stop the old guest, proof, installer, cleanup) come later and start with
# handover_check, the same function.
# The carry's seams: HANDOVER_O_URL and HANDOVER_H_URL (replace the base URL of the old guest / of H; the curl options
# of guest_endpoint stay), HANDOVER_O_TIMEOUT (/handover, default 200 s),
# HANDOVER_NONCE_LIFE (default 60 s) and HANDOVER_NONCE_MARGIN (default 5 s).
# Test seams (as in the kit): ROOM_DESTDIR (fake root for /etc), HANDOVER_PROC (default /proc),
# HANDOVER_LAUNCH_GUEST and HANDOVER_HOST_NET (default: the kit's scripts), HANDOVER_H_STEPS and
# HANDOVER_H_STEP (the wait for H: default 36 steps of 5 s = 180 s), HANDOVER_MEMINFO (default $PROC/meminfo).
# H's size: SEALED_HANDOVER_MEM_GIB from the new sealed.env (default 4, integer 2..16) is H's memory; H's scratch is
# the fixed H_SCRATCH_GIB. Memory size is not in the measurement; the vcpus are, so H keeps the new env's vcpus.
# The host lock (host-lock.sh): `h-test` (and the real run later) holds it for its whole life; `check` and `attached`
# take none. H's launch and link scripts run with fd 9 closed, so a killed script never leaves the lock held by H.
set -euo pipefail
umask 077
KIT=$(cd "$(dirname "$0")/.." && pwd)
PROC=${HANDOVER_PROC:-/proc}
MEMINFO=${HANDOVER_MEMINFO:-$PROC/meminfo}
H_SCRATCH_GIB=2        # H mode opens no data volume and has no workspaces: the scratch only takes the encrypted mapping, its tags and logs
H_MEM_MIN=2; H_MEM_MAX=16; H_MEM_DEFAULT=4; H_MEM_HEADROOM_GIB=4
# shellcheck source=host-lock.sh
source "$KIT/sealed/host-lock.sh"
ETC_CATHEDRAL=${ROOM_DESTDIR:-}/etc/cathedral
HTTP_TIMEOUT=10
TMP=""
LAUNCH_GUEST=${HANDOVER_LAUNCH_GUEST:-$KIT/sealed/launch-guest.sh}
HOST_NET=${HANDOVER_HOST_NET:-$KIT/sealed/host-net.sh}
H_STEPS=${HANDOVER_H_STEPS:-36}
H_STEP=${HANDOVER_H_STEP:-5}
H_MADE=0; H_NET=0; H_PID=""; H_START=""; H_MISMATCH=0
BLOB_PART=""   # the half-written blob (temp name) of this run; removed on every exit path

refuse() { echo "key handover: $*" >&2; exit 1; }
# Only what this run made: H (its pid, its link, its folder) and its own temp folder.
cleanup() { h_stop || true; [ "${RUN_STATE_DROP:-0}" != 1 ] || run_state_remove; [ -z "$BLOB_PART" ] || rm -f -- "$BLOB_PART"; [ -z "$TMP" ] || rm -rf -- "$TMP"; snp_lock_release; }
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
  local PROC=${HANDOVER_ATTACHED_PROC:-$PROC}   # test seam: the scan of `run` may read a small fake /proc (H's start time needs the real one)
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
  # 1b. the new sealed.env is another file, for the same hotel and the same folder (the installer overwrites the installed one with it)
  [ ! "$OLD_ENV" -ef "$NEW_ENV" ] || refuse "the new sealed.env is the same file as the installed one ($OLD_ENV): the way back could not tell them apart"
  [ "$(envval "$NEW_ENV" SEALED_NAME)" = "$HOTEL" ] || refuse "SEALED_NAME in the new sealed.env differs from the installed one ($HOTEL)"
  [ "$(envval "$NEW_ENV" SEALED_DIR)" = "$SDIR" ] || refuse "SEALED_DIR in the new sealed.env differs from the installed one ($SDIR)"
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
  RUN_DIR=$SDIR/handover-run
  [ ! -e "$RUN_DIR" ] || refuse "state folder $RUN_DIR exists from an earlier run: run 'sealed-handover-host.sh restore <installed sealed.env>' first (nothing was deleted)"
  TMP=$(mktemp -d "${TMPDIR:-/tmp}/handover-check.XXXXXX")
  # 7. the approval, offline, by the kit's own checker
  handover_check_approval "$approval" "$sig"
  # 8. H's values
  handover_check_h
  # 9. SNP slot: the kit has no read-only check that fits (see the status file); none is written here.
  SLOT_NOTE="not checked; a full host makes H's start fail before the old guest is asked anything"
}

# H's own checks only (h-boot-test): root and tools, the two envs, the staged image, H's folder, then handover_check_h.
# No approval, no unit check, no call to the old guest. Sets what h_start needs (HOTEL OLD_ENV NEW_ENV SDIR NEW_IMG NEW_M H_DIR TMP).
handover_check_h_only() {
  OLD_ENV=$1; NEW_ENV=$2; local staged=$3 t
  [ "$(id -u)" = 0 ] || refuse "must run as root"
  for t in curl python3 cryptsetup flock; do command -v "$t" >/dev/null 2>&1 || refuse "needed tool missing: $t"; done
  for t in "$OLD_ENV" "$NEW_ENV"; do [ -r "$t" ] || refuse "cannot read $t"; done
  HOTEL=$(envval "$OLD_ENV" SEALED_NAME)
  [[ "$HOTEL" =~ ^[a-z0-9][a-z0-9-]{0,58}$ ]] || refuse "SEALED_NAME in the installed sealed.env is missing or not valid"
  SDIR=$(envval "$OLD_ENV" SEALED_DIR)
  [ -n "$SDIR" ] || refuse "SEALED_DIR is not set in the installed sealed.env"
  [ -d "$staged" ] || refuse "staged image dir is missing: $staged"
  NEW_IMG=$(readlink -f "$staged")
  [ -s "$NEW_IMG/expected-measurement" ] || refuse "staged image has no expected-measurement: $NEW_IMG"
  NEW_M=$(tr -d ' \r\n' < "$NEW_IMG/expected-measurement")
  H_DIR=$SDIR/handover-h
  [ ! -e "$H_DIR" ] || refuse "H folder $H_DIR exists from an earlier run; the operator decides (nothing was deleted)"
  TMP=$(mktemp -d "${TMPDIR:-/tmp}/handover-check.XXXXXX")
  handover_check_h
}

handover_check_approval() {
  local approval=$1 sig=$2 pub guest_ip body rid chip m verdict now
  pub=$(envval "$OLD_ENV" SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY)
  [[ "$pub" =~ ^[0-9a-f]{64}$ ]] || refuse "SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY is missing or not 64 hex in the installed sealed.env: the pinned approval key cannot be read"
  [ "$(envval "$NEW_ENV" SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY)" = "$pub" ] \
    || refuse "the new build pins another approval key: H would refuse this approval"
  # The checker needs the python module cryptography: the hotel's own venv (install-sealed.sh) when it has it, else python3.
  local py=python3
  if [ -x "$SDIR/venv/bin/python" ] && "$SDIR/venv/bin/python" -c 'import cryptography' >/dev/null 2>&1; then py=$SDIR/venv/bin/python; fi
  "$py" -c 'import cryptography' >/dev/null 2>&1 \
    || refuse "the approval checker cannot start: the python module cryptography is missing (tried $py)"
  guest_ip=$(envval "$OLD_ENV" SEALED_GUEST_IP)
  [ -n "$guest_ip" ] || refuse "the old guest's IP (SEALED_GUEST_IP) cannot be read"
  body=$TMP/attestation.json
  curl -sS --fail --max-time "$HTTP_TIMEOUT" --connect-timeout 5 -o "$body" "http://$guest_ip:18090/room/attestation" 2>/dev/null \
    || refuse "the old guest did not answer /room/attestation on http://$guest_ip:18090 (within ${HTTP_TIMEOUT}s)"
  guest_endpoint "$body" "$guest_ip" "$OLD_ENV"
  O_URL=$EP_URL; O_OPTS=(${EP_OPTS[@]+"${EP_OPTS[@]}"}); O_DESC=$EP_DESC; O_PIN8=$EP_PIN8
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
  # The running guest must be the booted image: its live measurement equals that image's expected-measurement.
  local booted_m; booted_m=$(tr -d ' \r\n' < "$OLD_IMG/expected-measurement")
  [ "$m" = "$booted_m" ] || refuse "the old guest's live measurement $m is not the booted image's expected-measurement $booted_m"
  printf '%s' "$pub" | python3 -I -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' > "$TMP/approval.pub"
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  verdict=$(PYTHONDONTWRITEBYTECODE=1 "$py" "$KIT/verify_handover_approval.py" "$approval" "$sig" "$TMP/approval.pub" \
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
  # H's memory: small, not the hotel's full size (memory is not in the measurement; vcpus are, and stay).
  H_MEM_GIB=$(envval "$NEW_ENV" SEALED_HANDOVER_MEM_GIB); H_MEM_GIB=${H_MEM_GIB:-$H_MEM_DEFAULT}
  [[ "$H_MEM_GIB" =~ ^([2-9]|1[0-6])$ ]] \
    || refuse "SEALED_HANDOVER_MEM_GIB in the new sealed.env must be an integer from $H_MEM_MIN to $H_MEM_MAX (got '$H_MEM_GIB')"
  local need_gib
  AVAIL_KB=$(awk '$1 == "MemAvailable:" { print $2; exit }' "$MEMINFO" 2>/dev/null) || AVAIL_KB=""
  [[ "$AVAIL_KB" =~ ^[0-9]+$ ]] || refuse "cannot read MemAvailable from $MEMINFO: H's memory cannot be checked"
  need_gib=$((H_MEM_GIB + H_MEM_HEADROOM_GIB))
  [ "$AVAIL_KB" -ge $((need_gib * 1024 * 1024)) ] \
    || refuse "not enough free memory for H: MemAvailable $((AVAIL_KB / 1024 / 1024)) GiB, needed $need_gib GiB (H $H_MEM_GIB GiB + $H_MEM_HEADROOM_GIB GiB left for the guests)"
  # H's own sealed.env text, in the temp folder only, and the kit's own clash check on it.
  {
    cat "$NEW_ENV"; printf '\n'   # the new settings first; H's own lines below win
    printf 'SEALED_DIR=%q\nSEALED_RUN_DIR=%q\nSEALED_SCRATCH_FILE=%q\n' "$H_DIR" "$H_DIR/run" "$H_DIR/scratch.raw"
    printf 'SEALED_NAME=%q\n' "$H_NAME"
    printf 'SEALED_HOTEL_NAME=%q\n' "$HOTEL"
    printf 'SEALED_HANDOVER_MODE=successor\n'
    printf 'SEALED_DATA_GIB=0\n'
    printf 'SEALED_MEM_GIB=%q\nSEALED_SCRATCH_GIB=%q\n' "$H_MEM_GIB" "$H_SCRATCH_GIB"
    printf 'SEALED_TAP=%q\nSEALED_HOST_IP=%q\nSEALED_GUEST_IP=%q\nSEALED_GUEST_MAC=%q\n' "$H_TAP" "$H_HOST_IP" "$H_GUEST_IP" "$H_MAC"
    # H takes no public port and no cache: host-net.sh in successor mode opens the link only (no DNAT, no lock file).
    printf 'SEALED_GUEST_INGRESS=0\nSEALED_ROOM_IMAGE_CACHE=0\nunset SEALED_HANDOVER_BLOB_FILE\n'
  } > "$TMP/h.env"
  "$HOST_NET" clash "$TMP/h.env" >"$TMP/clash.out" 2>&1 \
    || refuse "H's link clashes with another guest or link: $(tr '\n' ' ' < "$TMP/clash.out" | cut -c1-300)"
}

# ---------------------------------------------------------------- H: start, stop, h-test
# report_measurement <attestation json>: the measurement (hex) from the boot report, else nothing.
report_measurement() {
  python3 -I -c '
import base64, json, sys
try:
    r = base64.b64decode(json.load(open(sys.argv[1]))["report_b64"], validate=True)
    if len(r) < 0xC0:
        raise ValueError
    print(r[0x90:0xC0].hex())
except Exception:
    sys.exit(1)' "$1" 2>/dev/null
}

# spki_pin_b64 <attestation json>: the base64 of the 32 bytes of binding.tls_spki_sha256 (64 lower-case hex), else exit 1.
spki_pin_b64() {
  python3 -I -c '
import base64, json, re, sys
try:
    h = json.load(open(sys.argv[1]))["binding"]["tls_spki_sha256"]
    if not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h):
        raise ValueError
    print(base64.b64encode(bytes.fromhex(h)).decode())
except Exception:
    sys.exit(1)' "$1" 2>/dev/null
}

# guest_endpoint <plain attestation json> <guest IP> <env file>: sets EP_URL, EP_OPTS (curl options), EP_DESC, EP_PIN8 for one guest.
# The host is a carrier and is not trusted for secrecy (both guests check each other's reports); the pin only makes sure
# this script talks to the guest whose attestation it read.
# Config hotel (SEALED_MINER not 1): plain http, port 18090. Miner hotel: https on SEALED_MINER_TLS_PORT (default 18443),
# pinned to the attestation's binding.tls_spki_sha256 (curl: -k --pinnedpubkey sha256//<base64>).
guest_endpoint() {
  local att=$1 ip=$2 env=$3 port pin helptext
  EP_OPTS=(); EP_PIN8=""
  if [ "$(envval "$env" SEALED_MINER)" != 1 ]; then
    EP_URL=http://$ip:18090; EP_DESC="plain 18090"; return 0
  fi
  helptext=$({ curl --help all; curl --help; } 2>/dev/null || true)   # a variable, not a pipe: grep -q would end the pipe early (pipefail)
  [[ "$helptext" == *--pinnedpubkey* ]] \
    || refuse "this is a miner hotel and this curl has no --pinnedpubkey support: the guest cannot be pinned (install a newer curl)"
  port=$(envval "$env" SEALED_MINER_TLS_PORT); port=${port:-18443}
  [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$port" -le 65535 ] || refuse "SEALED_MINER_TLS_PORT '$port' is not a TCP port"
  pin=$(spki_pin_b64 "$att") || refuse "the attestation of $ip has no usable binding.tls_spki_sha256 (64 lower-case hex): the guest cannot be pinned"
  EP_PIN8=$(python3 -I -c 'import base64,sys; print(base64.b64decode(sys.argv[1]).hex()[:8])' "$pin")
  EP_URL=https://$ip:$port; EP_OPTS=(-k --pinnedpubkey "sha256//$pin"); EP_DESC="https $port, pinned"
}

# h_starttime <pid>: the kernel start time of the process (field 22 of $PROC/<pid>/stat), read after the LAST ")" so a
# process name with spaces or brackets cannot shift the fields. Prints nothing and fails when it cannot be read or when the
# process is a zombie (state Z or X).
h_starttime() {
  local st rest f
  [ -n "${1:-}" ] && [ -r "$PROC/$1/stat" ] || return 1
  st=$(cat "$PROC/$1/stat" 2>/dev/null) || return 1
  [[ "$st" == *")"* ]] || return 1
  rest=${st##*)}
  # shellcheck disable=SC2086
  set -- $rest
  case "${1:-}" in Z|X) return 1 ;; esac   # a zombie or dead process is gone: only its entry is left, nobody to stop
  f=${20:-}
  [[ "$f" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$f"
}

# h_is_ours <pid>: the pid exists and its start time is the one recorded right after the launch (H_START). The start
# time does not change across exec, and a reused pid has another one, so it is never ours.
h_is_ours() {
  local t
  [ -n "${1:-}" ] && [ -n "${H_START:-}" ] || return 1
  t=$(h_starttime "$1") || return 1
  [ "$t" = "$H_START" ]
}

# h_evidence: when H does not come up, the last lines of its own logs, to stderr, BEFORE the folder is removed.
h_evidence() {
  [ "$H_MADE" = 1 ] || return 0
  if [ -s "$H_DIR/run/launch.log" ]; then echo "key handover: H launch.log (last 20 lines):" >&2; tail -n 20 "$H_DIR/run/launch.log" >&2 || true; fi
  if [ -s "$H_DIR/run/serial.log" ]; then echo "key handover: H serial.log (last 5 lines):" >&2; tail -n 5 "$H_DIR/run/serial.log" >&2 || true; fi
}
# h_fail <message>: evidence, stop, clean up, then refuse (the line names no file that is gone).
h_fail() { h_evidence; h_stop || true; refuse "$1"; }

# h_start: after handover_check. Any failure after the folder was made stops and cleans up (EXIT trap or here).
h_start() {
  local i=0 body hm
  mkdir -m 0700 "$H_DIR" 2>/dev/null || refuse "cannot make the H folder $H_DIR"
  H_MADE=1
  mkdir -m 0700 "$H_DIR/images" "$H_DIR/run"
  ln -s "$NEW_IMG" "$H_DIR/images/current"
  install -m 0600 "$TMP/h.env" "$H_DIR/sealed.env"
  H_NET=1
  "$HOST_NET" up "$H_DIR/sealed.env" 9>&- || h_fail "H's link could not be brought up (host-net.sh up)"
  # The marker BEFORE the launch: a SIGKILL between the launch and h_identity_write leaves state=launching, never no file.
  h_identity_mark || h_fail "H's launch marker could not be written (nothing was launched)"
  setsid "$LAUNCH_GUEST" "$H_DIR/sealed.env" >"$H_DIR/run/launch.log" 2>&1 9>&- < /dev/null &
  H_PID=$!
  H_START=$(h_starttime "$H_PID") || h_fail "H's launch did not start (its start time cannot be read)"
  h_identity_write || h_fail "H's identity file could not be written (a later restore could not find H)"
  body=$TMP/h-attestation.json
  while [ "$i" -lt "$H_STEPS" ]; do
    h_is_ours "$H_PID" || h_fail "H's launch ended before it answered (its last log lines are above; the folder is removed)"
    if curl -sS --fail --max-time "$HTTP_TIMEOUT" --connect-timeout 5 -o "$body" "http://$H_GUEST_IP:18090/room/attestation" 2>/dev/null; then
      hm=$(report_measurement "$body") || h_fail "H answered but its attestation has no usable report"
      [ "$hm" = "$NEW_M" ] || h_fail "H's measurement $hm is not the staged image's expected-measurement $NEW_M"
      H_MEASUREMENT=$hm
      guest_endpoint "$body" "$H_GUEST_IP" "$NEW_ENV"
      H_URL=${HANDOVER_H_URL:-$EP_URL}; H_OPTS=(${EP_OPTS[@]+"${EP_OPTS[@]}"}); H_DESC=$EP_DESC
      return 0
    fi
    i=$((i + 1)); sleep "$H_STEP"
  done
  h_fail "H did not answer /room/attestation on http://$H_GUEST_IP:18090 ($H_STEPS tries; its last log lines are above)"
}

# h_identity_write: right after the launch, H's identity goes to $H_DIR/h-identity (mode 600 in the 700 folder): pid, kernel start
# time, hotel. It survives a SIGKILL of this script, so a later `restore` can still stop H (and only H).
# h_identity_mark (before the launch) writes the same file with pid and start empty and state=launching; h_identity_write
# replaces it with state=running. So the file exists from just before the launch until h_stop removes the folder.
h_identity_put() {
  local f=$H_DIR/h-identity
  ( umask 077; printf 'pid=%s\nstart=%s\nhotel=%s\nstate=%s\n' "$1" "$2" "$HOTEL" "$3" > "$f.part" ) && mv -f -- "$f.part" "$f"
}
h_identity_mark() { h_identity_put "" "" launching; }
h_identity_write() { h_identity_put "$H_PID" "$H_START" running; }

# h_find_unrecorded <hotel>: the pids of live, non-zombie processes that look like H by command line only: H's QEMU
# (-name sealed-<hotel>-h) or H's launch script (it names $H_DIR/sealed.env). Reads $PROC directly (no pgrep -f, whose
# pattern could match this script); this shell and its subshell are skipped. One grep picks candidates (patterns from a
# pipe, never in its own argv, so it cannot match itself); each candidate is then checked exactly.
h_find_unrecorded() {
  local p pid cl found=""
  for p in $(grep -lsaF -f <(printf '%s\n' "$H_DIR/sealed.env" "sealed-$1-h") "$PROC"/[0-9]*/cmdline 2>/dev/null); do
    p=${p%/cmdline}; pid=${p##*/}
    [ "$pid" != "$$" ] && [ "$pid" != "$BASHPID" ] || continue
    h_starttime "$pid" >/dev/null || continue          # gone or a zombie
    cl=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null) || continue
    if [[ "$cl" == *"-name sealed-$1-h "* || "$cl" == *"$H_DIR/sealed.env"* ]]; then found="$found $pid"; fi
  done
  printf '%s\n' "${found# }"
}

# h_identity_load: only when this shell has no H_PID (a restore after a killed run) and the H folder exists. Prints what it did.
# Sets H_PID/H_START when the process is ours. Sets H_MISMATCH=1 when the pid is alive but is not H (nothing is killed).
# Ours = the pid exists, its start time is the recorded one, and its command line is H's QEMU (-name sealed-<hotel>-h) or H's
# launch script (it names $H_DIR/sealed.env, until it execs).
# No file: H was never launched (the marker comes before the launch). state=launching or no pid: H may live without a
# recorded pid; it is looked for by command line, and when one is found nothing is killed (H_MISMATCH=1).
h_identity_load() {
  local f=$H_DIR/h-identity pid="" start="" hotel="" state="" k v t cl seen
  if [ ! -f "$f" ]; then echo "key handover: H has no identity file, so it was never launched; cleaning up its link and folder" >&2; return 0; fi
  while IFS='=' read -r k v; do case "$k" in pid) pid=$v;; start) start=$v;; hotel) hotel=$v;; state) state=$v;; esac; done < "$f"
  if [ "$state" = launching ] || [ -z "$pid" ]; then
    seen=$(h_find_unrecorded "${hotel:-$HOTEL}")
    if [ -z "$seen" ]; then
      echo "key handover: H was being launched but no H process is alive, so it never came up; cleaning up its link and folder" >&2; return 0
    fi
    H_MISMATCH=1; echo "key handover: H identity incomplete: pid $seen looks like H but was never recorded; nothing was killed, the state folder is kept" >&2; return 0
  fi
  if ! [[ "$pid" =~ ^[0-9]+$ && "$start" =~ ^[0-9]+$ && -n "$hotel" ]]; then
    H_MISMATCH=1; echo "key handover: H identity mismatch: $f is unreadable; nothing was killed, the state folder is kept" >&2; return 0
  fi
  if ! t=$(h_starttime "$pid"); then
    echo "key handover: H (pid $pid) is already gone; cleaning up its link and folder" >&2; return 0
  fi
  cl=$(tr '\0' ' ' < "$PROC/$pid/cmdline" 2>/dev/null) || cl=""
  if [ "$t" != "$start" ] || { [[ "$cl" != *"-name sealed-$hotel-h "* ]] && [[ "$cl" != *"$H_DIR/sealed.env"* ]]; }; then
    H_MISMATCH=1; echo "key handover: H identity mismatch: pid $pid is not the H this run started (start time or command line differ); nothing was killed, the state folder is kept" >&2; return 0
  fi
  H_PID=$pid; H_START=$start
  echo "key handover: H (pid $pid) was left running by an earlier run; stopping it" >&2
}

# h_stop: only the pid this run started, then the link, then the folder this run made. Safe to call twice.
h_stop() {
  local i rc=0
  if [ -z "$H_PID" ] && [ "$H_MADE" = 1 ]; then h_identity_load; fi
  if [ "$H_MISMATCH" = 1 ]; then return 1; fi
  if [ -n "$H_PID" ]; then
    local sig; for sig in TERM KILL; do
      h_is_ours "$H_PID" || break
      kill -"$sig" "$H_PID" 2>/dev/null || true
      for i in $(seq 40); do h_is_ours "$H_PID" || break; sleep 0.25; done
    done
    wait "$H_PID" 2>/dev/null || true
    if h_is_ours "$H_PID"; then
      echo "key handover: H (pid $H_PID) did not stop; its link and folder are left for the operator" >&2
      return 1
    fi
    H_PID=""; H_START=""
  fi
  if [ "$H_NET" = 1 ]; then
    "$HOST_NET" down "$H_DIR/sealed.env" 9>&- || { echo "key handover: host-net.sh down failed for H; check the link $H_TAP" >&2; rc=1; }
    H_NET=0
  fi
  if [ "$H_MADE" = 1 ]; then
    case "$H_DIR" in */handover-h) rm -rf -- "$H_DIR" ;; *) echo "key handover: not removing $H_DIR (not a handover-h path)" >&2; rc=1 ;; esac
    H_MADE=0
  fi
  return $rc
}

cmd_h_test() {
  [ "$#" = 5 ] || refuse "usage: h-test <installed sealed.env> <new sealed.env> <staged image dir> <approval file> <signature file>"
  # The host lock first, for the whole life of this command: no install, roll or VM start runs beside H (main shell, fd 9).
  # Part c (the real run): this process is the holder and starts install-sealed.sh as a CHILD without closing fd 9; the
  # exported CATHEDRAL_SNP_LOCK_FD and CATHEDRAL_SNP_LOCK_OWNER make the installer take the inherited path, no second flock.
  [ -r "$1" ] || refuse "cannot read $1"
  snp_lock_take sealed-handover-host h-test "$(envval "$1" SEALED_NAME)" - - || refuse "the host lock was not taken: nothing was started"
  handover_check "$@"
  trap 'h_stop; exit 130' INT
  trap 'h_stop; exit 143' TERM
  h_start
  echo "H measurement: $H_MEASUREMENT"
  echo "H mode front answered"
  h_stop || refuse "H was started and answered, but the stop was not clean (see above)"
  echo "H stopped, link down, folder removed. The old guest was not called; data.raw was not touched."
}

# ---------------------------------------------------------------- the carry (piece 10, part b2)
# Time limit for POST /handover on O. Read from the old guest's code (room-kit/handover_hook.py, room_receipts.py):
# hp.Budget(120) covers the key wrap (20 s), the wait for requests already inside (_GATE_WAIT_S 20), the freeze (20)
# and the stop (60, never over the budget's rest); the close then gets _CLOSE_S 60 and is not cut by the budget.
# So the good path is at most 120 + 60 = 180 s; the limit is 180 + 20 s of slack = 200 s. A failure that rolls back
# (_ROLLBACK_S 800) can take longer: the client then times out, which is exit 3 here (the right answer: unknown).
O_TIMEOUT=${HANDOVER_O_TIMEOUT:-200}
MAX_BODY=60000     # bytes of the /handover body; over it the carry stops before the call (exit 1)
NONCE_LIFE=${HANDOVER_NONCE_LIFE:-60}      # handover_challenge.ChallengeStore ttl
NONCE_MARGIN=${HANDOVER_NONCE_MARGIN:-5}   # the time /handover needs to arrive and be checked
RUNBOOK="docs/runbooks/key-handover-old-guest.md section 5 (guest restart)"

# The one python helper for bodies and answers. Never prints a body, a nonce or a blob: stdout is only a code word or
# nothing. Files are 0600 (umask 077). Modes: challenge | prepare | handover | receive | nonce | wrap | blob | err.
CARRY_PY='
import base64, binascii, json, os, re, sys
mode, a = sys.argv[1], sys.argv[2:]
def rd(p):
    with open(p, "rb") as f: return f.read()
def doc(p):
    d = json.loads(rd(p).decode("utf-8"))
    if not isinstance(d, dict): raise ValueError
    return d
def put(p, obj):
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(json.dumps(obj, separators=(",", ":")).encode())
def cred(ap, sg):
    return {"approval": base64.b64encode(rd(ap)).decode(), "approval_sig": base64.b64encode(rd(sg)).decode()}
try:
    if mode == "challenge":
        put(a[2], cred(a[0], a[1]))
    elif mode == "nonce":
        n = doc(a[0])["nonce"]
        if not re.fullmatch(r"[0-9a-f]{64}", n): raise ValueError
        print(n, end="")
    elif mode == "prepare":
        put(a[3], {"nonce": a[0], **cred(a[1], a[2])})
    elif mode == "handover":   # the fields POST /handover takes (handover_route.FIELDS + OPTIONAL_FIELDS)
        d = doc(a[2]); out = cred(a[0], a[1])
        for k in ("boot_report", "fresh_report", "certs", "successor_pubkey", "nonce", "binding", "statement_sig"):
            if k not in d: print("missing_field"); sys.exit(1)
            out[k] = d[k]
        put(a[3], out)
    elif mode == "receive":
        w = doc(a[1]).get("wrap")
        if not isinstance(w, dict) or not w: print("no_wrap"); sys.exit(1)
        put(a[4], {"nonce": a[0], "wrap": w, **cred(a[2], a[3])})
    elif mode == "blob":       # base64 text of the 97-byte blob, exactly what blob-open reads
        b = doc(a[0])["blob"]
        if len(base64.b64decode(b, validate=True)) != 97: raise ValueError
        fd = os.open(a[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f: f.write(b.encode("ascii") + b"\n")
    elif mode == "err":        # the error code word (and the stage word), nothing else
        d = doc(a[0]); e = d.get("error"); st = d.get("stage")
        ok = lambda v: isinstance(v, str) and re.fullmatch(r"[a-z0-9_]{1,40}", v)
        print((e if ok(e) else "unknown") + (":" + st if ok(st) else ""), end="")
except SystemExit: raise
except Exception:
    print("bad_answer" if mode in ("nonce", "err", "blob") else "build_failed"); sys.exit(1)
'
cpy() { python3 -I -c "$CARRY_PY" "$@"; }

# post <url> <body file> <answer file> <timeout s> [curl option ...]: sets HTTP (the status, 000 = no answer) and CURL_RC. Prints nothing.
# The body is read from the file by curl; nothing of it is in argv. The answer goes to a file.
post() {
  CURL_RC=0
  HTTP=$(curl -sS --max-time "$4" --connect-timeout 5 -o "$3" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
         "${@:5}" --data-binary "@$2" "$1" 2>/dev/null) || CURL_RC=$?
  [[ "$HTTP" =~ ^[0-9]{3}$ ]] || HTTP=000
}
# word <answer file>: the error code word of an answer, or "no_answer_body".
word() { local w; w=$(cpy err "$1" 2>/dev/null) || w=""; echo "${w:-no_answer_body}"; }
now_ms() { date +%s%3N; }

# carry_end: H stopped and removed, the half-written blob removed. Safe to call twice.
carry_end() { h_stop || echo "key handover: H did not stop cleanly (see above); its link and folder are left for the operator" >&2; [ -z "$BLOB_PART" ] || rm -f -- "$BLOB_PART"; BLOB_PART=""; }
# exit 1: nothing changed on the old guest.
# CARRY_RETURN=1 (the `run` command): the fail functions RETURN 1 or 3 and every call in carry() is followed by `|| return $?`.
CARRY_RETURN=0; O_SENT=0; T_O200=""
carry_fail1() { carry_end; echo "key handover: $1; nothing changed on the old guest ($HOTEL); H stopped and removed" >&2; [ "$CARRY_RETURN" = 1 ] && return 1; exit 1; }
# exit 3: the old guest may be or is quiesced.
carry_fail3() {
  carry_end
  if [ "$CARRY_RETURN" = 1 ]; then echo "key handover: $1; the old guest may be or is quiesced: this script restarts it now; H stopped and removed" >&2; return 3; fi
  echo "key handover: $1; the old guest may be or is quiesced: restart unit room-sealed-$HOTEL.service as in $RUNBOOK; this script did not restart it; H stopped and removed" >&2; exit 3
}

# carry <approval file> <signature file>: after handover_check and h_start. Ends with BLOB_FILE on the host and H stopped
# (exit 0 by return), or one clear line and nothing left behind (exit 1 or 3). No retry anywhere.
carry() {
  local approval=$1 sig=$2 o_url h_url t0 nonce w size; local -a o_opts h_opts
  o_url=${HANDOVER_O_URL:-$O_URL}; o_opts=(${O_OPTS[@]+"${O_OPTS[@]}"})
  h_url=$H_URL; h_opts=(${H_OPTS[@]+"${H_OPTS[@]}"})
  [ "$CARRY_RETURN" = 1 ] || trap 'carry_fail1 "interrupted before the old guest was asked for the handover"' INT TERM
  # 1. O: the nonce. The clock for the nonce's life starts before the call (the nonce is born inside it).
  t0=$(now_ms)
  cpy challenge "$approval" "$sig" "$TMP/b-challenge.json" || carry_fail1 "cannot build the challenge request" || return $?
  post "$o_url/handover/challenge" "$TMP/b-challenge.json" "$TMP/a-challenge.json" 15 ${o_opts[@]+"${o_opts[@]}"}
  [ "$HTTP" = 200 ] || carry_fail1 "the old guest refused or did not answer the challenge (HTTP $HTTP, $( [ "$HTTP" = 000 ] && echo "curl $CURL_RC" || word "$TMP/a-challenge.json"))" || return $?
  nonce=$(cpy nonce "$TMP/a-challenge.json") || carry_fail1 "the old guest's challenge answer has no usable nonce" || return $?
  echo "carry: challenge HTTP 200"
  # 2. H: the successor's fields.
  cpy prepare "$nonce" "$approval" "$sig" "$TMP/b-prepare.json" || carry_fail1 "cannot build the prepare request" || return $?
  post "$h_url/handover/prepare" "$TMP/b-prepare.json" "$TMP/a-prepare.json" 15 ${h_opts[@]+"${h_opts[@]}"}
  [ "$HTTP" = 200 ] || carry_fail1 "H's prepare failed (HTTP $HTTP, $( [ "$HTTP" = 000 ] && echo "curl $CURL_RC" || word "$TMP/a-prepare.json"))" || return $?
  echo "carry: prepare HTTP 200"
  # The nonce lives NONCE_LIFE s. Stop BEFORE /handover when too little of it is left: no call, so nothing changed on O.
  if [ $(( $(now_ms) - t0 )) -ge $(( (NONCE_LIFE - NONCE_MARGIN) * 1000 )) ]; then
    carry_fail1 "prepare took too long: the nonce (life ${NONCE_LIFE}s) is too old to send to the old guest; /handover was not called" || return $?
  fi
  # 3. O: the handover. From the first byte sent, the old guest may be quiesced.
  cpy handover "$approval" "$sig" "$TMP/a-prepare.json" "$TMP/b-handover.json" || carry_fail1 "cannot build the handover request (a field of H's prepare answer is missing)" || return $?
  size=$(wc -c < "$TMP/b-handover.json" | tr -d ' ')
  echo "carry: handover body $size bytes"
  [ "$size" -le "$MAX_BODY" ] || carry_fail1 "the /handover body is $size bytes, over the $MAX_BODY limit; /handover was not called" || return $?
  [ "$CARRY_RETURN" = 1 ] || trap 'carry_fail3 "interrupted while the old guest was handing over"' INT TERM
  O_SENT=1   # from the first byte sent the old guest may be quiesced (run's signal handler reads this)
  post "$o_url/handover" "$TMP/b-handover.json" "$TMP/a-handover.json" "$O_TIMEOUT" ${o_opts[@]+"${o_opts[@]}"}
  if [ "$HTTP" = 000 ]; then
    carry_fail3 "the old guest gave no answer to /handover within ${O_TIMEOUT}s (curl $CURL_RC)" || return $?
  elif [ "$HTTP" != 200 ]; then
    w=$(word "$TMP/a-handover.json")
    case "$HTTP:$w" in
      4??:*) carry_fail1 "the old guest refused /handover (HTTP $HTTP, $w); every answer except 200 opens its door for writes again (handover_hook.py hook(), the gate.open() line)" || return $? ;;
      501:*|503:handover_not_ready|503:handover_wrap_failed)
             carry_fail1 "the old guest could not start the handover (HTTP $HTTP, $w); it stopped nothing" || return $? ;;
      *)     carry_fail3 "the old guest answered /handover HTTP $HTTP, $w" || return $? ;;
    esac
  fi
  T_O200=$SECONDS
  echo "carry: handover HTTP 200"
  # 4. H: the blob.
  cpy receive "$nonce" "$TMP/a-handover.json" "$approval" "$sig" "$TMP/b-receive.json" || carry_fail3 "the old guest answered 200 but its answer has no usable wrap" || return $?
  post "$h_url/handover/receive" "$TMP/b-receive.json" "$TMP/a-receive.json" 30 ${h_opts[@]+"${h_opts[@]}"}
  [ "$HTTP" = 200 ] || carry_fail3 "H's receive failed after the old guest's 200 (HTTP $HTTP, $( [ "$HTTP" = 000 ] && echo "curl $CURL_RC" || word "$TMP/a-receive.json"))" || return $?
  echo "carry: receive HTTP 200"
  BLOB_PART=$BLOB_FILE.part.$$
  rm -f -- "$BLOB_PART"
  if ! cpy blob "$TMP/a-receive.json" "$BLOB_PART" || ! mv -f -- "$BLOB_PART" "$BLOB_FILE"; then
    carry_fail3 "the blob could not be written to $BLOB_FILE" || return $?
  fi
  BLOB_PART=""
  # 5. H stopped. The blob is complete and stays even if the stop is not clean.
  [ "$CARRY_RETURN" = 1 ] || trap - INT TERM
  h_stop || carry_fail3 "the blob is written ($BLOB_FILE) but H did not stop cleanly" || return $?
  echo "carry: done. blob file $BLOB_FILE (0600), H stopped and removed. The old guest is quiesced$([ "$CARRY_RETURN" = 1 ] || echo "; this script did not restart it")."
  return 0
}

# POST one empty JSON body to H's /handover/prepare: only the HTTP status is printed (any answer = H's front is up).
cmd_h_boot_test() {
  [ "$#" = 3 ] || refuse "usage: h-boot-test <installed sealed.env> <new sealed.env> <staged image dir>"
  [ -r "$1" ] || refuse "cannot read $1"
  snp_lock_take sealed-handover-host h-boot-test "$(envval "$1" SEALED_NAME)" - - || refuse "the host lock was not taken: nothing was started"
  handover_check_h_only "$@"
  trap 'h_stop; exit 130' INT
  trap 'h_stop; exit 143' TERM
  h_start
  echo "H measurement: $H_MEASUREMENT"
  printf '{}' > "$TMP/b-empty.json"
  post "$H_URL/handover/prepare" "$TMP/b-empty.json" "$TMP/a-empty.json" 15 ${H_OPTS[@]+"${H_OPTS[@]}"}
  [ "$HTTP" != 000 ] || h_fail "H's front gave no HTTP answer to /handover/prepare (curl $CURL_RC; reached by: $H_DESC)"
  echo "H front answered /handover/prepare: HTTP $HTTP ($H_DESC)"
  h_stop || refuse "H was started and answered, but the stop was not clean (see above)"
  echo "H stopped, link down, folder removed. No approval was sent; the old guest was not called; data.raw was not touched."
}

cmd_carry() {
  [ "$#" = 5 ] || refuse "usage: carry <installed sealed.env> <new sealed.env> <staged image dir> <approval file> <signature file>"
  [ -r "$1" ] || refuse "cannot read $1"
  snp_lock_take sealed-handover-host carry "$(envval "$1" SEALED_NAME)" - - || refuse "the host lock was not taken: nothing was started"
  handover_check "$@"
  trap 'h_stop; exit 130' INT
  trap 'h_stop; exit 143' TERM
  h_start
  carry "$4" "$5"
}

# ---------------------------------------------------------------- run: the way back, the stop of O, the proof (part c1)
# State folder $SDIR/handover-run (0700): old-image, old-measurement, sealed.env (copy of the installed one, 0600), stage
# (one word: checked, h-up, carried, o-stopped, proof, flipped, installing, confirm; `done` is only printed, the folder is gone by then). Removed at exit 0, at exit 1 and after
# a confirmed way back. `check` refuses when it exists. Exit codes of `run`: 0 done; 1 refused, nothing changed on O;
# 3 no handover, the old guest was restarted by this script and its old measurement is confirmed; 4 OPERATOR NEEDED.
WRITE_UNITS=${HANDOVER_WRITE_UNITS:-$KIT/sealed/write-units.sh}
STOP_STEPS=${HANDOVER_STOP_STEPS:-60}; STOP_STEP=${HANDOVER_STOP_STEP:-2}      # O's stop: 60 x 2 s = 120 s
RUN_DIR=""; RESTORE_RESULT=""; RUN_STATE_DROP=0   # 1: the EXIT trap removes the state folder (before O was ever asked)
run_stage() { printf '%s\n' "$1" > "$RUN_DIR/stage"; echo "run: stage $1 at ${SECONDS}s"; }
# run_timing_line <T2>: the downtime line. T1 is the old guest's 200 on /handover.
run_timing_line() { if [ -n "$T_O200" ]; then echo "run: old guest answered 200 at ${T_O200}s; a guest answered again at ${1}s; down for $(( $1 - T_O200 )) s"; else echo "run: the old guest never answered 200 on /handover (no downtime counted); a guest answered again at ${1}s"; fi; }
run_state_remove() { case "$RUN_DIR" in */handover-run) rm -rf -- "$RUN_DIR" ;; esac; }

# restore_old <installed sealed.env>: idempotent, safe when nothing was changed. Needs RUN_DIR (the saved old values).
# Sets RESTORE_RESULT to restored | not-restored.
restore_old() {
  local env=$1 old_img old_m saved sdir hotel unit guest_ip i=0 body hm
  saved=$RUN_DIR/sealed.env
  old_img=$(cat "$RUN_DIR/old-image"); old_m=$(cat "$RUN_DIR/old-measurement")
  sdir=$(envval "$saved" SEALED_DIR); hotel=$(envval "$saved" SEALED_NAME); guest_ip=$(envval "$saved" SEALED_GUEST_IP)
  unit=room-sealed-$hotel.service
  RESTORE_RESULT=not-restored
  echo "key handover: the way back: H stopped, old image linked, old settings and units, then the old guest" >&2
  # 1. H stopped (the pid of this run; after a host reboot only its leftover link and folder).
  if [ -z "$H_PID" ] && [ "$H_MADE" = 0 ] && [ -d "$sdir/handover-h" ]; then
    H_DIR=$sdir/handover-h; H_MADE=1; H_NET=1; H_TAP=$(envval "$sdir/handover-h/sealed.env" SEALED_TAP)
  fi
  local h_ok=1
  h_stop || { h_ok=0; echo "key handover: H did not stop cleanly (see above)" >&2; }
  # An H that cannot be proven ours is never killed and nothing else is touched: the operator decides (exit 4, state kept).
  if [ "$H_MISMATCH" = 1 ]; then echo "key handover: restore: not-restored"; return 0; fi
  # 2. the old image is current again
  ln -sfn "$old_img" "$sdir/images/current" || echo "key handover: cannot link $sdir/images/current to the old image" >&2
  # 3. the old settings, and the units from them as the installer does
  if ! cmp -s "$saved" "$env"; then
    install -m 0600 "$saved" "$env.restore.$$" && mv -f -- "$env.restore.$$" "$env" \
      || echo "key handover: cannot put the old sealed.env back at $env" >&2
    "$WRITE_UNITS" "$env" >/dev/null 2>&1 || echo "key handover: write-units.sh failed on the old sealed.env; check $unit" >&2
  fi
  # 4. no blob, no choice
  rm -f -- "$sdir/handover-blob" "$sdir"/handover-blob.part.* "$sdir/data-on-new-build"
  # 5. the old guest: start when the unit is inactive, restart when it runs a quiesced guest
  if systemctl is-active -q "$unit"; then systemctl restart "$unit" || echo "key handover: restart of $unit failed" >&2
  else systemctl start "$unit" || echo "key handover: start of $unit failed" >&2; fi
  # 6. the old measurement, bounded
  body=$RUN_DIR/o-attestation.json
  while [ "$i" -lt "$H_STEPS" ]; do
    if curl -sS --fail --max-time "$HTTP_TIMEOUT" --connect-timeout 5 -o "$body" "http://$guest_ip:18090/room/attestation" 2>/dev/null; then
      hm=$(report_measurement "$body") || hm=""
      rm -f -- "$body"
      if [ "$hm" = "$old_m" ]; then RESTORE_RESULT=restored; break; fi
    fi
    i=$((i + 1)); sleep "$H_STEP"
  done
  # H still running (or its link and folder left) is not a clean way back: the operator decides, the state folder is kept.
  [ "$h_ok" = 1 ] || RESTORE_RESULT=not-restored
  [ "$RESTORE_RESULT" = restored ] || rm -f -- "$body"
  echo "key handover: restore: $RESTORE_RESULT"
}

run_operator_line() { echo "key handover: OPERATOR NEEDED: unit room-sealed-$HOTEL.service, old image $(cat "$RUN_DIR/old-image"), state folder $RUN_DIR, runbook $RUNBOOK" >&2; }

# run_way_back <installed sealed.env> <why>: restore_old, then exit 3 (confirmed) or 4 (operator needed). Never returns.
run_way_back() {
  restore_old "$1"
  if [ "$RESTORE_RESULT" = restored ]; then
    run_state_remove
    run_timing_line "$SECONDS"
    echo "key handover: $2; the old guest was restarted and its old measurement is confirmed (customers saw one guest restart)" >&2
    exit 3
  fi
  run_operator_line
  exit 4
}

# INT or TERM: before O's first byte of /handover: H stopped, state removed, exit 1. After it: the way back.
run_signal() {
  trap '' INT TERM
  if [ "$O_SENT" = 1 ]; then run_way_back "$OLD_ENV" "interrupted after the old guest was asked to hand over"; fi
  h_stop || true; run_state_remove
  echo "key handover: interrupted before the old guest was asked; nothing changed on it" >&2
  exit 1
}

cmd_restore() {
  [ "$#" = 1 ] || refuse "usage: restore <installed sealed.env>"
  [ -r "$1" ] || refuse "cannot read $1"
  [ "$(id -u)" = 0 ] || refuse "must run as root"
  local sdir; sdir=$(envval "$1" SEALED_DIR)
  [ -n "$sdir" ] || refuse "SEALED_DIR is not set in $1"
  RUN_DIR=$sdir/handover-run
  [ -d "$RUN_DIR" ] && [ -r "$RUN_DIR/old-image" ] && [ -r "$RUN_DIR/old-measurement" ] && [ -r "$RUN_DIR/sealed.env" ] \
    || refuse "no state folder $RUN_DIR: there is nothing to restore"
  snp_lock_take sealed-handover-host restore "$(envval "$RUN_DIR/sealed.env" SEALED_NAME)" - - || refuse "the host lock was not taken"
  OLD_ENV=$1; HOTEL=$(envval "$RUN_DIR/sealed.env" SEALED_NAME)
  trap '' INT TERM
  restore_old "$1"
  if [ "$RESTORE_RESULT" = restored ]; then run_state_remove; echo "key handover: the old guest runs again and its old measurement is confirmed; state folder removed"; exit 0; fi
  run_operator_line
  exit 4
}

# run <5 args>: check, lock, state folder, H, carry, stop O, proof, header copy, then run_install (part c2).
cmd_run() {
  [ "$#" = 5 ] || refuse "usage: run <installed sealed.env> <new sealed.env> <staged image dir> <approval file> <signature file>"
  [ -r "$1" ] || refuse "cannot read $1"
  snp_lock_take sealed-handover-host run "$(envval "$1" SEALED_NAME)" - - || refuse "the host lock was not taken: nothing was started"
  SECONDS=0
  handover_check "$@"
  [ -r "$OLD_IMG/expected-measurement" ] && [ -n "$OLD_IMG" ] || refuse "the old image name cannot be read"
  mkdir -m 0700 "$RUN_DIR" || refuse "cannot make the state folder $RUN_DIR"
  printf '%s\n' "$OLD_IMG" > "$RUN_DIR/old-image"; printf '%s\n' "$OLD_M" > "$RUN_DIR/old-measurement"
  RUN_STATE_DROP=1
  install -m 0600 "$1" "$RUN_DIR/sealed.env"
  run_stage checked
  trap 'run_signal' INT TERM
  h_start
  RUN_STATE_DROP=0
  run_stage h-up
  CARRY_RETURN=1
  local rc=0 i=0 out holders
  carry "$4" "$5" || rc=$?
  case "$rc" in
    0) ;;
    1) run_state_remove; exit 1 ;;
    *) run_way_back "$1" "no handover" ;;
  esac
  run_stage carried
  # O's unit stopped on purpose (no Restart=, no mask); the flock of piece 8 refuses a second launch.
  systemctl stop "room-sealed-$HOTEL.service" || run_way_back "$1" "the old guest's unit would not stop"
  while [ "$i" -lt "$STOP_STEPS" ]; do
    out=$(cmd_attached "$1" 2>/dev/null) || out=""
    holders=$(printf '%s\n' "$out" | sed -n 's/^processes with data.raw open: //p')
    if [ "$holders" = 0 ] && ! systemctl is-active -q "room-sealed-$HOTEL.service"; then break; fi
    i=$((i + 1)); sleep "$STOP_STEP"
  done
  [ "$i" -lt "$STOP_STEPS" ] || run_way_back "$1" "the old guest did not stop in time or a process still holds data.raw"
  run_stage o-stopped
  logger -t cathedral-key-handover "hotel $HOTEL old image $(basename "$OLD_IMG"): no holder of data.raw, unit stopped, $(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    || echo "key handover: logger failed; the evidence line was not written" >&2
  run_stage proof
  # The LUKS header copy: the same call the guest uses (sealed-data.sh snapshot_header). Its size is what cryptsetup writes;
  # sealed-data.sh luksFormat sets no --offset and no --luks2-metadata-size, so it is the LUKS2 default.
  cryptsetup luksHeaderBackup "$SDIR/data.raw" --header-backup-file "$RUN_DIR/luks-header" \
    || run_way_back "$1" "the LUKS header copy failed"
  chmod 0600 "$RUN_DIR/luks-header"
  echo "run: LUKS header copy $(stat -c %s "$RUN_DIR/luks-header") bytes, mode $(stat -c %a "$RUN_DIR/luks-header") ($RUN_DIR/luks-header)"
  run_install "$1"
}

# ---------------------------------------------------------------- run: flip, installer, confirm, cleanup (part c2)
INSTALL_KIT=${HANDOVER_INSTALL_KIT:-$KIT}
# The words roll.sh greps for, plus the installer's handover lines.
INSTALL_GREP="expected measurement|measurement matches|MEASUREMENT DIFFERS|no attestation|guest stopped|guest starting|handover"

# run_installer_cmdline: the installer's command line, for the plan and for the run (one place).
run_installer_cmdline() { echo "cd $INSTALL_KIT && SEALED_SKIP_BUILD=1 SEALED_RESTART_WITH_ROOMS=1 SEALED_HANDOVER_BLOB_FILE=$BLOB_FILE ./install.sh --sealed $(readlink -f "$NEW_ENV")"; }

# blob_forms: the blob (base64 text), the base64 of that text and the hex of the bytes, one per line (none when there is no blob).
# Used only as a pattern list: an installer line that carries the blob is never shown and never kept (task 57, found by a test).
blob_forms() {
  local t; [ -s "$BLOB_FILE" ] || return 0
  t=$(tr -d ' \r\n' < "$BLOB_FILE"); [ -n "$t" ] || return 0
  { printf '%s\n' "$t"; printf '%s' "$t" | base64 -w0; echo; printf '%s' "$t" | base64 -d 2>/dev/null | od -An -tx1 -v | tr -d ' \n'; echo; } | sed '/^$/d'
}

# run_install <installed sealed.env>: image, choice, flip, installer (a child, fd 9 open), confirm, cleanup. Exit 0, 3 or 4.
run_install() {
  local env=$1 name new_env i=0 hm="" body holders out ilog rc=0 guest_ip
  name=$(basename "$NEW_IMG"); new_env=$(readlink -f "$NEW_ENV")
  ilog=$RUN_DIR/installer.log
  # The slow part first: the image copy (as ops/roll/roll.sh host_install does), the choice file the installer reads.
  if [ ! -d "$SDIR/images/$name" ]; then
    # Copy under a part name, then rename: a failed copy never leaves a half folder under the final name.
    local part="$SDIR/images/.$name.part.$$"
    if ! cp -a "$NEW_IMG" "$part" || ! mv -T -- "$part" "$SDIR/images/$name"; then
      rm -rf -- "$part"
      run_way_back "$env" "the new image could not be copied to $SDIR/images/$name"
    fi
  fi
  [ "$(tr -d ' \r\n' < "$SDIR/images/$name/expected-measurement" 2>/dev/null)" = "$NEW_M" ] \
    || run_way_back "$env" "$SDIR/images/$name has not the new measurement"
  printf 'handover\n' > "$SDIR/data-on-new-build" || run_way_back "$env" "the choice file could not be written"
  # The flip is the last step before the installer.
  ln -sfn "$name" "$SDIR/images/current" || run_way_back "$env" "images/current could not be linked to the new image"
  run_stage flipped
  run_stage installing
  # The installer is a CHILD: fd 9 (the host lock) stays open, CATHEDRAL_SNP_LOCK_FD and _OWNER are exported by snp_lock_take.
  # SEALED_RESTART_WITH_ROOMS=1 is given here only: after O's 200 and O's stop (the proof), never earlier.
  ( cd "$INSTALL_KIT" && SEALED_SKIP_BUILD=1 SEALED_RESTART_WITH_ROOMS=1 SEALED_HANDOVER_BLOB_FILE="$BLOB_FILE" ./install.sh --sealed "$new_env" ) > "$ilog" 2>&1 || rc=$?
  # Lines that hold the blob (in any of the three shapes) are dropped from the log first: it is printed and may be kept.
  local frc=0; grep -vF -f <(blob_forms) -- "$ilog" > "$ilog.clean" || frc=$?
  [ "$frc" -le 1 ] || echo "key handover: the installer log could not be filtered; it is not shown" > "$ilog.clean"
  mv -f -- "$ilog.clean" "$ilog"
  grep -E "$INSTALL_GREP" "$ilog" | cut -c1-200 || true
  echo "run: installer exit $rc at ${SECONDS}s"
  if [ "$rc" != 0 ]; then
    cp -f -- "$ilog" "$SDIR/handover-installer.log" 2>/dev/null && echo "key handover: the installer log is $SDIR/handover-installer.log" >&2
    run_way_back "$env" "the installer exited $rc"
  fi
  # Confirm before any cleanup: the new guest gives the NEW measurement, and exactly ONE process holds data.raw.
  run_stage confirm   # `done` is never written: the state folder is removed at exit 0, so it could not be read
  guest_ip=$(envval "$env" SEALED_GUEST_IP); body=$RUN_DIR/n-attestation.json
  while [ "$i" -lt "$H_STEPS" ]; do
    if curl -sS --fail --max-time "$HTTP_TIMEOUT" --connect-timeout 5 -o "$body" "http://$guest_ip:18090/room/attestation" 2>/dev/null; then
      hm=$(report_measurement "$body") || hm=""
      [ -z "$hm" ] || break
    fi
    i=$((i + 1)); sleep "$H_STEP"
  done
  rm -f -- "$body"
  [ "$hm" = "$NEW_M" ] || run_way_back "$env" "the new guest's attestation does not give the new measurement (got ${hm:-none})"
  T_NEW=$SECONDS
  out=$(cmd_attached "$env" 2>/dev/null) || out=""
  holders=$(printf '%s\n' "$out" | sed -n 's/^processes with data.raw open: //p')
  [ "$holders" = 1 ] || run_way_back "$env" "${holders:-unknown} processes hold data.raw after the install (expected exactly 1)"
  echo "run: confirmed: the new guest gives $NEW_M; one holder of data.raw"
  # Cleanup: the blob, the header copy, the choice (when the installer left it), the state folder.
  rm -f -- "$BLOB_FILE" "$RUN_DIR/luks-header" "$SDIR/data-on-new-build"
  logger -t cathedral-key-handover "hotel $HOTEL: key handover done: old image $(basename "$OLD_IMG") new image $name new measurement $NEW_M, $(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    || echo "key handover: logger failed; the evidence line was not written" >&2
  run_state_remove
  run_timing_line "$T_NEW"
  echo "key handover: done. Hotel $HOTEL runs image $name; the blob, the header copy and the state folder are removed."
  exit 0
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
  H memory, scratch:   $H_MEM_GIB GiB, $H_SCRATCH_GIB GiB (MemAvailable on the host: $((AVAIL_KB / 1024 / 1024)) GiB)
  H tap, host, guest:  $H_TAP, $H_HOST_IP, $H_GUEST_IP (MAC $H_MAC)
  old guest reached by: $O_DESC${O_PIN8:+ (pin $O_PIN8...)}
  blob will be:        $BLOB_FILE
  SNP slot:            $SLOT_NOTE
The plan of run (stages in order, each printed with the seconds since the start):
  1 checked      this dry run again, the state folder $RUN_DIR (old image, old measurement, a copy of $OLD_ENV)
  2 h-up         H started (successor guest, own link)
  3 carried      challenge on the old guest, prepare on H, /handover on the old guest, receive on H; the blob file; H stopped
  4 o-stopped    the old guest's unit stopped; wait until no process holds data.raw
  5 proof        evidence line (logger -t cathedral-key-handover), LUKS header copy in the state folder
  6 flipped      copy the new image to $SDIR/images/ if it is missing, write the choice file (handover), link images/current to it
  7 installing   the installer, a child with the host lock (fd 9) and its two exported lock settings; log $RUN_DIR/installer.log:
                 $(run_installer_cmdline)
  8 confirm      the new guest's /room/attestation gives $NEW_M and exactly one process holds data.raw
  9 done         remove the blob file, the header copy, the choice file, the state folder; evidence line; release the lock; exit 0
The way back (installer exit not 0, a failed confirm, any step after the old guest's 200): H stopped, images/current to the old
image, the old sealed.env and its units, blob and choice removed, the old guest started or restarted, old measurement $OLD_M
confirmed; exit 3. When that cannot be confirmed: exit 4, OPERATOR NEEDED. Timing lines end with "down for N s".
EOF
}

case "${1:-}" in
attached) shift; cmd_attached "$@" ;;
check) shift; cmd_check "$@" ;;
h-test) shift; cmd_h_test "$@" ;;
h-boot-test) shift; cmd_h_boot_test "$@" ;;
carry) shift; cmd_carry "$@" ;;
run) shift; cmd_run "$@" ;;
restore) shift; cmd_restore "$@" ;;
*) echo "usage: sealed-handover-host.sh attached <sealed.env> | h-boot-test <installed env> <new env> <staged image dir> | check|h-test|carry|run <installed env> <new env> <staged image dir> <approval> <signature>" >&2; exit 1 ;;
esac
