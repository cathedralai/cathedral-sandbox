#!/bin/bash
# Room kit, sealed mode: make this host run ONE sealed hotel (an AMD SEV-SNP
# guest with the room kit inside). Called as: install.sh --sealed sealed.env
#   1. assess: SEV-SNP on, free SNP ASIDs, free disk after the scratch and data disks
#   2. host packages: QEMU (SNP), OVMF AmdSev, mmdebstrap, zstd, cpio
#   3. build the measured guest (build-guest.sh) and compute the expected
#      launch measurement (sev-snp-measure, pinned, in a venv)
#   4. unit room-sealed-<name>.service: host link (host-net.sh) + QEMU
#   5. start, wait for the guest's attestation, save it, compare measurements
# The host Docker daemon and other guests are not touched.
set -euo pipefail
umask 022
KIT=$(cd "$(dirname "$0")/.." && pwd)
ENV_FILE=$(readlink -f "${1:?usage: install-sealed.sh sealed.env}")
# shellcheck disable=SC1090
source "$ENV_FILE"
# shellcheck disable=SC1091
source "$KIT/sealed/guest-constants.sh"
# shellcheck disable=SC1091
source "$KIT/sealed/host-lock.sh"
log() { echo "[sealed] $*"; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
# Same cap as launch-guest.sh and guest-boot.sh, checked before the image build.
[[ "${SEALED_NAME:-}" =~ ^[a-z0-9][a-z0-9-]{0,58}$ ]] || { echo "SEALED_NAME must match ^[a-z0-9][a-z0-9-]{0,58}$ (59 bytes max)" >&2; exit 1; }
UNIT=room-sealed-$SEALED_NAME.service
SNP_MEASURE_VERSION=0.0.12
# Key handover (piece 9): section 4 writes the new sealed.env (SEALED_VCPUS, SEALED_CPU_MODEL: part of the
# measurement line) before the choice is read. When the choice file says handover, keep the installed one as
# sealed.env.before-handover so a rollback puts the old settings back, not only the old image. Read-only
# look at the choice file; the real decision stays in data_volume_new_build. An older copy is overwritten;
# with no installed sealed.env a stale copy is removed (it would not belong to this run).
HANDOVER_ENV_COPY=$SEALED_DIR/sealed.env.before-handover
handover_save_env() {
  local choice=""
  [ -f "$SEALED_DIR/data-on-new-build" ] && choice=$(tr -d ' \r\n' < "$SEALED_DIR/data-on-new-build")
  [ "$choice" = handover ] || return 0
  if [ -f "$SEALED_DIR/sealed.env" ]; then
    cp -p "$SEALED_DIR/sealed.env" "$HANDOVER_ENV_COPY"
  else
    rm -f "$HANDOVER_ENV_COPY"
  fi
}

# ---------------------------------------------------------------- 1. assess
[ "$(cat /sys/module/kvm_amd/parameters/sev_snp 2>/dev/null)" = Y ] || { echo "SEV-SNP is not enabled in kvm_amd" >&2; exit 1; }
[ -c /dev/sev ] || { echo "/dev/sev missing" >&2; exit 1; }
if [ "${SEALED_MINER:-0}" = 1 ]; then
  # Miner hotel: the host holds no hotel key; the control plane installs one in the guest.
  [ -n "${SEALED_HOTEL_KEY_INSTALL_SIGNERS:-}" ] || { echo "SEALED_MINER=1 needs SEALED_HOTEL_KEY_INSTALL_SIGNERS (the control plane install keys)" >&2; exit 1; }
else
  [ -r "$SEALED_API_KEY_FILE" ] || { echo "hotel key file $SEALED_API_KEY_FILE missing (the kit does not make keys)" >&2; exit 1; }
fi
# Dedicated machine: the owner's raw 32-byte Ed25519 public key (launch-guest.sh).
if [ -n "${SEALED_OWNER_PUBKEY_FILE:-}" ]; then
  [ "$(stat -c %s "$SEALED_OWNER_PUBKEY_FILE" 2>/dev/null)" = 32 ] || { echo "SEALED_OWNER_PUBKEY_FILE $SEALED_OWNER_PUBKEY_FILE must hold the 32 raw bytes of an Ed25519 public key" >&2; exit 1; }
fi
# Bootstrap digest (AB#963): checked before the build so a typo never becomes a dark guest.
if [ -n "${SEALED_BOOTSTRAP_SHA256:-}" ]; then
  [ -n "${SEALED_OWNER_PUBKEY_FILE:-}" ] || { echo "SEALED_BOOTSTRAP_SHA256 needs SEALED_OWNER_PUBKEY_FILE" >&2; exit 1; }
  [[ "$SEALED_BOOTSTRAP_SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo "SEALED_BOOTSTRAP_SHA256 must be 64 lowercase hex digits (owner_sign.py --bootstrap-digest)" >&2; exit 1; }
fi
# >>> host lock
# One kit or custom guest lifecycle step per host at a time (AB#1008; spec r9 5.3), taken before the
# first host change and held to the end. Under a roll's host step this checks the roll's lock
# instead of taking a second one. While a custom guest holds this hotel (5.10) nothing here runs:
# its return starts the kit itself, never through this installer (11.6).
snp_lock_take install-sealed install-sealed "$SEALED_NAME" - - || exit 1
trap snp_lock_release EXIT
if HOLD=$(snp_hold_marker "$SEALED_DIR"); then
  echo "custom_guest_held: launch=${HOLD#* } state=${HOLD%% *}: a custom guest holds $SEALED_NAME ($SEALED_DIR/custom-guest.hold). install-sealed.sh changes nothing until its return finishes." >&2
  exit 1
fi
# <<< host lock
# Several guests on one host (AB#432): a /30 another interface or hotel uses,
# or a move of this hotel's link while its guest runs, stops here: before the
# 10 to 20 minute build and before any installed file changes.
"$KIT/sealed/host-net.sh" clash "$ENV_FILE" || exit 1
mkdir -p "$SEALED_DIR/images" "$SEALED_DIR/run"
FREE_GIB=$(( $(df -B1 --output=avail "$SEALED_DIR" | tail -1) / 1073741824 ))
HAVE_GIB=0; [ -f "$SEALED_DIR/scratch.raw" ] && HAVE_GIB=$(( $(du -B1 "$SEALED_DIR/scratch.raw" | cut -f1) / 1073741824 ))
DATA_GIB=${SEALED_DATA_GIB:-0}
HAVE_DATA_GIB=0; [ -f "$SEALED_DIR/data.raw" ] && HAVE_DATA_GIB=$(( $(du -B1 "$SEALED_DIR/data.raw" | cut -f1) / 1073741824 ))
LEFT=$(( FREE_GIB - (SEALED_SCRATCH_GIB - HAVE_GIB) - (DATA_GIB - HAVE_DATA_GIB) ))
log "free ${FREE_GIB} GiB; after a full ${SEALED_SCRATCH_GIB} GiB scratch and ${DATA_GIB} GiB data disk: ${LEFT} GiB (minimum ${SEALED_MIN_HOST_FREE_GIB})"
[ "$LEFT" -ge "$SEALED_MIN_HOST_FREE_GIB" ] || { echo "not enough disk: lower SEALED_SCRATCH_GIB or SEALED_DATA_GIB" >&2; exit 1; }
# Host image cache (SEALED_ROOM_IMAGE_CACHE=1, image-cache.sh): it never takes the host under the
# floor above (its guard shrinks or stops it), so it is not a reason to refuse an install. Say
# when the full cap does not fit beside the floor: the cache then stays smaller than its cap.
CACHE_CAP_GIB=${SEALED_IMAGE_CACHE_CAP_GIB:-200}
[[ "$CACHE_CAP_GIB" =~ ^[1-9][0-9]{0,4}$ ]] || CACHE_CAP_GIB=200  # image-cache.sh refuses a bad value itself
if [ "${SEALED_ROOM_IMAGE_CACHE:-0}" = 1 ] && [ "$LEFT" -lt $(( SEALED_MIN_HOST_FREE_GIB + CACHE_CAP_GIB )) ]; then
  log "image cache: ${LEFT} GiB left after the disks is under the floor plus the $CACHE_CAP_GIB GiB cap; the cache guard keeps it smaller"
fi
MEM_FREE_GIB=$(( $(awk '/MemAvailable/ {print $2}' /proc/meminfo) / 1048576 ))
systemctl is-active -q "$UNIT" || [ "$MEM_FREE_GIB" -gt $(( SEALED_MEM_GIB + 32 )) ] || { echo "only ${MEM_FREE_GIB} GiB RAM available" >&2; exit 1; }
# The guest guard (sweeper spec PR 6): every running SNP guest at its declared size against what the
# host can back, the KHO scratch and zone min left out. It runs whether the unit is active or not.
# Warn only unless /etc/cathedral/snp-guest-guard.enforce exists: then a larger kit on a full host
# stops here, and a roll that does not grow the kit passes with a warning. Warn only, even a check
# that fails to run never stops an install.
if MEM_CHECK=$(python3 -I "$KIT/vm/vm_capacity.py" check-kit-memory "$ENV_FILE"); then
  log "memory: $MEM_CHECK"
elif [ -e "${VM_CAPACITY_ROOT:-}/etc/cathedral/snp-guest-guard.enforce" ]; then
  exit 1
else
  log "memory: the guest guard check failed; warn only, the install goes on"
fi
# Customer VMs on this host (AB#999, VM spec r2 section 9): with the VM host switch on, the disk and
# memory checks also count every VM and every other kit, and this kit's sizes are recorded in the
# host ledger, under its capacity lock, before the build. Without the switch nothing here runs.
# One install of a kit at a time: this install holds the kit's install lock (fd 8) from here to
# its exit, so the env it copies is the env its guest runs, and its confirmed commit drops every
# open record of the kit. A second install of the kit stops at once. VM_LEDGER_ID is this
# install's record; on any exit without the commit it stays (the env may already be copied).
VM_LEDGER_ID=""
VM_LEDGER_COMMITTED=0
VM_LEDGER_COMMIT_FAILED=0
KIT_INSTALL_LOCK=""
vm_ledger_on_exit() {
  if [ -n "$VM_LEDGER_ID" ] && [ "$VM_LEDGER_COMMIT_FAILED" = 1 ]; then
    echo "sealed: VM host ledger: commit failed for install $VM_LEDGER_ID of $SEALED_NAME (the guest was verified); the kit's records stay until a confirmed install of $SEALED_NAME (vm-ctl.sh capacity lists them)" >&2
  elif [ -n "$VM_LEDGER_ID" ] && [ "$VM_LEDGER_COMMITTED" != 1 ]; then
    echo "sealed: VM host ledger: install $VM_LEDGER_ID of $SEALED_NAME was not confirmed; its record stays until a confirmed install of $SEALED_NAME (vm-ctl.sh capacity lists it)" >&2
  fi
  # Unlock, not only close: a process this install started may still hold the descriptor.
  [ -z "$KIT_INSTALL_LOCK" ] || flock -u 8 2>/dev/null || true
}
if [ -e "${VM_CAPACITY_ROOT:-}/etc/cathedral/snp-vm-host.json" ]; then
  trap 'vm_ledger_on_exit; snp_lock_release' EXIT
  KIT_INSTALL_LOCK="${VM_CAPACITY_ROOT:-}/run/lock/cathedral-kit-$SEALED_NAME.install.lock"
  mkdir -p "${KIT_INSTALL_LOCK%/*}"
  exec 8>"$KIT_INSTALL_LOCK"
  if ! flock -n 8; then
    echo "sealed: another install of $SEALED_NAME is running on this host (it holds $KIT_INSTALL_LOCK); this one stops. Re-run it after that install has finished." >&2
    exit 1
  fi
  VM_LEDGER_ID=$(python3 -I "$KIT/vm/vm_capacity.py" assess-kit "$ENV_FILE") || exit 1
fi

# ---------------------------------------------------------------- 2. host packages
need=()
command -v qemu-system-x86_64 >/dev/null || need+=(qemu-system-x86)
[ -f "$SEALED_OVMF" ] || need+=(ovmf)
command -v mmdebstrap >/dev/null || need+=(mmdebstrap)
command -v zstd >/dev/null || need+=(zstd)
command -v cpio >/dev/null || need+=(cpio)
python3 -c 'import venv' 2>/dev/null && python3 -c 'import ensurepip' 2>/dev/null || need+=(python3-venv)
# The roll guard reads the data volume's owner token on the host (data_volume_owner_id).
{ [ "${SEALED_DATA_GIB:-0}" = 0 ] || command -v cryptsetup >/dev/null; } || need+=(cryptsetup-bin)
if [ ${#need[@]} -gt 0 ]; then
  log "apt install ${need[*]}"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${need[@]}"
fi
# An apt upgrade must never restart this host's guests (2 Dec 2026: 46 rooms ended). Sourced here, after the
# host lock and the custom guest refusal, so a refused install changes nothing.
# shellcheck disable=SC1091
source "$KIT/lib/needrestart-conf.sh"
write_needrestart_conf || { echo "could not write the needrestart config" >&2; exit 1; }
qemu-system-x86_64 -object help | grep -qx '  sev-snp-guest' || { echo "this QEMU has no sev-snp-guest" >&2; exit 1; }
# Not every release ships the AmdSev build in the ovmf package. Check before
# the 10 to 20 minute guest build, not after it.
[ -f "$SEALED_OVMF" ] || { echo "no AmdSev firmware at $SEALED_OVMF after apt; install ovmf-amdsev or set SEALED_OVMF" >&2; exit 1; }

# ---------------------------------------------------------------- 3. build + expected measurement
PREV_IMG=$(readlink -f "$SEALED_DIR/images/current" 2>/dev/null || true)
if [ "${SEALED_SKIP_BUILD:-0}" != 1 ] || [ ! -e "$SEALED_DIR/images/current" ]; then
  "$KIT/sealed/build-guest.sh" "$ENV_FILE"
fi
IMG=$(readlink -f "$SEALED_DIR/images/current")
[ -x "$SEALED_DIR/venv/bin/sev-snp-measure" ] || {
  python3 -m venv "$SEALED_DIR/venv"
  "$SEALED_DIR/venv/bin/pip" install -q "sev-snp-measure==$SNP_MEASURE_VERSION"
}
EXPECTED=$("$SEALED_DIR/venv/bin/sev-snp-measure" --mode snp --vcpus "$SEALED_VCPUS" --vcpu-type "$SEALED_CPU_MODEL" \
  --ovmf "$IMG/OVMF.amdsev.fd" --kernel "$IMG/vmlinuz" --initrd "$IMG/initrd.cpio.zst" --append "$(cat "$IMG/cmdline")")
echo "$EXPECTED" > "$IMG/expected-measurement"
log "expected measurement $EXPECTED"

# ---------------------------------------------------------------- 4. unit
install -m 0755 "$KIT/sealed/host-net.sh" "$KIT/sealed/launch-guest.sh" "$KIT/sealed/sealed-guest-ctl.sh" -t "$SEALED_DIR/"
# Host image cache before the guest starts: host-net.sh opens its ports and the guest's measured
# room.env names it. A failure here never stops the install: the guest then pulls as before.
if [ "${SEALED_ROOM_IMAGE_CACHE:-0}" = 1 ]; then
  "$KIT/sealed/image-cache.sh" install "$ENV_FILE" \
    || log "image cache: install FAILED; the hotel still installs and pulls every image as before (see the lines above)"
fi
install -m 0644 "$KIT/sealed/guest-constants.sh" "$KIT/sealed/host-lock.sh" -t "$SEALED_DIR/"
handover_save_env
# A rerun may pass the installed copy itself.
[ "$ENV_FILE" -ef "$SEALED_DIR/sealed.env" ] || install -m 0600 "$ENV_FILE" "$SEALED_DIR/sealed.env"
"$KIT/sealed/write-units.sh" "$SEALED_DIR/sealed.env"
systemctl enable -q --now "${UNIT%.service}-net.timer"

# ---------------------------------------------------------------- 5. start and check
# A restart ends every room in the guest (a new guest, a new measurement
# unless the build was skipped). Refuse while rooms are live.
# Locked hotels (/etc/cathedral/restart-lock-<name>.env) go through sealed-guest-ctl
# and never honour SEALED_RESTART_WITH_ROOMS.
SEALED_CTL=${SEALED_CTL:-$KIT/sealed/sealed-guest-ctl.sh}
sealed_hotel_locked() { [ -f "${ROOM_DESTDIR:-}/etc/cathedral/restart-lock-$SEALED_NAME.env" ]; }
sealed_guest_ctl() { "$SEALED_CTL" "$SEALED_NAME" "$1"; }
sealed_unit() {
  # $1 = stop | start | restart | disable-now
  if sealed_hotel_locked; then
    # sealed-guest-ctl has no start action; its restart on a stopped unit skips the rooms check and
    # ends in systemctl start, so start maps to it.
    if [ "$1" = start ]; then sealed_guest_ctl restart; else sealed_guest_ctl "$1"; fi
  else
    case "$1" in
      stop) systemctl stop "$UNIT" ;;
      start) systemctl start "$UNIT" ;;
      restart) systemctl restart "$UNIT" ;;
      disable-now) systemctl disable --now "$UNIT" ;;
      *) echo "sealed: sealed_unit: bad action $1" >&2; exit 2 ;;
    esac
  fi
}
refuse_sealed_restart_with_rooms() {
  systemctl is-active -q "$UNIT" || return 0
  if sealed_hotel_locked; then
    if [ "${SEALED_RESTART_WITH_ROOMS:-0}" = 1 ]; then
      echo "sealed: SEALED_RESTART_WITH_ROOMS is refused on a locked hotel ($SEALED_NAME)" >&2
      exit 1
    fi
    sealed_guest_ctl check || exit 1
    return 0
  fi
  [ "${SEALED_RESTART_WITH_ROOMS:-0}" = 1 ] && return 0
  if [ "${SEALED_MINER:-0}" = 1 ]; then
    # The host holds no hotel key, and the guest's plain HTTP port answers
    # nothing but the attestation, so the host cannot count rooms.
    echo "sealed: miner hotel: the host holds no hotel key, so live rooms cannot be counted; drain the hotel through the control plane, then set SEALED_RESTART_WITH_ROOMS=1" >&2
    exit 1
  fi
  local live
  live=$(curl -fsS -m 10 -H @<(printf 'Authorization: Bearer %s\n' "$(tr -d ' \r\n' < "$SEALED_API_KEY_FILE")") \
    "http://$SEALED_GUEST_IP:18090/v1/sandboxes" 2>/dev/null | python3 -c 'import json,sys;print(len(json.load(sys.stdin).get("sandboxes",[])))' 2>/dev/null || echo "?")
  if [ "$live" = "?" ]; then
    echo "sealed: the hotel API on $SEALED_GUEST_IP did not answer, so live rooms cannot be counted; set SEALED_RESTART_WITH_ROOMS=1 to go on" >&2
    exit 1
  fi
  if [ "$live" -gt 0 ]; then
    echo "sealed: $live live room(s); a restart ends them with no delete receipt. Wait, or set SEALED_RESTART_WITH_ROOMS=1." >&2
    exit 1
  fi
}
# The data volume's key is bound to the build's launch identity (measurement,
# policy and HOST_DATA), so a new build cannot open the volume an older build
# made. Decide ownership from the launch identity recorded in the volume's own
# LUKS token, not a side file, and never drop or strand workspaces without the
# operator saying which (docs/SEALED_DATA_VOLUME.md).
SEALED_DATA_POLICY=0x30000   # must match the policy in launch-guest.sh
# Key handover run (HANDOVER_USED=1) that is not confirmed: put the old build back. data.raw is never
# moved, copied or deleted here (a handover run has no data.raw.prev); the old build opens its slot 0.
# Set by data_volume_new_build / the checks below; HANDOVER_WHY names what failed (one log line).
HANDOVER_USED=0
HANDOVER_OK=0
HANDOVER_NEW_ID=""
HANDOVER_OLD_IMG=""   # the image the old build runs; set before HANDOVER_USED=1 (the rollback links it back)
HANDOVER_WHY="the run ended before the handover was confirmed"
# The rollback must know the old image. A caller (roll.sh apply, the host script) may have linked
# images/current to the new image already, so PREV_IMG can equal IMG. The unit's own run folder names
# the image the running guest booted (launch-guest.sh writes run/booted-image); another guest with its own
# SEALED_RUN_DIR never overwrites it. Fallback: PREV_IMG when it differs from IMG. Called before HANDOVER_USED=1.
handover_find_old_img() {
  HANDOVER_OLD_IMG=$(readlink -f "$SEALED_DIR/run/booted-image" 2>/dev/null || true)
  { [ -n "$HANDOVER_OLD_IMG" ] && [ -d "$HANDOVER_OLD_IMG" ]; } || HANDOVER_OLD_IMG=$(readlink -f "${PREV_IMG:-}" 2>/dev/null || true)
  if [ -z "$HANDOVER_OLD_IMG" ] || [ ! -d "$HANDOVER_OLD_IMG" ] || [ "$HANDOVER_OLD_IMG" = "$(readlink -f "$IMG")" ]; then
    echo "key handover: cannot tell the old build's image; nothing was started" >&2
    return 1
  fi
}
handover_rollback_on_exit() {
  [ "$HANDOVER_USED" = 1 ] && [ "$HANDOVER_OK" = 0 ] || return 0
  local started=1
  sealed_unit stop 2>/dev/null || true
  ln -sfn "$HANDOVER_OLD_IMG" "$SEALED_DIR/images/current" || true
  if [ -f "$HANDOVER_ENV_COPY" ]; then
    # The old settings (and with them no blob line) come back, and the units are written from them again.
    # The host scripts (launch-guest.sh, host-net.sh, sealed-guest-ctl.sh) stay the new kit's, as on the
    # "measurement differs" path.
    mv -f "$HANDOVER_ENV_COPY" "$SEALED_DIR/sealed.env" || true
    "$KIT/sealed/write-units.sh" "$SEALED_DIR/sealed.env" >/dev/null 2>&1 \
      || log "data volume: handover rollback: write-units.sh failed on the old sealed.env; check $UNIT"
  else
    data_volume_handover_blob_clear 2>/dev/null || true
  fi
  sealed_unit start >/dev/null 2>&1 || started=0
  if [ "$started" = 1 ]; then
    log "data volume: handover NOT confirmed ($HANDOVER_WHY); the old image $(basename "$HANDOVER_OLD_IMG") is current again and the old build was started again (data.raw untouched)"
  else
    log "data volume: handover NOT confirmed ($HANDOVER_WHY); the old image $(basename "$HANDOVER_OLD_IMG") is current again but the old build could NOT be started again: start $UNIT by hand (data.raw untouched)"
  fi
}
DATA_RESET=0
DATA_ROLL_OK=0
data_volume_restore_on_exit() {
  # A reset roll is reversible until the new build's measurement checks: stop the
  # guest, discard the fresh empty volume, and put the owner's volume back.
  if [ "$DATA_RESET" = 1 ] && [ "$DATA_ROLL_OK" = 0 ] && [ -f "$SEALED_DIR/data.raw.prev" ]; then
    sealed_unit stop 2>/dev/null || true
    rm -f "$SEALED_DIR/data.raw"
    mv -f "$SEALED_DIR/data.raw.prev" "$SEALED_DIR/data.raw"
    log "data volume: roll not confirmed; restored the owner's volume from data.raw.prev"
  fi
  # A handover run is another choice than a reset roll: this does nothing unless HANDOVER_USED=1 and not HANDOVER_OK.
  handover_rollback_on_exit
}
# The owner record goes last, just before the lock is released with this process. With the VM
# host ledger, its exit step runs before that, after the volume is back.
if [ -n "${VM_LEDGER_ID:-}" ]; then
  trap 'data_volume_restore_on_exit; vm_ledger_on_exit; snp_lock_release' EXIT
else
  trap 'data_volume_restore_on_exit; snp_lock_release' EXIT
fi
data_volume_launch_id() { # launch id of the build we are about to start: <host_data hex>
  python3 -c 'import hashlib,sys; print(hashlib.sha256((":".join(sys.argv[1:4])).encode()).hexdigest())' \
    "$EXPECTED" "$SEALED_DATA_POLICY" "$1"
}
data_volume_owner_id() { # the launch id in data.raw's token, or empty. $1 = the new build's launch id
  # Owner = ANY entry of the token's slots map (after a key handover the successor's key sits in
  # slot "1"). When one entry is the new build's id, that id is printed; otherwise slot "0"'s id,
  # as before (it only goes into the message). A token with one slot gives the same answer as before.
  cryptsetup token export --token-id 0 "$SEALED_DIR/data.raw" 2>/dev/null | python3 -c 'import json,sys
try:
    t=json.load(sys.stdin)
    if t.get("type")!="cathedral-sealed-data":
        print("")
    else:
        slots=t.get("slots",{})
        want=sys.argv[1]
        hit=[v["launch_id"] for v in slots.values() if isinstance(v,dict) and isinstance(v.get("launch_id"),str) and v["launch_id"]==want] if want else []
        print(want if hit else slots.get("0",{}).get("launch_id",""))
except Exception:
    print("")' "${1:-}" 2>/dev/null || true
}
# SEALED_HANDOVER_BLOB_FILE for launch-guest.sh, which reads the installed sealed.env: set the one
# line there (replace an old one), same mode and owner as that file. It is removed again by
# data_volume_handover_blob_clear (this task: after the new build's measurement matches).
data_volume_handover_blob_set() { # $1 = blob file
  local env=$SEALED_DIR/sealed.env tmp
  tmp=$(mktemp "$SEALED_DIR/.sealed.env.XXXXXX") || return 1
  { grep -v '^SEALED_HANDOVER_BLOB_FILE=' "$env" || true; printf 'SEALED_HANDOVER_BLOB_FILE=%q\n' "$1"; } > "$tmp" \
    && chmod --reference="$env" "$tmp" && mv -f "$tmp" "$env" || { rm -f "$tmp"; return 1; }
}
data_volume_handover_blob_clear() {
  local env=$SEALED_DIR/sealed.env tmp
  tmp=$(mktemp "$SEALED_DIR/.sealed.env.XXXXXX") || return 1
  { grep -v '^SEALED_HANDOVER_BLOB_FILE=' "$env" || true; } > "$tmp" \
    && chmod --reference="$env" "$tmp" && mv -f "$tmp" "$env" || { rm -f "$tmp"; return 1; }
}
# Confirm step of a handover run: the guest writes its token entry only after it proved its own key, so the
# volume must now name the new build as an owner. Bounded wait (default 24 x 5 s).
handover_wait_owner() {
  local i steps=${SEALED_HANDOVER_OWNER_WAIT_STEPS:-24}
  for ((i = 0; i <= steps; i++)); do
    [ "$(data_volume_owner_id "$HANDOVER_NEW_ID")" = "$HANDOVER_NEW_ID" ] && return 0
    [ "$i" -lt "$steps" ] && sleep "${SEALED_HANDOVER_OWNER_WAIT_SLEEP:-5}"
  done
  return 1
}
data_volume_new_build() {
  { [ "${SEALED_DATA_GIB:-0}" != 0 ] && [ -f "$SEALED_DIR/data.raw" ]; } || return 0
  local new_hd_b64 new_hd_hex new_id owner_id choice
  # Without the binary the owner id would read as empty, which looks like another build's volume and
  # offers a reset that sets a readable customer volume aside. Stop before any choice instead.
  command -v cryptsetup >/dev/null || {
    echo "sealed: cryptsetup is not installed on this host, so the owner token of $SEALED_DIR/data.raw cannot be read. Nothing was changed and no reset or keep choice is asked. Install it (apt-get install cryptsetup-bin) and re-run." >&2
    exit 1
  }
  choice=""
  [ -f "$SEALED_DIR/data-on-new-build" ] && choice=$(tr -d ' \r\n' < "$SEALED_DIR/data-on-new-build")
  # handover needs a blob that is a file. Checked here, before launch-guest.sh, which would stop on the
  # same bad name with its own two lines. Any other choice (or none) goes on exactly as before.
  # Version 1 of the handover is for unlocked hotels only (the host script refuses a locked one at its start).
  # Nothing has run yet (HANDOVER_USED is 0), so this exit starts no rollback.
  if [ "$choice" = handover ] && sealed_hotel_locked; then
    echo "sealed: key handover is not built for a locked hotel yet" >&2
    exit 1
  fi
  if [ "$choice" = handover ] && { [ -z "${SEALED_HANDOVER_BLOB_FILE:-}" ] || [ ! -f "$SEALED_HANDOVER_BLOB_FILE" ]; }; then
    echo "sealed: choice handover needs SEALED_HANDOVER_BLOB_FILE to name an existing file; nothing was changed." >&2
    exit 1
  fi
  [ "$choice" != handover ] || handover_find_old_img || exit 1
  new_hd_b64=$(LAUNCH_PRINT_HOST_DATA=1 "$SEALED_DIR/launch-guest.sh" "$SEALED_DIR/sealed.env") \
    || { echo "sealed: could not compute the new build's HOST_DATA (launch-guest.sh)" >&2; exit 1; }
  new_hd_hex=$(python3 -c 'import base64,sys;print(base64.b64decode(sys.argv[1]).hex())' "$new_hd_b64")
  new_id=$(data_volume_launch_id "$new_hd_hex")
  owner_id=$(data_volume_owner_id "$new_id")
  [ -n "$owner_id" ] && [ "$owner_id" = "$new_id" ] && return 0   # same launch identity: the new build opens it
  case "$choice" in
    reset)
      if [ -f "$SEALED_DIR/data.raw.prev" ] && [ "${SEALED_DATA_OVERWRITE_PREV:-0}" != 1 ]; then
        echo "sealed: data.raw.prev already exists from an earlier reset roll. Save or remove it, or set SEALED_DATA_OVERWRITE_PREV=1 to overwrite it." >&2
        exit 1
      fi
      # VM host (AB#999): data.raw.prev keeps its blocks while a fresh data.raw grows, so reserve
      # both in the host ledger before anything moves. A refusal here leaves the volume and the
      # running guest as they are.
      if [ -n "${VM_LEDGER_ID:-}" ]; then
        python3 -I "$KIT/vm/vm_capacity.py" assess-kit --install-id "$VM_LEDGER_ID" --data-reset "$ENV_FILE" \
          >/dev/null || exit 1
      fi
      rm -f "$SEALED_DIR/data-on-new-build"
      mv -f "$SEALED_DIR/data.raw" "$SEALED_DIR/data.raw.prev"
      DATA_RESET=1
      log "data volume: new launch identity; the owner's volume is now data.raw.prev (only that build opens it); the new build starts empty. data.raw.prev is restored if this roll is not confirmed."
      ;;
    handover)
      # The new build starts on the same data.raw with the handover blob: no reset, no data.raw.prev.
      # The blob is named by SEALED_HANDOVER_BLOB_FILE (this env file or the caller's environment); checked above.
      data_volume_handover_blob_set "$SEALED_HANDOVER_BLOB_FILE" \
        || { echo "sealed: could not write SEALED_HANDOVER_BLOB_FILE into $SEALED_DIR/sealed.env; nothing else was changed." >&2; exit 1; }
      HANDOVER_USED=1
      HANDOVER_NEW_ID=$new_id
      rm -f "$SEALED_DIR/data-on-new-build"
      log "data volume: handover; the new build starts on the same data.raw with the handover blob (no reset, no data.raw.prev)"
      ;;
    keep)
      rm -f "$SEALED_DIR/data-on-new-build"
      log "data volume: new launch identity; data.raw kept, the new build cannot open it, so workspaces stay on the scratch disk (state locked in health) until a reset or a rekey"
      ;;
    *)
      echo "sealed: the new build cannot open the data volume its current owner made (launch identity ${owner_id:-unknown} vs $new_id): its workspaces would not come back." >&2
      echo "sealed: write the choice to $SEALED_DIR/data-on-new-build (one line), then re-run: reset (set the owner's volume aside as data.raw.prev and start empty) or keep (leave it; workspaces on the scratch disk until a reset or a rekey). The file is consumed by the run that uses it." >&2
      exit 1
      ;;
  esac
}
refuse_sealed_restart_with_rooms
data_volume_new_build
sealed_unit restart
log "guest starting; serial log $SEALED_DIR/run/serial.log"
ATT=$SEALED_DIR/run/attestation.json
rm -f "$ATT"
for _ in $(seq 180); do
  if curl -fsS -m 5 -o "$ATT.part" "http://$SEALED_GUEST_IP:18090/room/attestation" 2>/dev/null; then mv "$ATT.part" "$ATT"; break; fi
  systemctl is-active -q "$UNIT" || { HANDOVER_WHY="the guest stopped"; echo "guest stopped; see journalctl -u $UNIT and the serial log" >&2; exit 1; }
  sleep 5
done
[ -f "$ATT" ] || { HANDOVER_WHY="no attestation after 15 min"; echo "no attestation after 15 min; see the serial log" >&2; exit 1; }
GOT=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["binding"]["measurement"])' "$ATT")
cp "$ATT" "$IMG/attestation-$(date -u +%Y%m%dT%H%M%SZ).json"
if [ "$GOT" = "$EXPECTED" ]; then
  log "measurement matches the build: $GOT"
  # A matching measurement does not prove the rekey worked: a handover run is confirmed only when the
  # volume also names the new build as an owner. Otherwise the EXIT trap puts the old build back.
  if [ "$HANDOVER_USED" = 1 ]; then
    HANDOVER_WHY="the data volume does not name the new build as an owner after the wait"
    handover_wait_owner || { echo "sealed: handover not confirmed: the data volume does not name the new build as an owner" >&2; exit 1; }
    HANDOVER_OK=1
  fi
  # The roll is confirmed: keep the new (empty) data volume and leave the owner's
  # volume as data.raw.prev for the operator to remove once the new build is good.
  DATA_ROLL_OK=1
  # A handover's blob line is for this one boot; a later start must not read it again.
  if [ "$HANDOVER_USED" = 1 ]; then
    data_volume_handover_blob_clear && log "data volume: handover confirmed; SEALED_HANDOVER_BLOB_FILE removed from sealed.env$([ -f "$HANDOVER_ENV_COPY" ] && echo "; the old settings stay in $HANDOVER_ENV_COPY")" \
      || log "data volume: handover confirmed, but SEALED_HANDOVER_BLOB_FILE could not be removed from $SEALED_DIR/sealed.env; remove that line"
  fi
  [ "$DATA_RESET" = 1 ] && log "data volume: reset confirmed; the previous owner's volume is kept at $SEALED_DIR/data.raw.prev (remove it when the new build is vouched for)"
  # A dedicated machine's HOST_DATA names its owner: add it to the broker's sealed_host_data.
  log "$(python3 -c 'import json,sys;b=json.load(open(sys.argv[1]))["binding"];print("tenancy", b.get("tenancy"), "host_data", b["host_data"])' "$ATT")"
  # Boot the guest again at the next host start (an unattended reboot left
  # sealed guests off until a manual start). Only a verified image is enabled.
  systemctl enable -q "$UNIT"
  # VM host (AB#999): the new guest runs from the current sealed.env, which no other install can
  # have changed (this one holds the kit's install lock), so every open record of the kit goes:
  # this install's and any a failed install left. A failed commit keeps them (the exit step logs it).
  if [ -n "${VM_LEDGER_ID:-}" ]; then
    python3 -I "$KIT/vm/vm_capacity.py" commit-kit --install-id "$VM_LEDGER_ID" "$SEALED_DIR/sealed.env" \
      && VM_LEDGER_COMMITTED=1 \
      || VM_LEDGER_COMMIT_FAILED=1
  fi
else
  # Do not serve a guest the operator cannot vouch for, and do not boot it
  # again at the next host start. The previous image is current again.
  log "MEASUREMENT DIFFERS: report $GOT, build $EXPECTED"
  HANDOVER_WHY="the measurement differs"
  # A handover run keeps the unit on and the link to the exit rollback; other runs turn it off.
  [ "$HANDOVER_USED" = 1 ] || sealed_unit disable-now >/dev/null 2>&1 || true
  [ "$HANDOVER_USED" = 1 ] || { [ -n "$PREV_IMG" ] && [ "$PREV_IMG" != "$IMG" ] && ln -sfn "$PREV_IMG" "$SEALED_DIR/images/current"; } || true
  # The EXIT trap restores the owner's data volume from data.raw.prev (it also
  # covers the early exits above, which the old manual restore here did not).
  exit 1
fi
if [ "${SEALED_MINER:-0}" = 1 ]; then
  log "done. miner hotel: HTTPS https://$SEALED_GUEST_IP:${SEALED_MINER_TLS_PORT:-18443} (public port ${SEALED_MINER_PUBLIC_PORT:-9443}), tls_spki_sha256 $(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["binding"].get("tls_spki_sha256"))' "$ATT"), attestation $ATT"
else
  log "done. hotel API (receipts front) http://$SEALED_GUEST_IP:18090, attestation $ATT"
fi
