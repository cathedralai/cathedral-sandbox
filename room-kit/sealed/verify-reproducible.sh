#!/bin/bash
# Check that a sealed hotel image is reproducible and boots with no download (SEC-06, W3-C).
#
#   verify-reproducible.sh sealed.env [WORK_DIR]
#       build the guest twice from nothing with SEALED_REPRO_BUILD=1 (two fresh
#       SEALED_DIRs under WORK_DIR, so no base cache is shared), then compare. Run as root
#       on a build host, as build-guest.sh. WORK_DIR defaults to a new temporary directory.
#   verify-reproducible.sh --compare IMAGE_DIR_A IMAGE_DIR_B
#       compare two image directories already built, for example by two rebuilders on two
#       hosts. Needs no root and no network.
#
# Compared byte for byte: the four files the SNP launch measurement covers (OVMF.amdsev.fd,
# vmlinuz, initrd.cpio.zst, cmdline), manifest.json and packages.lock. Then each image must be
# an offline one: manifest "reproducible.offline_boot", and the measured room.env inside the
# initrd says ROOM_OFFLINE_INSTALL=1. Exit 0 only if all of that holds.
set -euo pipefail
umask 022
SEALED=$(cd "$(dirname "$0")" && pwd)
log() { echo "[sealed-repro] $*"; }
die() { echo "[sealed-repro] $*" >&2; exit 1; }
MEASURED="OVMF.amdsev.fd vmlinuz initrd.cpio.zst cmdline"
COMPARED="$MEASURED manifest.json packages.lock"

# offline_image DIR: the image says it boots offline, in its manifest and in its measured room.env.
offline_image() {
  local dir=$1 env
  python3 -I -c 'import json, sys
m = json.load(open(sys.argv[1]))
sys.exit(0 if (m.get("reproducible") or {}).get("offline_boot") is True else 1)' "$dir/manifest.json" \
    || { echo "[sealed-repro] $dir: manifest.json does not say reproducible.offline_boot (not a SEALED_REPRO_BUILD=1 image)" >&2; return 1; }
  command -v zstd >/dev/null && command -v cpio >/dev/null || { echo "[sealed-repro] needs zstd and cpio to read the initrd" >&2; return 1; }
  env=$(zstd -dc "$dir/initrd.cpio.zst" | cpio -i --quiet --to-stdout opt/room-kit/room.env 2>/dev/null) \
    || { echo "[sealed-repro] $dir: the initrd holds no opt/room-kit/room.env" >&2; return 1; }
  printf '%s\n' "$env" | command grep -qx 'ROOM_OFFLINE_INSTALL=1' \
    || { echo "[sealed-repro] $dir: the measured room.env does not say ROOM_OFFLINE_INSTALL=1" >&2; return 1; }
}

compare() {
  local a=$1 b=$2 f differ=0
  [ -d "$a" ] && [ -d "$b" ] || die "--compare needs two image directories"
  for f in $COMPARED; do
    [ -f "$a/$f" ] && [ -f "$b/$f" ] || { echo "[sealed-repro] missing: $f" >&2; differ=1; continue; }
    if cmp -s "$a/$f" "$b/$f"; then
      log "same: $f $(sha256sum < "$a/$f" | cut -c1-16)"
    else
      echo "[sealed-repro] differs: $f" >&2
      differ=1
    fi
  done
  offline_image "$a" || differ=1
  offline_image "$b" || differ=1
  [ "$differ" = 0 ] || die "not reproducible, or not an offline image (above)"
  log "reproducible: both images have the same measured bytes and boot with no download"
}

if [ "${1:-}" = --compare ]; then
  [ $# = 3 ] || die "usage: verify-reproducible.sh --compare IMAGE_DIR_A IMAGE_DIR_B"
  compare "$2" "$3"
  exit 0
fi

[ $# = 1 ] || [ $# = 2 ] || die "usage: verify-reproducible.sh sealed.env [WORK_DIR] | --compare IMAGE_DIR_A IMAGE_DIR_B"
ENV_FILE=$(readlink -f "$1")
[ -f "$ENV_FILE" ] || die "no sealed.env at $1"
[ "$(id -u)" = 0 ] || die "run as root (build-guest.sh runs mmdebstrap and chroot)"
WORK=${2:-$(mktemp -d /var/tmp/sealed-repro.XXXXXX)}
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
for run in a b; do
  # The copy's last lines win: a fresh SEALED_DIR per run and the reproducible mode on.
  rm -rf "${WORK:?}/$run"
  mkdir -p "$WORK/$run"
  { cat "$ENV_FILE"; echo; echo "SEALED_DIR=$WORK/$run"; echo "SEALED_REPRO_BUILD=1"; } > "$WORK/$run.env"
  log "build $run from nothing in $WORK/$run"
  "$SEALED/build-guest.sh" "$WORK/$run.env"
done
compare "$(readlink -f "$WORK/a/images/current")" "$(readlink -f "$WORK/b/images/current")"
log "builds kept in $WORK"
