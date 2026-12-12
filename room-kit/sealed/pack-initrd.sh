#!/bin/bash
# Pack a root directory into a zstd cpio initrd whose bytes depend only on the
# tree contents and SOURCE_DATE_EPOCH, not on build time, checkout time or
# directory order. Sourced by build-guest.sh; also run by the reproducibility test.
# Usage: pack_initrd ROOT_DIR OUT_FILE EPOCH_SECONDS [ZSTD_THREADS]
# ZSTD_THREADS defaults to 0 (all cores), as before. SEALED_REPRO_BUILD=1 passes 1: one
# worker, so the frame layout cannot follow the build host's core count.
pack_initrd() {
  local root=$1 out=$2 epoch=$3 threads=${4:-0}
  [[ "$threads" =~ ^[0-9]+$ ]] || { echo "pack_initrd: ZSTD_THREADS must be a whole number" >&2; return 2; }
  # Every mtime is the epoch: files written by this build get "now", the kit
  # files get the checkout time, and either would change the measurement.
  find "$root" -mindepth 1 \( -path "$root/proc/*" -o -path "$root/sys/*" -o -path "$root/dev/*" \) -prune -o \
    -exec touch -h -d "@$epoch" {} +
  ( cd "$root" && find . -mindepth 1 \( -path './proc/*' -o -path './sys/*' -o -path './dev/*' \) -prune -o -print0 \
    | LC_ALL=C sort -z | cpio --null -o -H newc --reproducible --quiet ) | zstd -q -T"$threads" -10 > "$out"
}
