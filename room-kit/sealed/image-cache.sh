#!/bin/bash
# Host pull-through image cache for sealed hotels (docs/REBOOT_PROOF_IMAGE_STORE.md, phase 1).
# Usage: image-cache.sh install|net|remove|status sealed.env
#
# One cache per host, shared by every sealed hotel on it, one CNCF distribution ("registry")
# process per upstream registry in proxy mode (ghcr.io, Docker Hub), on the HOST disk. The host is
# trusted for nothing but availability: guests pull from it by digest only and dockerd checks every
# byte against its digest; any error makes the guest pull as before.
#   - address: SEALED_IMAGE_CACHE_IP (guest-constants.sh) on a host-only dummy interface, so the
#     cache listens on no public or other private address; ports SEALED_IMAGE_CACHE_PORTS.
#   - firewall: a host INPUT chain drops the cache ports from any source outside the private guest
#     link ranges; host-net.sh opens them per hotel (guest -> cache address, cache ports only).
#   - size: SEALED_IMAGE_CACHE_CAP_GIB (default 200). distribution has no size cap of its own: its
#     scheduler expires proxied content after proxy.ttl and purges stale uploads; image_cache_guard.py
#     (every minute) evicts the least recently read blobs above the cap, and keeps the host's free
#     space above SEALED_MIN_HOST_FREE_GIB after every sealed scratch and data disk is full (the
#     install-sealed.sh rule), stopping the cache when even an empty cache would not.
#   - no login: the cache holds no upstream credential; private images never go through it.
# install is idempotent and never touches a guest, a hotel unit or its link.
set -euo pipefail
umask 022
ACTION=${1:?install|net|remove|status}
ENV_FILE=$(readlink -f "${2:?sealed.env}")
# shellcheck disable=SC1090
source "$ENV_FILE"
HERE=$(dirname "$(readlink -f "$0")")
# shellcheck disable=SC1091
source "$HERE/guest-constants.sh"
log() { echo "[image-cache] $*"; }

REGISTRY_VERSION=3.1.3
REGISTRY_SHA256=f5aab6783c3cadcb8b9631a21455d7fd5c51cc19beccdac810231c39cc6c12be  # registry_3.1.3_linux_amd64.tar.gz
REGISTRY_URL=https://github.com/distribution/distribution/releases/download/v$REGISTRY_VERSION/registry_${REGISTRY_VERSION}_linux_amd64.tar.gz
ROOT=${SEALED_IMAGE_CACHE_DIR:-/srv/cathedral-image-cache}
CAP_GIB=${SEALED_IMAGE_CACHE_CAP_GIB:-200}
HUB_UPSTREAM=${SEALED_IMAGE_CACHE_HUB_UPSTREAM:-https://registry-1.docker.io}
TTL=${SEALED_IMAGE_CACHE_TTL:-336h}
OPT=${ROOM_DESTDIR:-}/opt/cathedral-image-cache
ETC=${ROOM_DESTDIR:-}/etc/cathedral-image-cache
UNITS=${ROOM_DESTDIR:-}/etc/systemd/system
DEV=cathcache0
CHAIN=CATHEDRAL-IMAGE-CACHE
CACHE_USER=cathedral-image-cache
PORTS=$(for e in $SEALED_IMAGE_CACHE_PORTS; do printf '%s,' "${e#*=}"; done); PORTS=${PORTS%,}

[[ "$CAP_GIB" =~ ^[1-9][0-9]{0,4}$ ]] || { echo "SEALED_IMAGE_CACHE_CAP_GIB must be a whole number of GiB" >&2; exit 1; }
[[ "$ROOT" =~ ^/[A-Za-z0-9/._-]+$ ]] || { echo "SEALED_IMAGE_CACHE_DIR must be an absolute path of [A-Za-z0-9/._-]" >&2; exit 1; }
[[ "$HUB_UPSTREAM" =~ ^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[1-9][0-9]{0,4})?$ ]] \
  || { echo "SEALED_IMAGE_CACHE_HUB_UPSTREAM must be an https origin" >&2; exit 1; }
[[ "$TTL" =~ ^[1-9][0-9]{0,4}h$ ]] || { echo "SEALED_IMAGE_CACHE_TTL must be hours, for example 336h" >&2; exit 1; }

upstream_of() { case "$1" in docker.io) echo "$HUB_UPSTREAM" ;; *) echo "https://$1" ;; esac; }

# The cache address and the host firewall chain. Idempotent; the guard runs it each minute,
# because a host firewall reload (ufw) removes the chain as it does the hotel link rules.
net_up() {
  ip link show "$DEV" >/dev/null 2>&1 || ip link add "$DEV" type dummy
  ip addr replace "$SEALED_IMAGE_CACHE_IP/32" dev "$DEV"
  ip link set "$DEV" up
  iptables -N "$CHAIN" 2>/dev/null || iptables -F "$CHAIN"
  iptables -A "$CHAIN" -i lo -j RETURN
  iptables -A "$CHAIN" -s 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 -j RETURN
  iptables -A "$CHAIN" -j DROP
  iptables -C INPUT -d "$SEALED_IMAGE_CACHE_IP" -p tcp -m multiport --dports "$PORTS" -j "$CHAIN" 2>/dev/null \
    || iptables -I INPUT 1 -d "$SEALED_IMAGE_CACHE_IP" -p tcp -m multiport --dports "$PORTS" -j "$CHAIN"
}

write_config() { # write_config <registry> <port>
  local reg=$1 port=$2
  install -d -m 0750 -o "$CACHE_USER" -g "$CACHE_USER" "$ROOT/$reg"
  cat > "$ETC/$reg.yml.part" <<EOF
# Written by image-cache.sh: pull-through cache of $(upstream_of "$reg"), no login.
version: 0.1
log:
  level: info
  accesslog:
    disabled: false
storage:
  filesystem:
    rootdirectory: $ROOT/$reg
  delete:
    enabled: true
  maintenance:
    uploadpurging:
      enabled: true
      age: 24h
      interval: 1h
      dryrun: false
http:
  addr: $SEALED_IMAGE_CACHE_IP:$port
  headers:
    X-Content-Type-Options: [nosniff]
proxy:
  remoteurl: $(upstream_of "$reg")
  ttl: $TTL
EOF
  mv -f "$ETC/$reg.yml.part" "$ETC/$reg.yml"
}

write_units() {
  cat > "$UNITS/cathedral-image-cache-net.service" <<EOF
[Unit]
Description=Sealed hotels: host image cache address and firewall chain
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$OPT/image-cache.sh net $OPT/sealed.env
[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNITS/cathedral-image-cache@.service" <<EOF
[Unit]
Description=Sealed hotels: host pull-through image cache for %i
Requires=cathedral-image-cache-net.service
After=cathedral-image-cache-net.service
[Service]
Type=simple
User=$CACHE_USER
Group=$CACHE_USER
ExecStart=$OPT/registry serve $ETC/%i.yml
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$ROOT/%i
MemoryMax=4G
# Never above a sealed guest: the OOM killer takes the cache first (guests then pull as before).
OOMScoreAdjust=500
[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNITS/cathedral-image-cache-guard.service" <<EOF
[Unit]
Description=Sealed hotels: host image cache size cap and host free-space floor
ConditionPathExists=$ETC/guard.json
[Service]
Type=oneshot
ExecStartPre=$OPT/image-cache.sh net $OPT/sealed.env
ExecStart=/usr/bin/python3 -I $OPT/image_cache_guard.py $ETC/guard.json
EOF
  cat > "$UNITS/cathedral-image-cache-guard.timer" <<EOF
[Unit]
Description=Sealed hotels: host image cache guard (every minute)
[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
[Install]
WantedBy=timers.target
EOF
}

# This hotel's disk plan, for the guard's floor: the guard sums every hotel's on this host.
write_hotel() {
  install -d -m 0755 "$ETC/hotels.d"
  python3 -I - "$ETC/hotels.d/$SEALED_NAME.json" "$SEALED_DIR" "$SEALED_SCRATCH_GIB" "${SEALED_DATA_GIB:-0}" \
    "$SEALED_MIN_HOST_FREE_GIB" <<'EOF'
import json, os, sys
path, sealed_dir, scratch, data, floor = sys.argv[1:]
doc = {"sealed_dir": sealed_dir, "scratch_gib": int(scratch), "data_gib": int(data), "min_host_free_gib": int(floor)}
with open(path + ".part", "w") as f:
    json.dump(doc, f, sort_keys=True)
os.replace(path + ".part", path)
EOF
  python3 -I - "$ETC/guard.json" "$ROOT" "$CAP_GIB" "$ETC/hotels.d" "$ETC/keep.txt" "$SEALED_IMAGE_CACHE_PORTS" <<'EOF'
import json, os, sys
path, root, cap, hotels, keep, ports = sys.argv[1:]
regs = [e.split("=", 1)[0] for e in ports.split()]
doc = {"root": root, "cap_gib": int(cap), "hotels_dir": hotels, "keep_file": keep, "registries": regs,
       "fill_margin_gib": 50, "status_file": "/run/cathedral-image-cache/status.json"}
with open(path + ".part", "w") as f:
    json.dump(doc, f, sort_keys=True)
os.replace(path + ".part", path)
EOF
}

case "$ACTION" in
install)
  [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
  install -d -m 0755 "$OPT" "$ETC" "$ROOT"
  id -u "$CACHE_USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$CACHE_USER"
  if ! { [ -x "$OPT/registry" ] && [ "$(cat "$OPT/registry.version" 2>/dev/null)" = "$REGISTRY_VERSION $REGISTRY_SHA256" ]; }; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    curl -fsSL --retry 3 -o "$tmp/registry.tgz" "$REGISTRY_URL"
    echo "$REGISTRY_SHA256  $tmp/registry.tgz" | sha256sum -c --quiet - \
      || { echo "image cache: registry $REGISTRY_VERSION tarball sha256 does not match the pin" >&2; exit 1; }
    tar -xzf "$tmp/registry.tgz" -C "$tmp" registry
    install -m 0755 "$tmp/registry" "$OPT/registry.part" && mv -f "$OPT/registry.part" "$OPT/registry"
    echo "$REGISTRY_VERSION $REGISTRY_SHA256" > "$OPT/registry.version"
  fi
  install -m 0755 "$HERE/image-cache.sh" "$OPT/image-cache.sh"
  install -m 0755 "$HERE/image_cache_guard.py" "$OPT/image_cache_guard.py"
  install -m 0644 "$HERE/guest-constants.sh" "$OPT/guest-constants.sh"
  # The units run "net" with a copy of the env: only the values above are read from it.
  install -m 0600 "$ENV_FILE" "$OPT/sealed.env"
  [ -f "$ETC/keep.txt" ] || printf '# One manifest digest per line (sha256:...): never evicted with its config and layers.\n' > "$ETC/keep.txt"
  write_hotel
  regs=()
  for entry in $SEALED_IMAGE_CACHE_PORTS; do
    write_config "${entry%%=*}" "${entry#*=}"
    regs+=("cathedral-image-cache@${entry%%=*}.service")
  done
  write_units
  systemctl daemon-reload
  systemctl enable -q --now cathedral-image-cache-net.service
  systemctl restart cathedral-image-cache-net.service
  # A config change restarts the cache; a pull in flight fails and the guest pulls as before.
  systemctl enable -q "${regs[@]}"
  systemctl restart "${regs[@]}"
  systemctl enable -q --now cathedral-image-cache-guard.timer
  log "on: $SEALED_IMAGE_CACHE_IP ports $PORTS, $ROOT, cap $CAP_GIB GiB, registry $REGISTRY_VERSION"
  ;;
net)
  net_up
  ;;
remove)
  # Stops the cache and drops its address and chain. Guests fall back to the normal pull.
  # The cached blobs stay in $ROOT (public, content-addressed); delete them by hand if wanted.
  for entry in $SEALED_IMAGE_CACHE_PORTS; do
    systemctl disable -q --now "cathedral-image-cache@${entry%%=*}.service" 2>/dev/null || true
  done
  systemctl disable -q --now cathedral-image-cache-guard.timer cathedral-image-cache-net.service 2>/dev/null || true
  iptables -D INPUT -d "$SEALED_IMAGE_CACHE_IP" -p tcp -m multiport --dports "$PORTS" -j "$CHAIN" 2>/dev/null || true
  iptables -F "$CHAIN" 2>/dev/null && iptables -X "$CHAIN" 2>/dev/null || true
  ip link del "$DEV" 2>/dev/null || true
  log "off; blobs kept in $ROOT"
  ;;
status)
  cat /run/cathedral-image-cache/status.json 2>/dev/null || echo '{"status": "no guard run yet"}'
  ;;
*)
  echo "usage: image-cache.sh install|net|remove|status sealed.env" >&2; exit 1 ;;
esac
