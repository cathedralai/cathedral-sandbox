# API profile "v1": the /v1 sandbox API from cathedral-sandbox.
# A profile is a shell fragment. It must define:
#   PROFILE_DESC          one line
#   profile_exec          prints the ExecStart line of the API unit
#   profile_env           prints extra KEY=VALUE lines for the API unit
#   profile_keys_env      prints the secret env line(s) that carry the API key
# The API must listen on 127.0.0.1:$ROOM_API_PORT and start guests through
# DOCKER_HOST (the room daemon), so every guest runs under runsc.
PROFILE_DESC="/v1 sandbox API (cathedral-sandbox 'sandbox serve', runtime docker on the runsc room daemon)"

# room_api.py applies ROOM_CREATES_PER_MINUTE (the API has no setting for it),
# then runs 'python -m cathedral.cli sandbox serve'.
profile_exec() {
  echo "$ROOM_OPT/venv/bin/python $ROOM_OPT/bin/room_api.py sandbox serve --host 127.0.0.1 --port $ROOM_API_PORT --runtime docker"
}

profile_env() {
  cat <<EOV
PYTHONPATH=$ROOM_OPT/src
CATHEDRAL_SANDBOX_RUNTIME=docker
CATHEDRAL_SANDBOX_QUOTA=$SIZE_QUOTA
CATHEDRAL_SANDBOX_REGION=${ROOM_REGION:-}
CATHEDRAL_ALLOW_PRIVILEGED_DIND=${ROOM_ALLOW_DIND:-0}
CATHEDRAL_DIND_STRICT_IMAGES=${ROOM_DIND_STRICT_IMAGES:-0}
CATHEDRAL_DIND_IMAGE_ALLOWLIST="${ROOM_DIND_IMAGE_ALLOWLIST:-}"
CATHEDRAL_API_URL=http://127.0.0.1:$ROOM_API_PORT
CATHEDRAL_SANDBOX_OWNER=$ROOM_ID
CATHEDRAL_SANDBOX_SWEEP_STALE_BASES=1
CATHEDRAL_SANDBOX_WORK_QUOTA=1
CATHEDRAL_SANDBOX_DISK_BACKGROUND=1
CATHEDRAL_SANDBOX_PULL_POLICY=missing
CATHEDRAL_SANDBOX_GC_PARALLELISM=${ROOM_GC_PARALLELISM:-16}
ROOM_CREATES_PER_MINUTE=${ROOM_CREATES_PER_MINUTE:-100}
CATHEDRAL_DIND_DOCKERD_ARGS="${ROOM_DIND_DOCKERD_ARGS:-}"
CATHEDRAL_DIND_ENV="${ROOM_DIND_ENV:-}"
EOV
  # Host image cache (docs/REBOOT_PROOF_IMAGE_STORE.md): anonymous pulls by digest, fallback on any error.
  if [ -n "${ROOM_IMAGE_CACHE:-}" ]; then
    echo "CATHEDRAL_SANDBOX_IMAGE_CACHE=\"$ROOM_IMAGE_CACHE\""
  fi
  # AB#938: explicit, measured opt-in; the front refuses a missing owner binding.
  if [ "${CATHEDRAL_HOTEL_TENANCY:-shared}" = dedicated ]; then
    echo "CATHEDRAL_HOTEL_TENANCY=dedicated"
    echo "ROOM_ALLOW_TUN=${ROOM_ALLOW_TUN:-0}"
  fi
  # Persistent workspaces (#305), opt-in. room-data.sh mounts the root
  # nosuid,nodev,noexec.
  if [ "${ROOM_WORKSPACES:-0}" = 1 ]; then
    echo "CATHEDRAL_WORKSPACE_ROOT=$ROOM_DATA_DIR/workspaces"
    # Byte cap on each workspace data dir (AB#396).
    echo "CATHEDRAL_WORKSPACE_MAX_BYTES=${ROOM_WORKSPACE_MAX_BYTES:-10737418240}"
    # Sealed data volume (sealed/README.md): let the API say in a workspace answer
    # whether it survives a restart, from the boot-time status sealed-data.sh wrote.
    if [ -n "${ROOM_WORKSPACES_SOURCE:-}" ]; then
      echo "ROOM_WORKSPACES_SOURCE=$ROOM_WORKSPACES_SOURCE"
      echo "ROOM_SEALED_DATA_STATUS=${ROOM_SEALED_DATA_STATUS:-/run/sealed-data.status}"
    fi
  fi
  # Customer-sealed secrets (AB#417): a per-room directory mounted read-only at
  # /run/secrets. The receipts front opens the envelopes and writes the files.
  if [ "${ROOM_SEALED_SECRETS:-0}" = 1 ]; then
    echo "CATHEDRAL_SEALED_SECRETS_DIR=/run/room-secrets"
  fi
  # In-room report call (AB#1001): a per-room directory for the report socket, mounted
  # read-only at /run/cathedral. Dedicated hotels only; the API ignores it elsewhere too.
  if [ "${ROOM_IN_ROOM_ATTEST:-0}" = 1 ] && [ "${CATHEDRAL_HOTEL_TENANCY:-shared}" = dedicated ]; then
    echo "CATHEDRAL_ROOM_ATTEST_DIR=/run/room-attest"
  fi
  # AB#650 Gate S.1: per-guest image ownership on the hotel Docker store, and
  # Option A — refuse hotel-side builds on shared sealed hotels.
  if [ -n "${ROOM_DATA_DIR:-}" ]; then
    echo "CATHEDRAL_IMAGE_OWNERS_PATH=$ROOM_DATA_DIR/image-owners/image-owners.json"
    # AB#860: the image list reads the GC state; pins go where the GC reads
    # them, capped at ROOM_IMAGE_PIN_MAX_PCT of the data volume.
    echo "CATHEDRAL_IMAGE_PINS_PATH=/var/lib/pool-room-$ROOM_ID-image-gc/pins.json"
    echo "CATHEDRAL_IMAGE_GC_STATE=/var/lib/pool-room-$ROOM_ID-image-gc/state.json"
    echo "CATHEDRAL_IMAGE_DATA_DIR=$ROOM_DATA_DIR"
    echo "ROOM_IMAGE_PIN_MAX_PCT=${ROOM_IMAGE_PIN_MAX_PCT:-50}"
    # Snapshot persistence on per-boot scratch (Spec 070 v2 PR B; default OFF,
    # delete legacy in-memory fallback 14 days after last sealed hotel rolls or by 2027-02-28).
    if [ "${ROOM_SNAPSHOTS_PERSIST:-0}" = 1 ]; then
      echo "CATHEDRAL_SNAPSHOT_STORE_DIR=$ROOM_DATA_DIR/snapshots"
    fi
  fi
  if [ "${ROOM_RECEIPTS:-0}" = 1 ] || [ "${ROOM_SHARED_HOTEL_BUILDS:-}" = "refuse" ]; then
    echo "CATHEDRAL_SHARED_HOTEL_BUILDS=${ROOM_SHARED_HOTEL_BUILDS:-refuse}"
  fi
  # Egress policy per room through the hotel egress daemon (room_egress.py).
  if [ "${ROOM_EGRESS:-1}" = 1 ]; then
    echo "CATHEDRAL_ROOM_EGRESS_SOCKET=/run/pool-room-egress/control.sock"
  fi
  # Hippius snapshot offload & import (AB#1187 / AB#897), default off.
  if [ "${ROOM_SNAPSHOT_OFFLOAD:-0}" = 1 ]; then
    echo "ROOM_SNAPSHOT_OFFLOAD=1"
    echo "ROOM_SNAPSHOT_RCLONE_BIN=$ROOM_OPT/bin/rclone"
    echo "ROOM_SNAPSHOT_KEK_FILE=${ROOM_SNAPSHOT_KEK_FILE:-/run/sealed-snapshot-kek}"
    [ -z "${ROOM_HOTEL_NAME:-}" ] || echo "ROOM_HOTEL_NAME=$ROOM_HOTEL_NAME"
    [ -z "${ROOM_SNAPSHOT_S3_HOST:-}" ] || echo "ROOM_SNAPSHOT_S3_HOST=$ROOM_SNAPSHOT_S3_HOST"
    [ -z "${ROOM_SNAPSHOT_CLUSTER_KEK_FILE:-}" ] || echo "ROOM_SNAPSHOT_CLUSTER_KEK_FILE=$ROOM_SNAPSHOT_CLUSTER_KEK_FILE"
    if [ "${ROOM_SNAPSHOT_ATTESTED_RESEAL:-0}" = 1 ]; then
      echo "ROOM_SNAPSHOT_ATTESTED_RESEAL=1"
      echo "ROOM_SNAPSHOT_X25519_FILE=${ROOM_SNAPSHOT_X25519_FILE:-/run/sealed-snapshot-x25519}"
      echo "ROOM_SNAPSHOT_BINDING_FILE=${ROOM_SNAPSHOT_BINDING_FILE:-/run/sealed-snapshot-binding}"
      echo "ROOM_SNAPSHOT_IPC_KEY_FILE=${ROOM_SNAPSHOT_IPC_KEY_FILE:-/run/sealed-snapshot-ipc-key}"
    fi
  fi
  # Room networks: one bridge per ROOM_NETS CIDR, ROOM_NET_SIZE guests each.
  # install.sh resolves unset and auto to this list before the profile runs.
  # Empty (none, off, or a host the main bridge can hold) sets no room networks.
  if [ -n "${ROOM_NETS:-}" ]; then
    local nets; read -r -a nets <<< "$ROOM_NETS"
    echo "CATHEDRAL_ROOM_NETWORKS=${#nets[@]}"
    echo "CATHEDRAL_ROOM_NETWORK_SUBNETS=$(IFS=,; echo "${nets[*]}")"
    echo "CATHEDRAL_ROOM_NETWORK_SIZE=${ROOM_NET_SIZE:-1000}"
    echo "CATHEDRAL_ROOM_NETWORK_PREFIX=$ROOM_ID-net"
    echo "CATHEDRAL_ROOM_NETWORK_BRIDGE_PREFIX=${ROOM_NET_BRIDGE_PREFIX:-rmnet}"
    echo "CATHEDRAL_ROOM_NETWORK_DNS=\"$ROOM_DNS\""
  fi
}

# key:project:max_running (CATHEDRAL_SANDBOX_KEYS, cathedral/sandbox_provider.py parse_sandbox_keys)
profile_keys_env() {
  echo "CATHEDRAL_SANDBOX_KEYS=$1:$ROOM_CUSTOMER:$SIZE_SLOTS"
}
