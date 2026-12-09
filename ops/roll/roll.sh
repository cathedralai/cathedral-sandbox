#!/bin/bash
# One parameterised re-seal roll tool (AB#453). Replaces the per-roll copies of sealed_roll_<kit>.sh,
# stage-setup, stage-collect and pin-<kit>-patch.py. Logic is copied from the 12 and 13 Nov rolls.
#
#   roll.sh stage <commit> <hotel...>   build and measure the new image next to each hotel. No live change.
#   roll.sh pin-patch <commit>          write the add-only broker pin patch for the staged hotels.
#   roll.sh apply <hotel>               preflight, then drain, install, admit, undrain. Detached, resumable.
#   roll.sh apply <hotel> --check       every preflight check, read only, before anyone drains or closes Escape.
#   roll.sh apply <hotel> --accept-snapshot-loss   go on although the hotel holds snapshots (a roll loses them).
#   roll.sh lock <hotel>                copy kit, rewrite units (RefuseManualStop when lock env present). No guest restart.
#   roll.sh status                      plans, state files, systemd units. Local only.
#
# apply refuses unless the site list AND the broker pins contain the new measurement, the hotel has
# 0 rooms and holds no snapshot (a roll loses every snapshot; the refusal lists owners and ids). It never deletes a room. Any failure after the drain runs recovery: roll the host back if the
# new build is not good, wait until the broker admits a known build, undrain. Only when no build is
# admitted does the hotel stay drained (state stuck_drained, logged loudly).
#
# Config (env, no secrets in the repo; keys are read at runtime from these paths):
#   ROLL_HOME (default ~/.cathedral-roll)  plans, state, logs, evidence
#   ROLL_HOTELS_CONF                       hotel table (default hotels.conf next to this script, untracked; copy hotels.conf.example)
#   ROLL_OPERATOR_KEY_FILE                 broker operator key
#   ROLL_SSH_KEY                           ssh key for hotel and broker hosts
#   ROLL_GUARD                             const guard script; last output line must say GREEN
#   ROLL_BROKER_URL, ROLL_BROKER_HOST, ROLL_SITE_URL, ROLL_ESCAPE_OPEN_URL, ROLL_ATTEST_URL_BASE
#   ROLL_FOREGROUND=1                      do not detach with systemd-run (tests, debugging)
#   HOLD_DRAINED=1                         apply stops after admission, hotel left drained
#   ROLL_ACCEPT_SNAPSHOT_LOSS=1            same as --accept-snapshot-loss
#   ROLL_MIN_FREE_GIB (default 20)         apply refuses when the hotel host has less free disk under its directory
set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SELF="$HERE/$(basename "${BASH_SOURCE[0]}")"
ROLL_HOME=${ROLL_HOME:-$HOME/.cathedral-roll}
HOTELS_CONF=${ROLL_HOTELS_CONF:-$HERE/hotels.conf}
BROKER=${ROLL_BROKER_URL:-https://live.cathedral.computer}
BROKER_HOST=${ROLL_BROKER_HOST:-185.191.116.231}
SITE_URL=${ROLL_SITE_URL:-https://cathedral.computer/approved-measurements.json}
OPEN_URL=${ROLL_ESCAPE_OPEN_URL:-https://api.polaris.computer/v1/escape/open}
ATTEST_BASE=${ROLL_ATTEST_URL_BASE:-https://cathedral.computer/v1/hotels}
OPKEY_FILE=${ROLL_OPERATOR_KEY_FILE:-$HOME/Documents/TOOLS/.credentials/broker-operator-key}
SSH_KEY=${ROLL_SSH_KEY:-$HOME/.ssh/id_ed25519}
GUARD=${ROLL_GUARD:-$HOME/Documents/TOOLS/scripts/mrspock/const_guard.sh}
REPO=${ROLL_REPO:-cathedralai/cathedral-sandbox}
ADMIT_TIMEOUT=${ROLL_ADMIT_TIMEOUT:-600}
POLL=${ROLL_POLL_SLEEP:-15}
DRAIN_SETTLE=${ROLL_DRAIN_SETTLE:-5}
UNDRAIN_SETTLE=${ROLL_UNDRAIN_SETTLE:-20}
STAGE_TIMEOUT=${ROLL_STAGE_TIMEOUT:-2400}
STAGE_ROOT=${ROLL_STAGE_ROOT:-/root}   # on the hotel host: stage dirs and kit bundles
MIN_FREE_GIB=${ROLL_MIN_FREE_GIB:-20}
CHECK_ONLY=0                           # apply --check: run the preflight, change nothing, fail at the end
ACCEPT_SNAPSHOT_LOSS=${ROLL_ACCEPT_SNAPSHOT_LOSS:-0}
CHECK_FAILS=0
# The host lock protocol and the custom guest hold marker (AB#1008; spec r9 5.3, 5.10). This copy of
# the kit's host-lock.sh is sent ahead of every host step, so the roll.sh an operator runs carries
# the guard whatever kit commit is staged. A host step runs under timeout: a killed step frees the
# lock with its whole process group.
HOST_LOCK_LIB=$HERE/../../room-kit/sealed/host-lock.sh
HOST_STEP_MAX=3600   # spec 5.3: roll install 60 min
PLANS=$ROLL_HOME/plans
STATE=$ROLL_HOME/state
LOG=$ROLL_HOME/roll.log
EVID=$ROLL_HOME/evidence
mkdir -p "$PLANS" "$STATE" "$EVID"

CTX=roll
TS=$(date -u +%Y%m%dT%H%M%SZ)
# systemd-run does not pass the caller's environment: hand the detached child every resolved setting,
# so an override (a test broker, another site list, a timeout) is the one the mutating run uses.
detach_env() {
  DETACH_ENV=(-E HOME="$HOME" -E ROLL_DETACHED=1 -E HOLD_DRAINED="${HOLD_DRAINED:-0}"
    -E ROLL_HOME="$ROLL_HOME" -E ROLL_HOTELS_CONF="$HOTELS_CONF" -E ROLL_BROKER_URL="$BROKER"
    -E ROLL_BROKER_HOST="$BROKER_HOST" -E ROLL_SITE_URL="$SITE_URL" -E ROLL_ESCAPE_OPEN_URL="$OPEN_URL"
    -E ROLL_ATTEST_URL_BASE="$ATTEST_BASE" -E ROLL_OPERATOR_KEY_FILE="$OPKEY_FILE" -E ROLL_SSH_KEY="$SSH_KEY"
    -E ROLL_GUARD="$GUARD" -E ROLL_REPO="$REPO" -E ROLL_ADMIT_TIMEOUT="$ADMIT_TIMEOUT" -E ROLL_POLL_SLEEP="$POLL"
    -E ROLL_DRAIN_SETTLE="$DRAIN_SETTLE" -E ROLL_UNDRAIN_SETTLE="$UNDRAIN_SETTLE" -E ROLL_STAGE_TIMEOUT="$STAGE_TIMEOUT"
    -E ROLL_STAGE_ROOT="$STAGE_ROOT" -E ROLL_ACCEPT_SNAPSHOT_LOSS="$ACCEPT_SNAPSHOT_LOSS" -E ROLL_MIN_FREE_GIB="$MIN_FREE_GIB")
  [ -n "${ROLL_REMOTE_LOGDIR:-}" ] && DETACH_ENV+=(-E ROLL_REMOTE_LOGDIR="$ROLL_REMOTE_LOGDIR")
  return 0
}
SSHO=(-F /dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 -i "$SSH_KEY")

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [$CTX] $*" | tee -a "$LOG"; }
usage() { sed -n '2,14p' "$SELF" | sed 's/^# \{0,1\}//' >&2; exit 2; }
opkey() { tr -d '\n\r' < "$OPKEY_FILE"; }
valid_hotel() { [[ "$1" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]; }
valid_commit() { [[ "$1" =~ ^[0-9a-f]{7,40}$ ]]; }
valid_meas() { [[ "$1" =~ ^[0-9a-f]{96}$ ]]; }

require_conf() {
  [ -r "$HOTELS_CONF" ] || { echo "hotel table not found: $HOTELS_CONF. Copy ops/roll/hotels.conf.example to ops/roll/hotels.conf and fill in the real hosts, or set ROLL_HOTELS_CONF." >&2; exit 2; }
}

# hotels.conf lookup: sets HOST D FLAGS
hotel_conf() {
  local id h d f
  while read -r id h d f; do
    [ "$id" = "$1" ] || continue
    HOST=$h; D=$d; FLAGS=${f:--}; return 0
  done < <(grep -vE '^\s*(#|$)' "$HOTELS_CONF")
  return 1
}

# Key=value files, parsed not sourced.
kv_get() { sed -n "s/^$2=//p" "$1" 2>/dev/null | tail -1; }
kv_set() {
  local f=$1 k=$2 v=$3
  touch "$f"
  grep -v "^$k=" "$f" > "$f.tmp" || true
  echo "$k=$v" >> "$f.tmp"; mv "$f.tmp" "$f"
}
plan_get() { kv_get "$PLANS/$HOTEL.env" "$1"; }
st_get() { kv_get "$STATE/$HOTEL.env" "$1"; }
st_set() { kv_set "$STATE/$HOTEL.env" "$1" "$2"; }

# ---- broker, hotel and public views (all reads, plus the drain PATCH) --------------------------
guard() {
  local out; out=$("$GUARD" 2>&1 | tail -1); log "const guard: $out"
  case "$out" in *GREEN*) return 0 ;; *) return 1 ;; esac
}
drain() {
  curl -s -m 20 -o /dev/null -w '%{http_code}' -X PATCH -H @<(printf 'Authorization: Bearer %s\n' "$(opkey)") \
    -H 'Content-Type: application/json' -d "{\"drain\": $1}" "$BROKER/v1/broker/hotels/$HOTEL"
}
# One line: up admission measurement drain slots free_rooms
hotel_state() {
  curl -s -m 20 -H @<(printf 'Authorization: Bearer %s\n' "$(opkey)") "$BROKER/v1/broker/capacity" | python3 -I -c '
import json, sys
try:
    h = [x for x in json.load(sys.stdin).get("hotels", []) if x.get("id") == sys.argv[1]]
except Exception:
    h = []
if not h: print("missing - - - - -"); sys.exit()
h = h[0]; a = h.get("admission") or {}
print(h.get("up"), a.get("state"), a.get("measurement") or "-", h.get("drain"), h.get("slots"), h.get("free_rooms"))' "$HOTEL"
}
# Live rooms from the hotel's own API (as install-sealed.sh counts them). Not free_rooms: a drained hotel reports 0.
rooms() {
  # A guest-TLS hotel (AB#817) keeps its hotel key inside the guest only, so the host cannot ask the
  # hotel API ("no guest ip or key file"). Only the broker's restart guard can prove such a hotel empty
  # (guard_rooms); the broker's hotel document (rooms_in_use) is not enough: it leaves out rooms the
  # guard counts (rooms the API holds, failed and unknown lists, unreaped batches).
  # A guest-TLS hotel can also still hold a host key file while its guest already serves only
  # /room/attestation on the plain port: it answers 403 https_required. That is the same case.
  local r
  r=$(ssh -n "${SSHO[@]}" "root@$HOST" "$STAGE/post_hotel.sh $D /v1/sandboxes GET < /dev/null" 2>/dev/null | python3 -I -c '
import base64, json, sys
try:
    d = json.loads(sys.stdin.read().strip().splitlines()[-1])
    if d.get("status") == 0 and "no guest ip or key file" in str(d.get("error", "")):
        print("nokey")
    else:
        b = json.loads(base64.b64decode(d["body_b64"]))
        err = b.get("error") if isinstance(b, dict) else None
        if d["status"] == 403 and isinstance(err, dict) and err.get("code") == "https_required":
            print("nokey")
        else:
            print(len(b.get("sandboxes", [])) if d["status"] == 200 else "?")
except Exception:
    print("?")')
  [ "$r" = nokey ] && r=$(guard_rooms)
  echo "$r"
}
# guard_rooms: "0" when the broker's restart guard proves the hotel holds no room: it says restart_ok,
# or it refuses only for drain/snapshot/workspace reasons (preflight runs before the drain; snapshots
# and workspaces are not rooms and are judged by their own gates).
# Anything else prints "?": a broker without the guard (404), an unknown count, any room or create.
guard_rooms() {
  local q=""; if [ "$ACCEPT_SNAPSHOT_LOSS" = 1 ]; then q="?accept_snapshot_loss=1"; fi
  curl -s -m 20 -w '\n%{http_code}' -H @<(printf 'Authorization: Bearer %s\n' "$(opkey)") "$BROKER/v1/broker/hotels/$HOTEL/restart-check$q" |
    python3 -I -c '
import json, sys
raw = sys.stdin.read().rsplit("\n", 1)
code = raw[-1].strip() if len(raw) == 2 else ""
try:
    d = json.loads(raw[0])
except Exception:
    d = None
ok = False
if isinstance(d, dict):
    if code == "200" and d.get("restart_ok") is True:
        ok = True
    elif code == "409" and isinstance(d.get("error"), dict) and d["error"].get("code") == "restart_refused":
        c = d.get("check") if isinstance(d.get("check"), dict) else {}
        # Snapshots and workspaces are not rooms; their own gates (snapshot_gate, restart_ok) judge them.
        reasons = c.get("reasons") if isinstance(c.get("reasons"), list) else []
        rest = [x for x in reasons if not (isinstance(x, str) and ("snapshot" in x or "workspace" in x))]
        ok = c.get("count_known") is True and bool(reasons) and rest in ([], ["the hotel is not drained"])
print("0" if ok else "?")'
}
# The broker's own count before a guest restart (AB#875): "<drain> <rooms_in_use>". rooms_in_use
# includes creates queued or in flight, which the hotel's room list does not show yet.
broker_busy() {
  curl -s -m 20 -H @<(printf 'Authorization: Bearer %s\n' "$(opkey)") "$BROKER/v1/broker/hotels/$HOTEL" | python3 -I -c '
import json, sys
try:
    h = json.load(sys.stdin); n = h["rooms_in_use"]
    print(h.get("drain"), n if isinstance(n, int) and not isinstance(n, bool) else "?")
except Exception:
    print("? ?")'
}
# The broker's restart guard (AB#875, broker/restart_guard.go): one line, "ok", "refused <reasons>",
# "absent" (404 that is not a broker error: no guard route), "notfound" (404 hotel_not_found: a broker
# from before the guard reads "<hotel>/restart-check" as a hotel id, or the hotel is unknown) or
# "unknown <why>".
restart_check() {
  # --accept-snapshot-loss must reach the guard too, or its snapshot reason refuses the restart.
  local q=""; if [ "$ACCEPT_SNAPSHOT_LOSS" = 1 ]; then q="?accept_snapshot_loss=1"; fi
  curl -s -m 20 -w '\n%{http_code}' -H @<(printf 'Authorization: Bearer %s\n' "$(opkey)") "$BROKER/v1/broker/hotels/$HOTEL/restart-check$q" |
    python3 -I -c '
import json, sys
raw = sys.stdin.read().rsplit("\n", 1)
code = raw[-1].strip() if len(raw) == 2 else ""
try:
    d = json.loads(raw[0])
except Exception:
    d = None
err = (d or {}).get("error") if isinstance(d, dict) else None
if code == "200" and isinstance(d, dict) and d.get("restart_ok") is True:
    print("ok")
elif code == "409" and isinstance(err, dict) and err.get("code") == "restart_refused":
    print("refused " + "; ".join((d.get("check") or {}).get("reasons") or ["no reason given"]))
elif code == "404" and isinstance(err, dict) and err.get("code") == "hotel_not_found":
    print("notfound")
elif code == "404" and not isinstance(err, dict):
    print("absent")
else:
    print("unknown http=" + (code or "none"))'
}
# restart_ok [capacity]: a guest restart may run only when the broker's restart guard says ok and the
# hotel's own room list shows 0 live rooms. A broker from before the guard (notfound while the hotel
# document still reads, or absent) falls back to that document (drain=true, rooms_in_use=0, creates in
# flight included); an unknown hotel reads "? ?" there and refuses. A hotel with no room list of its
# own (guest-TLS) never takes that fallback: rooms() then reads "?" unless the guard proves 0. With
# "capacity", the capacity view must read drain=True as well (the recovery rollback). Prints why not.
restart_ok() {
  local up adm meas dr=True sl fr g bd bn r
  if [ "${1:-}" = capacity ]; then read -r up adm meas dr sl fr <<< "$(hotel_state)"; fi
  g=$(restart_check); r=$(rooms)
  case "$g" in
    ok) bd=True bn=0 ;;
    absent|notfound) read -r bd bn <<< "$(broker_busy)"
      if [ "$dr" = True ] && [ "$bd" = True ] && [ "$bn" = 0 ] && [ "$r" = 0 ]; then return 0; fi
      echo "drain=$dr hotel_drain=$bd broker_rooms_in_use=$bn hotel_rooms=$r (broker has no restart guard)"; return 1 ;;
    *) echo "drain=$dr restart_guard=[$g] hotel_rooms=$r"; return 1 ;;
  esac
  if [ "$dr" = True ] && [ "$r" = 0 ]; then return 0; fi
  echo "drain=$dr restart_guard=ok hotel_rooms=$r"; return 1
}
# "<live_rooms> <max_rooms> <public_open>" from the public Escape Open endpoint.
escape_open() {
  curl -s -m 20 "$OPEN_URL" | python3 -I -c '
import json, sys
try:
    d = json.load(sys.stdin); print(d.get("live_rooms"), d.get("max_rooms"), d.get("public_open"))
except Exception:
    print("? ? ?")'
}
broker_pins() {  # "<count> <cur in pins> <new in pins>"
  # shellcheck disable=SC2029  # CUR and NEW are validated 96-hex strings, expanded on purpose
  ssh "${SSHO[@]}" "root@$BROKER_HOST" "python3 -I -c 'import json;p=set(json.load(open(\"/etc/thin-broker/config.json\"))[\"sealed_measurements\"]);print(len(p), \"$CUR\" in p, \"$NEW\" in p)'" 2>&1
}
site_list() {  # "<rows> <cur on list> <new on list>"
  curl -s -m 20 "$SITE_URL" | python3 -I -c '
import json, sys
try:
    d = json.load(sys.stdin); l = [r.get("measurement") for r in d.get("measurements", [])]
    print(len(l), sys.argv[1] in l, sys.argv[2] in l)
except Exception:
    print("? False False")' "$CUR" "$NEW"
}

# What the hotel holds in snapshots, from the broker (broker/hotel_snapshots.go): the hotel's own API
# lists a snapshot only to its owner, so the host cannot ask it. First line: "<n>" when the broker
# counted every guest, else "unknown <why>"; then one "<guest> <snapshot id>" line per snapshot.
hotel_snapshots() {
  curl -s -m 120 -w '\n%{http_code}' -H @<(printf 'Authorization: Bearer %s\n' "$(opkey)") "$BROKER/v1/broker/hotels/$HOTEL/snapshots" |
    python3 -I -c '
import json, sys
raw = sys.stdin.read().rsplit("\n", 1)
code = raw[-1].strip() if len(raw) == 2 else ""
try:
    d = json.loads(raw[0])
except Exception:
    d = None
if code != "200" or not isinstance(d, dict) or not isinstance(d.get("snapshots"), list):
    print("unknown http=" + (code or "none") + " (a broker without the snapshots route answers 404)"); sys.exit()
if d.get("count_known") is not True:
    print("unknown the hotel did not answer for guest(s): " + ", ".join(map(str, d.get("unanswered_guests") or ["?"]))); sys.exit()
print(len(d["snapshots"]))
for s in d["snapshots"]:
    print(s.get("guest"), s.get("snapshot_id"))'
}
# snapshot_gate: 0 when the hotel holds no snapshot, or the operator accepted the loss; else 1 with the
# reason in SNAP_WHY. A count the broker could not make is not 0. Not run in $(...): it logs.
SNAP_WHY=
snapshot_gate() {
  local out n; out=$(hotel_snapshots); n=$(head -1 <<< "$out")
  if [ "$n" = 0 ]; then log "snapshots: none on $HOTEL"; return 0; fi
  local what
  if [[ "$n" =~ ^[0-9]+$ ]]; then
    what="$HOTEL holds $n snapshot(s) and a roll loses them: $(tail -n +2 <<< "$out" | awk '{printf "%s%s", sep, $1 " " $2; sep="; "}') (owner id; export or delete them first)"
  else
    what="the snapshots on $HOTEL could not be listed: ${n#unknown }"
  fi
  if [ "$ACCEPT_SNAPSHOT_LOSS" = 1 ]; then log "snapshots: --accept-snapshot-loss given: $what"; return 0; fi
  SNAP_WHY="$what. Pass --accept-snapshot-loss to roll anyway"; return 1
}

# ---- host steps -------------------------------------------------------------------------------
host_check() {
  { cat "$HOST_LOCK_LIB"; cat <<'REMOTE'
D=$1 S=$2 NEWIMG=$3 KIT=$4 UNIT=$5
# Read only, before the drain: a hotel a custom guest holds is never drained or rolled. host_install
# checks again under the host lock.
if ! declare -F snp_hold_marker >/dev/null; then echo "custom_guest_hold=unknown (host-lock.sh did not load)"
elif HOLD=$(snp_hold_marker "$D"); then echo "custom_guest_hold=${HOLD%% *} launch=${HOLD#* }"
else echo "custom_guest_hold=none"; fi
# Both as the image directory name: images/current can be relative or absolute (install-sealed.sh
# writes an absolute path when it puts the previous image back). readlink -e: a missing link or
# image reads empty, never the link's own name.
img() { local p; p=$(readlink -e "$1") && basename "$p"; }
echo "current=$(img "$D/images/current") booted=$(img "$D/run/booted-image") unit=$(systemctl is-active "$UNIT")"
echo "host_free_gib=$(df -BG --output=avail "$D" 2>/dev/null | tail -1 | tr -dc 0-9)"
I=$S/images/$NEWIMG
[ -d "$I" ] || { echo "STAGED_MISSING"; exit 0; }
python3 -I - "$I" <<'PY'
import hashlib, json, os, sys
d = sys.argv[1]; m = json.load(open(os.path.join(d, "manifest.json")))
want = m.get("sha256") or {}
bad = [n for n in ("OVMF.amdsev.fd", "vmlinuz", "initrd.cpio.zst") if n not in want or
       hashlib.sha256(open(os.path.join(d, n), "rb").read()).hexdigest() != want[n]]
line = open(os.path.join(d, "cmdline"), "rb").read()
if want.get("cmdline") not in (hashlib.sha256(line).hexdigest(), hashlib.sha256(line.rstrip(b"\n")).hexdigest()):
    bad.append("cmdline")
print("staged files vs manifest:", "OK" if not bad else "BAD " + " ".join(bad))
PY
V=$(grep -E '^SEALED_VCPUS=' "$D/sealed.env" | cut -d= -f2); C=$(grep -E '^SEALED_CPU_MODEL=' "$D/sealed.env" | cut -d= -f2)
echo "remeasured=$("$D/venv/bin/sev-snp-measure" --mode snp --vcpus "$V" --vcpu-type "$C" --ovmf "$I/OVMF.amdsev.fd" --kernel "$I/vmlinuz" --initrd "$I/initrd.cpio.zst" --append "$(cat "$I/cmdline")")"
diff <(grep -vE '^SEALED_DIR=|^SEALED_ROOM_SEALED_(SECRETS|EXEC)=' "$D/sealed.env") <(grep -vE '^SEALED_DIR=|^SEALED_ROOM_SEALED_(SECRETS|EXEC)=' "$S/sealed.env") >/dev/null && echo "env: hotel and staged differ only in SEALED_DIR and the flags" || echo "env: HOTEL SETTINGS CHANGED SINCE STAGING"
echo "kit=$(git -C "$KIT/.." rev-parse --short=7 HEAD) clean=$([ -z "$(git -C "$KIT/.." status --porcelain)" ] && echo yes || echo no)"
REMOTE
  } | ssh "${SSHO[@]}" "root@$HOST" bash -s -- "$D" "$S" "$NEWIMG" "$KIT" "$UNIT" 2>&1
}

# Copies the staged image in, sets the two sealed flags, runs install.sh. Rolls itself back on a failed install.
host_install() {
  { cat "$HOST_LOCK_LIB"; cat <<'REMOTE'
D=$1 S=$2 NEWIMG=$3 KIT=$4 UNIT=$5 OLDIMG=$6 TS=$7 GUARD=$8 MAX=$9
set -u
# The host lock for the whole step, then the custom guest marker in either state, before anything
# on the host changes. install.sh, install-sealed.sh and write-units.sh inherit this lock.
H=${UNIT#room-sealed-}; H=${H%.service}
snp_lock_take roll host_install "$H" - "$MAX" 2>&1 || { echo "RESULT=busy nothing changed"; exit 0; }
trap snp_lock_release EXIT
if HOLD=$(snp_hold_marker "$D"); then echo "RESULT=held launch=${HOLD#* } state=${HOLD%% *} nothing changed; resume this roll after that launch's return finishes"; exit 0; fi
[ -e "$D/sealed.env.bak-$TS" ] || cp -a "$D/sealed.env" "$D/sealed.env.bak-$TS" || { echo "RESULT=nochange backup failed"; exit 0; }
for k in SEALED_ROOM_SEALED_SECRETS SEALED_ROOM_SEALED_EXEC; do
  if grep -q "^$k=" "$D/sealed.env"; then sed -i "s/^$k=.*/$k=1/" "$D/sealed.env"; else echo "$k=1" >> "$D/sealed.env"; fi
done
diff <(grep -vE '^SEALED_DIR=' "$D/sealed.env" | sort) <(grep -vE '^SEALED_DIR=' "$S/sealed.env" | sort) >/dev/null \
  || { cp -a "$D/sealed.env.bak-$TS" "$D/sealed.env"; echo "RESULT=nochange env differs from staged after the flags"; exit 0; }
[ -d "$D/images/$NEWIMG" ] || cp -a "$S/images/$NEWIMG" "$D/images/" || { cp -a "$D/sealed.env.bak-$TS" "$D/sealed.env"; echo "RESULT=nochange image copy failed"; exit 0; }
ln -sfn "$NEWIMG" "$D/images/current"
echo "current now $(readlink "$D/images/current")"
# A reset roll moves the owner's volume to data.raw.prev (mv keeps the inode). Record it so a later
# rollback to OLDIMG puts that volume back: the old build cannot open the new empty one.
prev_ino() { stat -c %i "$D/data.raw.prev" 2>/dev/null || echo none; }
PREV0=$(prev_ino)
# The guest's systemd invocation before the installer: a refusal counts as "guest untouched" only if
# the same invocation is still running afterwards (install-sealed.sh restarts before it logs).
unit_run() { echo "$(systemctl is-active "$UNIT" 2>/dev/null) $(systemctl show -p InvocationID --value "$UNIT" 2>/dev/null)"; }
RUN0=$(unit_run)
LOGF=${ROLL_REMOTE_LOGDIR:-/root}/sealed-roll-$(basename "$D")-$TS.log
# A miner-mode hotel (SEALED_MINER=1) keeps its hotel key in the guest, so install-sealed.sh cannot
# count rooms and asks for a control-plane drain plus SEALED_RESTART_WITH_ROOMS=1. The override is
# given only when the broker's restart guard said ok just before this step (GUARD=ok): drained, and
# 0 rooms, creates, queued, claims and unreaped batches, from a known count. Otherwise the installer
# keeps its own refusal.
RWR=0; [ "$GUARD" = ok ] && grep -q "^SEALED_MINER=1" "$D/sealed.env" && RWR=1
# A locked hotel never takes the SEALED_RESTART_WITH_ROOMS override.
[ -f "/etc/cathedral/restart-lock-$H.env" ] && RWR=0
( cd "$KIT" && SEALED_SKIP_BUILD=1 SEALED_RESTART_WITH_ROOMS=$RWR ./install.sh --sealed "$D/sealed.env" ) > "$LOGF" 2>&1
rc=$?
grep -E "expected measurement|measurement matches|MEASUREMENT DIFFERS|no attestation|guest stopped|live room|guest starting" "$LOGF" | cut -c1-200
if [ "$rc" = 0 ]; then
  [ "$(prev_ino)" != none ] && [ "$(prev_ino)" != "$PREV0" ] && { touch "$D/roll-reset-$TS"; echo "data volume was reset; data.raw.prev is the owner's volume for $OLDIMG"; }
  echo "RESULT=installed"; exit 0
fi
echo "install exit $rc: rolling back to $OLDIMG"
ln -sfn "$OLDIMG" "$D/images/current"
cp -a "$D/sealed.env.bak-$TS" "$D/sealed.env"
# install-sealed.sh logs "guest starting" right after it restarts the guest. Without that line and with
# the same guest invocation still active, the old guest was never touched (a live-room refusal, a disk
# check): a restart here would end live rooms. A restart that failed before the log line, or the reset
# roll's EXIT trap stopping the unit, changes the invocation: that guest is restarted on OLDIMG below.
RUN1=$(unit_run)
if ! grep -q "guest starting" "$LOGF" && [ "${RUN1%% *}" = active ] && [ "$RUN1" = "$RUN0" ]; then
  echo "RESULT=refused installer stopped before the guest restart; guest untouched unit=$(systemctl is-active "$UNIT") current=$(readlink "$D/images/current")"
  exit 0
fi
sealed_unit_restart() {
  if [ -f "/etc/cathedral/restart-lock-$H.env" ] && [ -x "$D/sealed-guest-ctl.sh" ]; then
    "$D/sealed-guest-ctl.sh" "$H" restart
  else
    systemctl restart "$UNIT"
  fi
}
sealed_unit_restart; sleep 5
echo "RESULT=rolledback unit=$(systemctl is-active "$UNIT") current=$(readlink "$D/images/current")"
REMOTE
  } | ssh "${SSHO[@]}" "root@$HOST" timeout --kill-after=30s "$HOST_STEP_MAX" \
      bash -s -- "$D" "$S" "$NEWIMG" "$KIT" "$UNIT" "$OLDIMG" "$1" "${2:-no}" "$HOST_STEP_MAX" 2>&1
}

# Idempotent: image back to OLDIMG, env back from the backup if one exists, the owner's data volume
# back if this run reset it, restart the guest. RESULT=held: not restarted, the hotel must stay drained.
host_rollback() {
  { cat "$HOST_LOCK_LIB"; cat <<'REMOTE'
D=$1 UNIT=$2 OLDIMG=$3 TS=$4 MAX=$5
H=${UNIT#room-sealed-}; H=${H%.service}
snp_lock_take roll host_rollback "$H" - "$MAX" 2>&1 || { echo "RESULT=busy nothing changed"; exit 0; }
trap snp_lock_release EXIT
if HOLD=$(snp_hold_marker "$D"); then echo "RESULT=held launch=${HOLD#* } state=${HOLD%% *} nothing changed; resume this roll after that launch's return finishes"; exit 0; fi
if [ -e "$D/roll-reset-$TS" ]; then
  [ -f "$D/data.raw.prev" ] || { echo "RESULT=held this run reset the data volume but data.raw.prev is gone; not booting $OLDIMG on the wrong volume"; exit 0; }
  if [ -f "/etc/cathedral/restart-lock-$H.env" ] && [ -x "$D/sealed-guest-ctl.sh" ]; then
    "$D/sealed-guest-ctl.sh" "$H" stop
  else
    systemctl stop "$UNIT"
  fi
  { [ ! -e "$D/data.raw" ] || mv -f "$D/data.raw" "$D/data.raw.rolled-back-$TS"; } && mv -f "$D/data.raw.prev" "$D/data.raw" \
    || { echo "RESULT=held could not restore data.raw from data.raw.prev; guest stopped"; exit 0; }
  rm -f "$D/roll-reset-$TS"
  echo "data volume: owner's volume restored from data.raw.prev; the new build's volume is data.raw.rolled-back-$TS"
fi
ln -sfn "$OLDIMG" "$D/images/current"
[ -e "$D/sealed.env.bak-$TS" ] && cp -a "$D/sealed.env.bak-$TS" "$D/sealed.env"
if [ -f "/etc/cathedral/restart-lock-$H.env" ] && [ -x "$D/sealed-guest-ctl.sh" ]; then
  "$D/sealed-guest-ctl.sh" "$H" restart
else
  systemctl restart "$UNIT"
fi
sleep 5
echo "RESULT=rolledback unit=$(systemctl is-active "$UNIT") current=$(readlink "$D/images/current")"
REMOTE
  } | ssh "${SSHO[@]}" "root@$HOST" timeout --kill-after=30s "$HOST_STEP_MAX" \
      bash -s -- "$D" "$UNIT" "$OLDIMG" "$1" "$HOST_STEP_MAX" 2>&1
}

# "current=<image> booted=<image>": images/current and the image launch-guest.sh last booted, both as
# the image directory name (images/current may be relative or absolute). Read only.
host_image() {
  local q; q=$(printf %q "$D")
  # shellcheck disable=SC2029  # D comes from the local hotel table, quoted with printf %q
  ssh -n "${SSHO[@]}" "root@$HOST" "img() { p=\$(readlink -e \"\$1\") && basename \"\$p\"; }; echo roll-host-image current=\$(img $q/images/current) booted=\$(img $q/run/booted-image)" 2>/dev/null | sed -n 's/^roll-host-image //p' | tail -1
}
# host_on <image>: 0 only when the host both points at and booted that image.
host_on() {
  HOST_IMAGE=$(host_image)
  local want; want=$(basename -- "${1:-}")  # an OLDIMG saved by an older run may be an absolute path
  [ -n "$1" ] && [ "$HOST_IMAGE" = "current=$want booted=$want" ]
}

# ---- recovery: never leave a hotel drained when a known build is admitted ------------------------
# wait_admitted <build...>: 0 once the broker shows the hotel up and admitted on one of them.
wait_admitted() {
  local deadline up adm meas dr sl fr b
  deadline=$(( $(date +%s) + ADMIT_TIMEOUT ))
  while :; do
    read -r up adm meas dr sl fr <<< "$(hotel_state)"
    for b in "$@"; do
      [ "$up" = True ] && [ "$adm" = admitted ] && [ "$meas" = "$b" ] && { ADMITTED_ON=$b; ADMITTED_SLOTS=$sl; return 0; }
    done
    [ "$(date +%s)" -lt "$deadline" ] || { log "not admitted in ${ADMIT_TIMEOUT}s (up=$up admission=$adm measurement=${meas:0:16})"; return 1; }
    log "waiting for the broker: up=$up admission=$adm measurement=${meas:0:16}"; sleep "$POLL"
  done
}
RECOVERING=0
# A PATCH can apply at the broker and still answer 503 or time out: trust the readback, not the code.
undrain() {
  local code up adm meas dr sl fr; code=$(drain false)
  [ "$code" = 200 ] && return 0
  read -r up adm meas dr sl fr <<< "$(hotel_state)"
  log "undrain PATCH answered ${code:-nothing}; broker reads drain=$dr"
  [ "$dr" = False ]
}
# stuck <why>: keep the hotel drained and remember the phase, so a resume repeats the same recovery.
stuck() {
  st_set STUCK_FROM "$1"; st_set PHASE stuck_drained
  log "STUCK DRAINED: $HOTEL kept drained: $2. Inspect, then: roll.sh apply $HOTEL (resumes) or PATCH drain=false by hand"
}
recover() {
  [ $RECOVERING = 1 ] && return; RECOVERING=1
  local phase up adm meas dr sl fr; phase=$(st_get PHASE)
  case "$phase" in
    draining)
      read -r up adm meas dr sl fr <<< "$(hotel_state)"
      if [ "$dr" = False ]; then st_set PHASE aborted; log "recovery: broker reads drain=False; the drain did not apply, nothing to undo"; return; fi
      log "recovery: broker reads drain=$dr after an uncertain drain PATCH; nothing installed, undraining" ;;
    drained|installing|installed|admitted) ;;
    *) return ;;  # nothing of ours is drained yet, or already undrained
  esac
  if [ "$phase" != drained ] && [ "$phase" != draining ] && [ "$(st_get NEW_GOOD)" != 1 ] && [ "$(st_get HOST_ROLLED_BACK)" != 1 ]; then
    # The rollback restarts the guest: only on a hotel read back as drained with 0 live rooms.
    local why; if ! why=$(restart_ok capacity); then
      stuck "$phase" "0 rooms not proven before the host rollback ($why); guest not restarted"; return
    fi
    log "recovery: drain=True rooms=0 at broker and hotel; rolling the host back to $OLDIMG"
    local rb; rb=$(host_rollback "$(st_get TS)")
    while read -r l; do log "host: $l"; done <<< "$rb"
    case "$rb" in
      *RESULT=rolledback*) st_set HOST_ROLLED_BACK 1 ;;
      *"RESULT=held launch="*|*RESULT=busy*) stuck "$phase" "host rollback refused, nothing changed: $(grep -o 'RESULT=.*' <<< "$rb" | head -1)"; return ;;
      *RESULT=held*) stuck "$phase" "host rollback held (data volume). Inspect ${D}/data.raw* on $HOST"; return ;;
    esac
  fi
  # Undrain only on the build the host is proven to run: NEW if it was verified and never rolled back,
  # else CUR on OLDIMG. The broker can still cache NEW after a rollback, so it alone is not proof.
  local want img
  if [ "$(st_get NEW_GOOD)" = 1 ] && [ "$(st_get HOST_ROLLED_BACK)" != 1 ]; then want=$NEW img=$NEWIMG; else want=$CUR img=$OLDIMG; fi
  if wait_admitted "$want"; then
    if ! host_on "$img"; then
      stuck "$phase" "the broker admits ${want:0:16} but the host reads ${HOST_IMAGE:-nothing}, not $img"; return
    fi
    if undrain; then st_set PHASE rolled_back; log "recovery: undrained on ${ADMITTED_ON:0:16} ($HOST_IMAGE)"; return; fi
  fi
  stuck "$phase" "no proven build is admitted (want ${want:0:16} on $img)"
}
die() { log "STOP: $*"; recover; exit 1; }
# Refusals before any change to the hotel: no recovery needed.
# In --check mode a refusal is counted and the run goes on, so one run names every problem.
refuse() {
  if [ "$CHECK_ONLY" = 1 ]; then log "CHECK FAIL: $*"; CHECK_FAILS=$((CHECK_FAILS + 1)); return 0; fi
  log "REFUSE: $*"; exit 1
}

load_plan() {
  [ -f "$PLANS/$HOTEL.env" ] || { echo "no plan for $HOTEL: run roll.sh stage <commit> $HOTEL first" >&2; return 1; }
  hotel_conf "$HOTEL" || { echo "$HOTEL is not in $HOTELS_CONF" >&2; return 1; }
  COMMIT=$(plan_get COMMIT); STAGE=$(plan_get STAGE); NEWIMG=$(plan_get NEWIMG)
  CUR=$(plan_get CUR); NEW=$(plan_get NEW)
  valid_commit "$COMMIT" && valid_meas "$CUR" && valid_meas "$NEW" && [ -n "$STAGE" ] && [ -n "$NEWIMG" ] \
    || { echo "plan for $HOTEL is incomplete" >&2; return 1; }
  S=$STAGE/$HOTEL; KIT=$STAGE/kit/room-kit; UNIT=room-sealed-$HOTEL.service
}
# A run is bound to the exact plan it preflighted. A resume refuses if the plan file changed since.
plan_sha() { sha256sum < "$PLANS/$HOTEL.env" | cut -c1-64; }
bind_plan() { st_set PLAN_SHA "$(plan_sha)"; st_set COMMIT "$COMMIT"; st_set NEWIMG "$NEWIMG"; }
require_bound_plan() {
  [ -n "$(st_get PLAN_SHA)" ] && [ "$(st_get PLAN_SHA)" = "$(plan_sha)" ] && return 0
  echo "REFUSE: the plan for $HOTEL is not the one run $(st_get TS) preflighted (state commit=$(st_get COMMIT) image=$(st_get NEWIMG); plan commit=$COMMIT image=$NEWIMG). Restore that plan to resume; nothing changed" >&2
  return 1
}

# ---- apply ---------------------------------------------------------------------------------------
preflight() {  # fresh run only; read only
  guard || refuse "const guard not GREEN; change nothing"
  local up adm meas dr sl fr
  read -r up adm meas dr sl fr <<< "$(hotel_state)"
  R0=$(rooms)
  log "broker: up=$up admission=$adm measurement=${meas:0:16} drain=$dr slots=$sl free=$fr rooms=$R0"
  [ "$meas" = "$NEW" ] && refuse "the hotel already runs the new build; nothing to do"
  [ "$up" = True ] && [ "$adm" = admitted ] || refuse "the hotel is not up and admitted before the roll"
  [ "$meas" = "$CUR" ] || refuse "pin drift: the hotel runs ${meas:0:16}, the plan expects ${CUR:0:16}"
  local pins site
  pins=$(broker_pins); log "broker config pins (count, current, new): $pins"
  case "$pins" in *" True True") ;; *) refuse "the broker does not pin both builds yet (roll.sh pin-patch, then the broker swap)" ;; esac
  site=$(site_list); log "site approved list (rows, current, new): $site"
  case "$site" in *" True True") ;; *) refuse "the site list does not approve both builds yet" ;; esac
  # Rooms and Escape are the two steps an operator does BEFORE apply (drain, close Escape): --check runs
  # before them, so it only reports them. The apply preflight still refuses on both.
  if [ "$CHECK_ONLY" = 1 ]; then log "check: rooms=$R0 (apply needs 0: drain the hotel first)"
  else [ "$R0" = 0 ] || refuse "$HOTEL has rooms=$R0; it must be 0"; fi
  if [[ ",$FLAGS," == *,escape,* ]]; then
    local live maxr popen
    read -r live maxr popen <<< "$(escape_open)"
    log "contest: Escape Open live_rooms=$live max_rooms=$maxr public_open=$popen"
    if [ "$CHECK_ONLY" = 1 ]; then log "check: Escape Open live_rooms=$live max_rooms=$maxr (apply needs both 0: set CATHEDRAL_ESCAPE_OPEN_MAX_ROOMS=0 and wait for the Open room to end)"
    else
      [ "$live" = 0 ] || refuse "Escape Open live_rooms=$live; wait for the Open room to end"
      [ "$maxr" = 0 ] || refuse "Escape Open max_rooms=$maxr; set CATHEDRAL_ESCAPE_OPEN_MAX_ROOMS=0 on the API first (never CATHEDRAL_ESCAPE_OPEN=false)"
    fi
  fi
  snapshot_gate || refuse "$SNAP_WHY"
  local chk; chk=$(host_check)
  while read -r l; do log "host: $l"; done <<< "$chk"
  case "$chk" in *"custom_guest_hold=none"*) ;; *) refuse "a custom guest holds $HOTEL ($(grep -o 'custom_guest_hold=.*' <<< "$chk" || echo 'no marker answer')); nothing changed. Roll it after that launch's return finishes" ;; esac
  case "$chk" in *STAGED_MISSING*) refuse "staged image $NEWIMG is missing" ;; esac
  case "$chk" in *"staged files vs manifest: OK"*) ;; *) refuse "staged image files do not match their manifest" ;; esac
  case "$chk" in *"remeasured=$NEW"*) ;; *) refuse "the staged image no longer measures ${NEW:0:16}" ;; esac
  case "$chk" in *"env: hotel and staged differ only"*) ;; *) refuse "the hotel's sealed.env changed since staging; restage" ;; esac
  case "$chk" in *"kit=${COMMIT:0:7} clean=yes"*) ;; *) refuse "the staged kit is not a clean ${COMMIT:0:7}" ;; esac
  local free; free=$(sed -n 's/^host_free_gib=\([0-9]*\)$/\1/p' <<< "$chk" | head -1)
  if [ -z "$free" ]; then log "host disk: free space not read (host unreachable or df unavailable)"
  elif [ "$free" -lt "$MIN_FREE_GIB" ]; then refuse "the hotel host has ${free} GiB free under its directory; need at least $MIN_FREE_GIB (ROLL_MIN_FREE_GIB)"
  else log "host disk: ${free} GiB free"; fi
  OLDIMG=$(sed -n 's/^current=\([^ ]*\) .*/\1/p' <<< "$chk")
  [ -n "$OLDIMG" ] || refuse "could not read images/current"
  [ "$CHECK_ONLY" = 1 ] || st_set OLDIMG "$OLDIMG"
}

run_apply() {
  CTX="apply $HOTEL"
  exec 9>"$STATE/$HOTEL.lock"; flock -n 9 || { echo "another roll of $HOTEL is running" >&2; exit 1; }
  local phase; phase=$(st_get PHASE)
  case "$phase" in
    ""|done|aborted|rolled_back) [ -n "$phase" ] && mv "$STATE/$HOTEL.env" "$STATE/$HOTEL.env.prev-$TS"
      st_set PHASE preflight; st_set TS "$TS"; bind_plan; st_set STARTED "$TS"
      log "start: image $NEWIMG, current ${CUR:0:16}, new ${NEW:0:16}"
      preflight; st_set PHASE preflight_ok; phase=preflight_ok ;;
    preflight|preflight_ok) st_set TS "$TS"; bind_plan; log "restart after an interrupted preflight"
      preflight; st_set PHASE preflight_ok; phase=preflight_ok ;;
    *) require_bound_plan || exit 1
      TS=$(st_get TS); OLDIMG=$(st_get OLDIMG)
      log "resume from phase $phase (run $TS)"
      guard || { log "REFUSE: const guard not GREEN; resume later"; exit 1; } ;;
  esac
  OLDIMG=${OLDIMG:-$(st_get OLDIMG)}
  # drained: the hotel is closed to new rooms
  if [ "$phase" = preflight_ok ]; then
    st_set PHASE draining; phase=draining
    local code; code=$(drain true)
    [ "$code" = 200 ] || die "drain PATCH answered ${code:-nothing}; the drain may have applied"
    st_set PHASE drained; phase=drained; log "drained at broker"; sleep "$DRAIN_SETTLE"
    local why; why=$(restart_ok) || die "$HOTEL is not empty after the drain ($why); undrained, nothing installed"
    log "0 rooms at broker and hotel, creates in flight included"
  fi
  if [ "$phase" = stuck_drained ]; then
    # resumed after a failed recovery: repeat the recovery of the phase that got stuck. A drain-only
    # stuck run stays drain-only; an older state without STUCK_FROM is treated as installing.
    phase=$(st_get STUCK_FROM)
    case "$phase" in draining|drained|installing|installed|admitted) ;; *) phase=installing ;; esac
    st_set PHASE "$phase"; die "resuming a stuck hotel (recovery of phase $phase)"
  fi
  if [ "$phase" = draining ]; then
    die "resuming an interrupted drain; reading the drain state back"
  fi
  if [ "$phase" = drained ]; then
    # Checked again right before the install, which restarts the guest.
    local why; why=$(restart_ok) || die "$HOTEL is not empty before the install ($why); nothing installed"
    # A snapshot made since the preflight is lost by the install the same way.
    snapshot_gate || die "$SNAP_WHY; undrained, nothing installed"
    local guard; guard=$(restart_check)
    st_set PHASE installing; phase=installing
    local out; out=$(host_install "$TS" "${guard%% *}")
    while read -r l; do log "host: $l"; done <<< "$out"
    case "$out" in
      *RESULT=held*|*RESULT=busy*)
        # The host changed nothing. No recovery: a custom guest hold, or the phase that holds the host
        # lock, owns this hotel's drain, and an undrain here would open it under the hold. The run
        # stays drained; a resume repeats the install.
        st_set PHASE drained
        log "HOLD: $(grep -o 'RESULT=.*' <<< "$out" | head -1). $HOTEL stays drained, nothing installed. Resume with: roll.sh apply $HOTEL"
        exit 1 ;;
      *RESULT=installed*) st_set PHASE installed; phase=installed ;;
      *RESULT=nochange*) st_set PHASE drained; die "host step changed nothing: $(grep -o 'RESULT=nochange.*' <<< "$out")" ;;
      *RESULT=refused*) st_set HOST_ROLLED_BACK 1; die "the installer refused before restarting the guest (live room or a check); files back to $OLDIMG, guest not restarted" ;;
      *RESULT=rolledback*) st_set HOST_ROLLED_BACK 1; die "install failed and was rolled back to $OLDIMG" ;;
      *) die "host step did not finish cleanly; read /root/sealed-roll-*-$TS.log on $HOST" ;;
    esac
  fi
  # installing (resumed) and installed both wait for the broker to admit the NEW build
  if [ "$phase" = installing ] || [ "$phase" = installed ]; then
    wait_admitted "$NEW" || die "the broker has not admitted the new build"
    log "broker admitted the new build ${NEW:0:16} (slots $ADMITTED_SLOTS)"
    local att="$EVID/$HOTEL-attestation-$TS.json" facts
    curl -s -m 30 -o "$att" "$ATTEST_BASE/$HOTEL/attestation"
    facts=$(python3 -I - "$att" "$NEW" <<'PY' 2>&1
import base64, json, sys
d = json.load(open(sys.argv[1])); b = d.get("binding") or {}
rep = base64.b64decode(d["report_b64"])
print("report measurement", "NEW" if rep[0x90:0xC0].hex() == sys.argv[2] else "OTHER",
      "| binding names sealed_secrets:", "sealed_secrets" in b, "sealed_exec:", "sealed_exec" in b)
PY
)
    log "attestation: $facts (saved $att)"
    case "$facts" in *"report measurement NEW"*"sealed_secrets: True sealed_exec: True"*) ;; *) die "the new attestation is not the new build with both sealed keys" ;; esac
    st_set NEW_GOOD 1; st_set PHASE admitted; phase=admitted
  fi
  if [ "${HOLD_DRAINED:-0}" = 1 ] && [ "$phase" = admitted ]; then
    log "HOLD_DRAINED=1: new build admitted, hotel left drained; resume with: roll.sh apply $HOTEL"
    exit 0
  fi
  if [ "$phase" = admitted ]; then
    undrain || die "undrain did not apply (PATCH code and broker readback)"
    st_set PHASE undrained; log "undrained"; sleep "$UNDRAIN_SETTLE"
    guard || { log "STOP: const guard not GREEN after the roll; hotel is undrained on the new build"; exit 1; }
    st_set PHASE "done"; log "DONE $HOTEL on ${NEW:0:16}"
  elif [ "$phase" = undrained ]; then
    guard || { log "STOP: const guard not GREEN after the roll; hotel is undrained on the new build"; exit 1; }
    st_set PHASE "done"; log "DONE $HOTEL on ${NEW:0:16}"
  fi
}

cmd_apply() {
  local a pos=()
  for a in "$@"; do
    case "$a" in
      --check) CHECK_ONLY=1 ;;
      --accept-snapshot-loss) ACCEPT_SNAPSHOT_LOSS=1 ;;
      -*) usage ;;
      *) pos+=("$a") ;;
    esac
  done
  HOTEL=${pos[0]:-}; valid_hotel "$HOTEL" || usage
  [ "${#pos[@]}" = 1 ] || usage
  load_plan || exit 1
  if [ "$CHECK_ONLY" = 1 ]; then
    # Read only: no lock, no state, no drain, no detach. Run it before the drain and before Escape is closed.
    CTX="check $HOTEL"; log "check: $HOTEL image $NEWIMG, current ${CUR:0:16}, new ${NEW:0:16}"
    preflight
    if [ "$CHECK_FAILS" = 0 ]; then log "CHECK OK: every preflight check passed (rooms and Escape are checked again by apply)"; exit 0; fi
    log "CHECK FAILED: $CHECK_FAILS problem(s); fix them before anyone drains $HOTEL or closes Escape"; exit 1
  fi
  if [ "${ROLL_FOREGROUND:-0}" != 1 ] && [ "${ROLL_DETACHED:-0}" != 1 ]; then
    # Read-only refusals first so the caller sees them; then the mutating part detaches so a killed
    # turn cannot strand a drained hotel.
    local ph; ph=$(st_get PHASE)
    case "$ph" in ""|done|aborted|rolled_back|preflight|preflight_ok) CTX="apply $HOTEL"; preflight ;; *) require_bound_plan || exit 1 ;; esac
    detach_env
    systemd-run --unit="roll-apply-$HOTEL-$TS" --collect "${DETACH_ENV[@]}" "$SELF" apply "$HOTEL" || exit 1
    echo "detached as roll-apply-$HOTEL-$TS; follow: tail -f $LOG ; state: $SELF status"
    exit 0
  fi
  run_apply
}

# ---- pin-patch -----------------------------------------------------------------------------------
cmd_pin_patch() {
  local commit=${1:-} out f n=0 pairs=""
  valid_commit "$commit" || usage
  for f in "$PLANS"/*.env; do
    [ -f "$f" ] && [ "$(kv_get "$f" COMMIT)" = "$commit" ] || continue
    pairs="$pairs    (\"$(kv_get "$f" CUR)\", \"$(kv_get "$f" NEW)\"),  # $(basename "$f" .env)
"
    n=$((n + 1))
  done
  [ $n -gt 0 ] || { echo "no staged hotels for $commit under $PLANS" >&2; exit 1; }
  out=$PLANS/pin-$commit.py
  python3 -I - "$HERE/pin_patch_template.py" "$out" "$pairs" <<'PY' || exit 1
import re, sys
tpl, out, pairs = sys.argv[1:4]
for m in re.findall(r'"([0-9a-f]+)"', pairs):
    if len(m) != 96:
        sys.exit("bad measurement in plan: " + m[:16])
src = open(tpl).read()
marker = "PAIRS = []  # __PAIRS__"
if marker not in src:
    sys.exit("template marker missing")
open(out, "w").write(src.replace(marker, "PAIRS = [  # (current: must already be pinned, new), one per staged hotel\n" + pairs + "]"))
PY
  python3 -I -m py_compile "$out" || exit 1
  echo "wrote $out ($n hotels). Use: broker_swap_config.sh [--apply] <broker-binary> $out"
}

# ---- stage ---------------------------------------------------------------------------------------
stage_hotel() {  # HOTEL, COMMIT, API, BUNDLE set; hotel_conf done
  CTX="stage $HOTEL"
  local N=$STAGE_ROOT/stage-$COMMIT UNIT=room-sealed-$HOTEL.service
  scp "${SSHO[@]}" -q "$BUNDLE" "root@$HOST:$STAGE_ROOT/kit-$COMMIT.bundle" || { log "scp failed"; return 1; }
  ssh "${SSHO[@]}" "root@$HOST" bash -s -- "$N" "$HOTEL" "$D" "$COMMIT" "$API" "$STAGE_ROOT" <<'REMOTE' 2>&1 | while read -r l; do log "host: $l"; done
N=$1 H=$2 L=$3 C=$4 API=$5 R=$6
set -euo pipefail
# kit.ready is written only after the whole bootstrap: a failed first attempt is redone from scratch,
# so a retry cannot write a plan for a stage dir without make-dist output or post_hotel.sh.
# Legacy stage dirs (before the marker) count as ready when the last bootstrap step, the copy, is there.
if [ ! -f "$N/kit.ready" ] && [ -d "$N/kit" ] && [ -f "$N/post_hotel.sh" ] && [ -f "$N/post_hotel_guest.sh" ]; then touch "$N/kit.ready"; fi
if [ ! -f "$N/kit.ready" ]; then
  rm -rf "$N/kit" "$N/post_hotel.sh" "$N/post_hotel_guest.sh"
  mkdir -p "$N"
  git clone -q "$R/kit-$C.bundle" "$N/kit" -b main
  git -C "$N/kit" checkout -q --detach "$C"
  git -C "$N/kit" remote set-url origin https://github.com/cathedralai/cathedral-sandbox
  ( cd "$N/kit/room-kit" && ./make-dist.sh "$API" )
  P=$(ls -dt "$R"/stage-*/post_hotel.sh 2>/dev/null | grep -v "^$N/" | head -1 || true)
  [ -n "$P" ] || { echo "no earlier stage dir with post_hotel.sh to copy from"; exit 1; }
  cp -a "$P" "$(dirname "$P")/post_hotel_guest.sh" "$N/"
  touch "$N/kit.ready"
fi
echo "kit=$(git -C "$N/kit" rev-parse --short=7 HEAD) clean=$([ -z "$(git -C "$N/kit" status --porcelain)" ] && echo yes || echo no)"
[ -e "$N/$H" ] && { echo "refuse: $N/$H exists"; exit 1; }
mkdir -p "$N/$H/build" "$N/$H/images"
cp -a "$L/build/"base-* "$N/$H/build/"
sed "s#^SEALED_DIR=.*#SEALED_DIR=$N/$H#" "$L/sealed.env" > "$N/$H/sealed.env"; chmod 600 "$N/$H/sealed.env"
for k in SEALED_ROOM_SEALED_SECRETS SEALED_ROOM_SEALED_EXEC; do
  if grep -q "^$k=" "$N/$H/sealed.env"; then sed -i "s/^$k=.*/$k=1/" "$N/$H/sealed.env"; else echo "$k=1" >> "$N/$H/sealed.env"; fi
done
diff <(grep -vE '^SEALED_DIR=|^SEALED_ROOM_SEALED_(SECRETS|EXEC)=' "$L/sealed.env") <(grep -vE '^SEALED_DIR=|^SEALED_ROOM_SEALED_(SECRETS|EXEC)=' "$N/$H/sealed.env") >/dev/null \
  && echo "env: staged = live except SEALED_DIR and the two flags" || { echo "env: DIFFERS"; exit 1; }
cat > "$N/run-build-$H.sh" <<'BUILD'
#!/bin/bash
N=$1 H=$2 L=$3
rm -f "$N/build-status-$H.log"
bash "$N/kit/room-kit/sealed/build-guest.sh" "$N/$H/sealed.env" > "$N/build-$H.log" 2>&1; rc=$?
if [ $rc = 0 ]; then ( set -a; . "$N/$H/sealed.env" >/dev/null 2>&1; set +a; IMG=$(readlink -f "$N/$H/images/current")
  "$L/venv/bin/sev-snp-measure" --mode snp --vcpus "$SEALED_VCPUS" --vcpu-type "$SEALED_CPU_MODEL" --ovmf "$IMG/OVMF.amdsev.fd" --kernel "$IMG/vmlinuz" --initrd "$IMG/initrd.cpio.zst" --append "$(cat "$IMG/cmdline")" > "$IMG/expected-measurement" ); rc=$?; fi
echo "$H build exit $rc" > "$N/build-status-$H.log"
BUILD
systemd-run --unit="stage-$C-$H" --collect bash "$N/run-build-$H.sh" "$N" "$H" "$L"
echo "build started detached as stage-$C-$H"
REMOTE
  [ "${PIPESTATUS[0]}" = 0 ] || { log "stage setup failed"; return 1; }
  local deadline st; deadline=$(( $(date +%s) + STAGE_TIMEOUT ))
  while :; do
    st=$(ssh -n "${SSHO[@]}" "root@$HOST" "cat $N/build-status-$HOTEL.log 2>/dev/null" 2>/dev/null)
    case "$st" in *"build exit 0"*) break ;; *"build exit"*) log "build failed: $st"; return 1 ;; esac
    [ "$(date +%s)" -lt "$deadline" ] || { log "build did not finish in ${STAGE_TIMEOUT}s"; return 1; }
    sleep "$POLL"
  done
  local col; col=$(ssh "${SSHO[@]}" "root@$HOST" bash -s -- "$N" "$HOTEL" "$D" <<'REMOTE' 2>&1
N=$1 H=$2 L=$3
I=$(readlink -f "$N/$H/images/current"); LI=$(readlink -f "$L/images/current")
NEW=$(tr -d '\n' < "$I/expected-measurement")
LIVE=$(python3 -I -c 'import json,sys;d=json.load(open(sys.argv[1]));print((d.get("binding") or {}).get("measurement") or d.get("measurement") or "?")' "$L/run/attestation.json" 2>/dev/null || echo "?")
cmpr=""; for f in vmlinuz OVMF.amdsev.fd cmdline; do cmp -s "$I/$f" "$LI/$f" && cmpr="$cmpr $f=same" || cmpr="$cmpr $f=DIFF"; done
api=$(zstd -dc "$I/initrd.cpio.zst" | cpio -i --to-stdout --quiet ./opt/room-kit/versions.lock opt/room-kit/versions.lock 2>/dev/null | grep ^CATHEDRAL_COMMIT=)
kc=$(zstd -dc "$I/initrd.cpio.zst" | cpio -i --to-stdout --quiet ./opt/room-kit/KIT_COMMIT opt/room-kit/KIT_COMMIT 2>/dev/null | cut -c1-7)
dbg=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1])).get("debug"))' "$I/manifest.json")
echo "$H NEWIMG=$(basename "$I") NEW=$NEW LIVE=$LIVE |$cmpr | kit=$(git -C "$N/kit" rev-parse --short=7 HEAD) initrd_kit=$kc api=$api debug=$dbg"
REMOTE
)
  echo "$col" >> "$PLANS/stage-$COMMIT.txt"; log "collect: $col"
  local newimg new live up adm cur dr sl fr
  newimg=$(sed -n 's/.* NEWIMG=\([^ ]*\) .*/\1/p' <<< "$col"); new=$(sed -n 's/.* NEW=\([0-9a-f]*\) .*/\1/p' <<< "$col")
  live=$(sed -n 's/.* LIVE=\([0-9a-f?]*\) .*/\1/p' <<< "$col")
  valid_meas "$new" || { log "no valid new measurement in collect output"; return 1; }
  case "$col" in *"kit=${COMMIT:0:7} initrd_kit=${COMMIT:0:7} api=CATHEDRAL_COMMIT=$API"*"debug=False"*) ;; *) log "stage facts do not match commit $COMMIT / api $API / debug False"; return 1 ;; esac
  read -r up adm cur dr sl fr <<< "$(hotel_state)"
  if ! { [ "$up" = True ] && [ "$adm" = admitted ] && valid_meas "$cur"; }; then log "hotel is not up and admitted at the broker; no plan written"; return 1; fi
  [ "$live" = "$cur" ] || log "note: hotel attestation file says ${live:0:16}, broker says ${cur:0:16}; the plan uses the broker's value"
  [ "$new" = "$cur" ] && log "note: the new build equals the current build; nothing to roll"
  {
    echo "COMMIT=$COMMIT"; echo "API=$API"; echo "STAGE=$N"; echo "NEWIMG=$newimg"
    echo "CUR=$cur"; echo "NEW=$new"; echo "STAGED_AT=$TS"
  } > "$PLANS/$HOTEL.env"
  log "plan written: $PLANS/$HOTEL.env (current ${cur:0:16} -> new ${new:0:16})"
}

cmd_stage() {
  COMMIT=${1:-}; shift || true
  valid_commit "$COMMIT" && [ $# -gt 0 ] || usage
  local h; for h in "$@"; do
    if ! { valid_hotel "$h" && hotel_conf "$h"; }; then echo "unknown hotel: $h" >&2; exit 2; fi
  done
  if [ "${ROLL_FOREGROUND:-0}" != 1 ] && [ "${ROLL_DETACHED:-0}" != 1 ]; then
    detach_env
    systemd-run --unit="roll-stage-${COMMIT:0:7}-$TS" --collect "${DETACH_ENV[@]}" "$SELF" stage "$COMMIT" "$@" || exit 1
    echo "detached as roll-stage-${COMMIT:0:7}-$TS; follow: tail -f $LOG"; exit 0
  fi
  CTX="stage ${COMMIT:0:7}"
  local src=$ROLL_HOME/src/$COMMIT-$TS; mkdir -p "$ROLL_HOME/src"
  gh repo clone "$REPO" "$src" -- -q || { log "clone failed"; exit 1; }
  git -C "$src" checkout -q --detach "$COMMIT" || { log "commit $COMMIT not found"; exit 1; }
  # KIT_COMMIT is measured into the initrd: the commit must stay reachable on main (merge-commit the pin PR).
  git -C "$src" merge-base --is-ancestor "$COMMIT" origin/main || { log "REFUSE: $COMMIT is not on main; merge the pin PR with a merge commit first"; exit 1; }
  API=$(sed -n 's/^CATHEDRAL_COMMIT=//p' "$src/room-kit/versions.lock" | head -1)
  [[ "$API" =~ ^[0-9a-f]{7,40}$ ]] || { log "no CATHEDRAL_COMMIT in versions.lock"; exit 1; }
  BUNDLE=$src.bundle
  git -C "$src" bundle create -q "$BUNDLE" main 2>/dev/null || { log "bundle failed"; exit 1; }
  local rc=0
  for h in "$@"; do HOTEL=$h; hotel_conf "$h"; stage_hotel || rc=1; done
  rm -rf "$src" "$BUNDLE"
  if [ $rc = 0 ]; then log "stage done for $COMMIT; next: roll.sh pin-patch $COMMIT"; else log "stage finished with failures"; fi
  exit $rc
}

# ---- status --------------------------------------------------------------------------------------
cmd_status() {
  local f h
  echo "plans:"
  for f in "$PLANS"/*.env; do [ -f "$f" ] || continue
    echo "  $(basename "$f" .env) commit=$(kv_get "$f" COMMIT) image=$(kv_get "$f" NEWIMG) cur=$(kv_get "$f" CUR | cut -c1-8) new=$(kv_get "$f" NEW | cut -c1-8)"
  done
  echo "state:"
  for f in "$STATE"/*.env; do [ -f "$f" ] || continue
    h=$(basename "$f" .env)
    echo "  $h phase=$(kv_get "$f" PHASE) run=$(kv_get "$f" TS) commit=$(kv_get "$f" COMMIT)"
  done
  echo "units:"
  systemctl list-units --all --no-legend 'roll-apply-*' 'roll-stage-*' 2>/dev/null | awk '{print "  " $1, $3, $4}'
  echo "log: $LOG"
}

# lock <hotel>: copy the sealed kit scripts and rewrite units only. No guest
# restart (write-units.sh never starts/stops). With
# /etc/cathedral/restart-lock-<hotel>.env present, the unit gains RefuseManualStop.
cmd_lock() {
  local hotel=${1:-}
  [ -n "$hotel" ] && valid_hotel "$hotel" || { echo "usage: roll.sh lock <hotel>" >&2; exit 2; }
  hotel_conf "$hotel" || { echo "hotel $hotel not in $HOTELS_CONF" >&2; exit 2; }
  CTX="lock $hotel"
  local kit_src=$HERE/../../room-kit
  [ -x "$kit_src/sealed/write-units.sh" ] || { echo "room-kit write-units.sh missing next to roll.sh" >&2; exit 2; }
  local remote_kit=$STAGE_ROOT/lock-kit-$hotel
  log "lock: copy kit + rewrite units on $HOST:$D (no guest restart)"
  ssh "${SSHO[@]}" "root@$HOST" "mkdir -p $(printf %q "$remote_kit/sealed")" || { log "mkdir kit failed"; exit 1; }
  scp "${SSHO[@]}" -q \
    "$kit_src/sealed/host-net.sh" "$kit_src/sealed/launch-guest.sh" "$kit_src/sealed/sealed-guest-ctl.sh" \
    "$kit_src/sealed/write-units.sh" "$kit_src/sealed/host-lock.sh" "$kit_src/sealed/guest-constants.sh" \
    "root@$HOST:$remote_kit/sealed/" || { log "scp kit failed"; exit 1; }
  {
    cat "$HOST_LOCK_LIB"
    cat <<'REMOTE'
D=$1 KIT=$2 H=$3 MAX=$4
snp_lock_take roll lock "$H" - "$MAX" 2>&1 || { echo "RESULT=busy nothing changed"; exit 0; }
trap snp_lock_release EXIT
chmod +x "$KIT/sealed/"*.sh
install -m 0755 "$KIT/sealed/host-net.sh" "$KIT/sealed/launch-guest.sh" "$KIT/sealed/sealed-guest-ctl.sh" -t "$D/"
install -m 0644 "$KIT/sealed/host-lock.sh" -t "$D/"
install -m 0644 "$KIT/sealed/guest-constants.sh" -t "$D/" 2>/dev/null || true
"$KIT/sealed/write-units.sh" "$D/sealed.env"
# Read back: unit text must name the hotel; RefuseManualStop only when the lock env is present.
UNIT=room-sealed-$H.service
grep -q "Sealed hotel $H" "/etc/systemd/system/$UNIT" || { echo "RESULT=failed unit text missing hotel name"; exit 1; }
if [ -f "/etc/cathedral/restart-lock-$H.env" ]; then
  grep -q '^RefuseManualStop=yes' "/etc/systemd/system/$UNIT" \
    || { echo "RESULT=failed locked hotel unit lacks RefuseManualStop"; exit 1; }
  echo "RESULT=locked RefuseManualStop=yes unit=$UNIT"
else
  ! grep -q '^RefuseManualStop=yes' "/etc/systemd/system/$UNIT" \
    || { echo "RESULT=failed unlocked hotel unexpectedly has RefuseManualStop"; exit 1; }
  echo "RESULT=units_rewritten no_lock_env unit=$UNIT"
fi
REMOTE
  } | ssh "${SSHO[@]}" "root@$HOST" timeout --kill-after=30s 600 \
      bash -s -- "$D" "$remote_kit" "$hotel" 600 2>&1 | tee -a "$LOG"
}

case "${1:-}" in
  stage) shift; require_conf; cmd_stage "$@" ;;
  pin-patch) shift; cmd_pin_patch "$@" ;;
  apply) shift; require_conf; cmd_apply "$@" ;;
  lock) shift; require_conf; cmd_lock "$@" ;;
  status) cmd_status ;;
  *) usage ;;
esac
