# Room kit

The room kit makes one Linux machine into a room host. A room host runs
sandboxes for one customer. Each sandbox runs under gVisor (runsc). The
customer API is on port 443 with a real TLS certificate.

## What the kit does

1. **Assess** (`assess.py`). It reads the machine and writes `machine.json`.
   It changes nothing. It finds CPU, RAM, disk, file system, KVM, SEV-SNP or
   TDX, kernel, cgroup v2, open ports, and workloads that already run (host
   Docker containers and VMs).
2. **Size** (`size.py`). It reads `machine.json` and calculates the number of
   sandbox slots for one shape (default 1 vCPU, 4 GiB, 10 GiB). It subtracts
   a host reserve and the workloads that already run. It writes `size.json`
   with the slots, the limiting resource, and the API quota.
3. **Deploy** (`install.sh`). It installs and starts the room.
4. **Health** (`room_health.py`). The front desk polls
   `GET https://<host>/room/health` with the room API key. The endpoint gives
   the room id, runtime, kernel isolation proof, machine summary, slots, used
   slots and free slots.

## Requirements for a machine

- Ubuntu 24.04 or 26.04, x86-64, root access, cgroup v2.
- systemd, Docker Engine and containerd. If `dockerd` is missing, the kit
  installs the `docker.io` package.
- Disk: a spare block device (the kit formats it as xfs), or free space on
  the root file system for a sparse loop image. Keep the root file system
  below 70 % full.
- Network: inbound TCP 443 from the internet. Outbound HTTPS to Docker Hub
  (or `ROOM_REGISTRY_MIRRORS`, default mirror.gcr.io), Let's Encrypt, GitHub
  (uv, Caddy, Python), storage.googleapis.com (gVisor) and PyPI (the pinned
  wheel set). Port 80 is not used.
- DNS: an A record for `ROOM_HOSTNAME` to the machine IP, DNS only, before
  you run the installer.
- A free private /22 or larger for the guest bridge (one address per sandbox).
  One Linux bridge takes at most 1,024 ports, so one bridge serves at most
  1,023 rooms with a network. With `ROOM_NETS` unset or `ROOM_NETS=auto` (the
  default) the kit adds room networks when the host can hold more rooms (see
  "Room networks"). Rooms with network `none` use no bridge port.

## Room networks

One Linux bridge takes at most 1,024 ports. A host that can hold more than
1,023 rooms with a network needs more bridges ("room networks").

With `ROOM_NETS` unset or `ROOM_NETS=auto` (the default on a new install), the installer does this:

1. It sizes the host by CPU, memory and disk, with no bridge limit.
2. If the main bridge holds that many rooms (`ROOM_BRIDGE_PORT_CAP`), it
   adds no room network.
3. Otherwise it makes one room network for each `ROOM_NET_SIZE` rooms
   (default 1,000). It cuts the CIDRs from `ROOM_NETS_POOL` (default
   10.214.0.0/16) and skips CIDRs that other host networks use.
4. It writes the CIDRs to the resolved `/etc/pool-room/room.env` and sizes
   the host again with the room networks.

To choose the CIDRs yourself, set `ROOM_NETS` to a space-separated list.
`ROOM_NETS=none` or `ROOM_NETS=off` keeps every room on the main bridge. An
empty `ROOM_NETS` does the same. `ROOM_NETS=auto` still means the sized plan.

For every room network the kit adds the same firewall rules as for the main
bridge (`room-net.sh`, by bridge name `${ROOM_NET_BRIDGE_PREFIX}N`). The
same script refuses a room-network CIDR that another host route already uses.
Guests
use `ROOM_DNS`. The kit sets these API settings (`/etc/pool-room/api.env`)
when the resolved `ROOM_NETS` list is not empty:

| Setting | Value from the kit | Meaning |
|---|---|---|
| `CATHEDRAL_ROOM_NETWORKS` | count of `ROOM_NETS` | Number of room networks. Unset or 0: no room networks. |
| `CATHEDRAL_ROOM_NETWORK_SUBNETS` | `ROOM_NETS`, comma separated | One subnet per network. |
| `CATHEDRAL_ROOM_NETWORK_SIZE` | `ROOM_NET_SIZE` | Rooms per network (max 1,023). |
| `CATHEDRAL_ROOM_NETWORK_PREFIX` | `$ROOM_ID-net` | Docker network name prefix. |
| `CATHEDRAL_ROOM_NETWORK_BRIDGE_PREFIX` | `ROOM_NET_BRIDGE_PREFIX` | Linux bridge name prefix: bridge N is `<prefix>N`. |
| `CATHEDRAL_ROOM_NETWORK_DNS` | `ROOM_DNS` | Name servers for guests on room networks. |

`GET /v1/quota` shows `room_networks`, with the use of each network.

`CATHEDRAL_ROOM_NETWORK_DNS` is set from `ROOM_DNS` in `profiles/v1.sh` whenever
`ROOM_NETS` resolved to one or more CIDRs. The other `CATHEDRAL_ROOM_NETWORK_*`
settings in the table come from the same place.

## Receipts

`ROOM_RECEIPTS=1` is the default for a new install. `ROOM_RECEIPTS=0` turns
receipts off. The installer starts `<ROOM_ID>-receipts.service`
(`room_receipts.py`).

What it turns on: an Ed25519 receipt chain for every route that changes a
room, the hotel or an account: create, exec, processes, delete, network
policy, files, tar, directories, terminals, ports, snapshots, workspaces,
secrets and images (the list and the routes left unsigned, each with its
reason: `docs/AB385_GUEST_SIGNED_ROUTES.md`). The process listens on
`ROOM_RECEIPTS_LISTEN` (default `127.0.0.1:18092`). That port is not
`ROOM_API_PORT` and not `ROOM_HEALTH_PORT`. It proxies those calls to the
room API on `127.0.0.1:ROOM_API_PORT`. When receipts are on, Caddy sends
every request except `/room/health` to that listener. `/room/health` stays
on the health port, so health still answers on
`https://<host>/room/health`. With `ROOM_TLS=off` there is no Caddy; the
receipt listener is the signing front and health stays on
`127.0.0.1:ROOM_HEALTH_PORT`.

On a normal host the binding says `level` `hotel` (schema
`cathedral_hotel_binding_v1`). It does not read
`/sys/kernel/config/tsm/report`, it does not invent an SNP measurement, and
health does not say `sealed`. Verify a chain offline with
`verify_receipts.py`: signature, link to the previous receipt, and head. A
level 1 chain has no SNP report.

For snapshots and forks, `verify_receipts.py` also reads each snapshot receipt and each fork's create receipt (in
list mode, header mode and run mode alike; run mode adds the prefix `check 1: `). It recomputes
`snapshot_content_sha256` from `snapshot_image_id` and `snapshot_work_archive_sha256`, and, when a fork's
`snapshot_receipt_sha256` is in the list, checks that it names an earlier successful snapshot receipt in the same
binding with the same snapshot id, content hash and source room, and is the first receipt to sign that snapshot. A snapshot that was deleted and made again under the same id is treated as one id, so a fork of the second one fails the first-receipt rule; the machine gives every snapshot a fresh id, so this does not happen with an honest machine. A fork whose snapshot receipt is not in the list is
reported as `fork_source: not_in_list` in `chain.forks`, not refused. A fork after a successful delete of its
snapshot is refused. The content hash covers the image id and the hash of the tar of `/work`; the image's layers are
not hashed again at a fork.

`verify_receipts.py --oneshot FILE` checks one one-shot run's file offline (run mode). It takes `--recipe`,
`--context` or `--no-context`, `--run-id`, `--input-sha256`, `--input-file`, `--output-file`,
`--expected-measurement`, `--allowed-measurements`, `--ark-sha256`, `--product` and `--require-sealed`. The other
flags of the list-mode commands (`--receipts`, `--attestation`, `--broker`, `--origin`, `--key-file`,
`--operator-key-file`, `--hotel`, `--sandbox`, `--receipt-header`, `--cathedral-sandbox`, `--save`,
`--owner-pubkey`, `--tls-spki-sha256`, `--require-tls`, `--kds-cache`) are usage errors with exit 2, even with an
empty value. `--skip-amd` is a failed check 1 (exit 1), and `--help` exits 0. Without `--oneshot`, the run-mode flags
(`--allowed-measurements`, `--recipe`, `--run-id`, `--context`, `--no-context`, `--input-sha256`, `--input-file`,
`--output-file`, and an empty `--oneshot`) are usage errors with exit 2: list mode reads none of them. `--product` names the product only
for a version 2 report, which has no CPUID fields; no other version reads the flag, a version 0, 1 or above 5
report fails, a report with CPUID fields names its own product, a family with no layout fails, and a different
`--product` fails. The owner check and the guest TLS key check are list-mode
checks that run mode does not do. The module's header documents the eight checks. Both modes name an attestation whose `kernel_cmdline` is not a string, whose receipt key is not base64 of 32 bytes, or whose `report_b64` is not base64 as an input fault, with the same reason (run mode adds the prefix `check 1: `).

Sealed SNP receipts are a separate path and stay opt-in. `install.sh --sealed`
builds a guest that sets `ROOM_RECEIPTS=1` and its own listen address. Inside
that guest, when the TSM provider is `sev_guest`, the same process keeps the
sealed binding (`cathedral_sealed_hotel_binding_v1`), the SNP report, and
`sealed` true on the receipt listener's health document. A new unsealed host
does not enter that path.

`ROOM_HOTEL_NAME` empty means the installer uses `ROOM_ID`.

### Receipt numbers per room

Every statement that names a room carries `room_sequence` (1, 2, 3 for that
room id under this boot's key) and `room_previous_receipt_sha256` (null for the
first). A room id used again continues its numbers. A bulk delete names no room
and takes no number. A retried sealed secret returns its stored receipt and
takes no new number.

`GET /v1/sandboxes/<id>/receipts` answers with `count` (how many receipts the
room holds) and `room_head` (the `receipt_sha256` of the last one, null when
there are none) beside the receipts. A list numbered 1 to `count`, linked, with
that head, holds every receipt the room had when it was read. An action still
running, or signed after the read, is not in it.

A create that asks for more than one room (`count` other than the integer 1)
is refused with 400 `create_count_refused`, unsent and unsigned, so each room's
list holds its own create.

### Serial rooms

A create whose labels carry `cathedral_serial` = `"1"` makes a serial room: one
signed request at a time, so the order of its receipts is the order things ran.

- The label value must be the string `1`, and not set together with
  `cathedral_pool`: 400 `reserved_label_invalid`. A serial create carries no
  `Idempotency-Key` header (an empty one counts): 400 `idempotency_key_refused`.
- The create receipt carries `serial: true` when it is the room's receipt 1, no
  request for that room id was in flight when it was signed, and no non-read
  request for that room's id was in flight at any moment between the create
  being sent and its receipt being signed (an unsigned write counts, and so
  does a request the API refused). Otherwise the room is an ordinary room. The
  front remembers such ids only while a create is pending; the set holds at
  most 4,096 ids, and a further id that has to be remembered withholds every
  flag until the pending creates end.
- A second signed request while one runs is refused at once with 409
  `room_busy` and is not sent on. The turn ends after the receipt is signed and
  before the answer is written.
- Reads (GET of the room, `/wait`, `/logs`, `/stat`, `/tar`, `/desktop`,
  `/terminals`, a process's `/logs`, `sealed-secrets`, `sealed-env`, `/entries`)
  pass without a token and leave no receipt. Every other route that is not a
  signed route or a delete, the front's own sealed secrets and sealed exec
  included, is refused with 409 `room_serial_unsigned`. Terminal routes and
  access tickets stay refused although they are signed: a terminal runs
  commands that no receipt orders.
- On a serial room each request is sent to the API once, a read or a signed
  GET included (an ordinary room retries a GET whose answer was lost). A read
  whose answer is lost answers 502, signs nothing and does not break the room
  (a read holds no token). A signed request or a delete that reached the API
  and was not answered is signed as a 502, and a signed request whose receipt
  could not be signed leaves none: either breaks the room.
- Once a room is broken, every request that names it, a read included, gets
  409 `room_broken` and is not sent on, except a delete. The room's receipt
  list (`GET /v1/sandboxes/<id>/receipts`) is answered before that and can
  still be read. A 2xx delete ends the room and every mark kept for it.
- Limit: a bulk delete by label (`DELETE /v1/sandboxes?label=...`) names no
  room and is not held back by a busy serial room, so clean-up by label keeps
  working. A room it removes ends with a `room_end` receipt at a later look,
  and any create whose pending time it overlaps gets no flag.
- Limit: routes that name no room are not room requests. They are not held
  back by a serial room and are not in its list. That covers secrets (`PUT`
  and `DELETE /v1/secrets/<name>` change what the later outbound requests of
  a room whose network policy references that secret carry), workspaces (a
  room that mounts a shared workspace can be changed through another room of
  the same owner that mounts it), and listing calls (`GET /v1/sandboxes` and
  `GET /v1/quota` run the API's own expiry collection). A serial room that
  needs its list to be everything that could change it mounts no shared
  workspace and references no hotel secret.

An ordinary room runs requests side by side, as before.

### Terminal sockets (AB#385)

`GET /v1/sandboxes/<id>/terminals/<tid>/ws` with a WebSocket handshake passes
through the front (before, the front dropped `Upgrade` and the API answered a
plain GET with 404). The front needs the hotel key, sends the same handshake to
the room API with its own key and the caller's `Sec-WebSocket-*` and
`X-Cathedral-Access-Ticket` headers (the API checks and spends the ticket), and
signs `terminal_session_open` on the API's answer: on a 101 with a `session_id`,
in `X-Room-Receipt` on the 101; on a refusal with its status and the hash of
its body. Then it passes raw bytes both ways, frames unread. When either side
ends (or the caller sends nothing for 900 s), it signs `terminal_session_close`
with the same `session_id`, `session_open_receipt_sha256`, `close_reason`,
`duration_ms`, and per direction the byte count and sha256 of the bytes after
the handshake, counted as the front wrote them to the other side's socket
(`client_bytes`/`client_sha256` from the caller to the room,
`room_bytes`/`room_sha256` from the room to the caller; a send cut short counts
only what went out). The close receipt is in the room's receipt
list. The session counts as a request in flight for the room, so the front's
look leaves the room alone while it is open. Serial rooms and
unclaimed pool rooms refuse the socket as before. Not over the miner hotel's TLS
port (501): terminals never reach a miner hotel.

### Receipts when a room ends without a request

The front keeps a table of live rooms (a room enters with its 2xx create and
leaves with a 2xx delete or a `room_end`). Every `ROOM_LOOK_SECONDS` (default
15, 0 turns it off) it copies the table, asks the room API for its list, and
for each copied room the list lacks asks for that one room. Only 404
`sandbox_not_found` and 409 `sandbox_deleting` end a room: one `room_end`
receipt with `status`, `reason` (the API's code), `result_sha256` and
`room_create_receipt_sha256`, which ends the room's incarnation as a delete
does. A room with a request in flight, a room made after the copy, a failed
list and any other answer end nothing. A read of one room's receipts first
looks at that room, with one GET.

Limits: only rooms the front signed a create for; after a front restart the
table is empty and no end is signed for earlier rooms.

### Receipt memory and request threads

The front writes each receipt as one line of this boot's
`ROOM_RECEIPTS_DIR/chain-<boot>-<binding>.jsonl` and keeps only the newest
`ROOM_RECEIPTS_CHAIN_WINDOW` receipts (default 4096; between that and twice
that) in memory. Older receipts are read back from the file by an index of
each line's offset and length, and must match their sequence number; the
receipt lists answer the same bytes as before. A receipt whose line did not
reach the file stays in memory. `ROOM_RECEIPTS_CHAIN_WINDOW=0` keeps every
receipt in memory, as before. The file itself still grows with the chain (on
the guest's `/run` tmpfs).

`ROOM_RECEIPTS_MAX_THREADS` (default 0: no cap, as before) caps the requests
one listener serves at once; at the cap new connections wait in the listen
queue. An open keep-alive connection holds its thread, so set it well above
the connections the broker keeps open. The health loop counts
`runsc-sandbox` processes from `/proc`, with no `pgrep` fork.

### TTL deletes through the front (AB#385)

The room API removes a room past its limit by itself from `expires_at` plus
its 300 s grace, and that removal never passes the front. With receipts on,
the front deletes such a room first. Every `ROOM_REAP_SECONDS` (default 15, 0
leaves TTL deletes to the API alone) it lists the rooms, and for each room
whose `expires_at` lies at least `ROOM_REAP_AFTER_SECONDS` (default 30, at
most 240) in the past it enters the room as a caller's delete does. A room
with another request in flight is left for the next pass; otherwise, in the
same locked step, the room is marked reaping: until the delete is signed,
every new request but a read or a delete gets 409 `room_reaping`. Then it
asks the API for that room again (a heartbeat since the list keeps the room)
and sends one `DELETE`. The answer is signed as a `delete` receipt with
`reason: "ttl"` and `ttl_expires_at`; a lost answer is signed as 502. A busy
serial room and a failed list are left for the next pass. The API's own clean-up and `<ROOM_ID>-reaper.timer` stay as
the backstop (front down or slow); a room they remove is ended by the look
above with a `room_end`. Rooms the API removes for an idle window or a
revoked key are not TTL deletes: they also end with a `room_end`.

### Pre-made rooms

A create whose labels carry `cathedral_pool` = `"1"` makes a pre-made room. It
holds exactly five keys, all present: `image` (a non-empty string),
`resources` (a non-empty object), `network` (exactly
`{"mode":"deny_all","allow":[]}`), `labels` (without `cathedral_sandbox_id` or
`cathedral_serial`) and `ttl_seconds` (a positive integer, not a boolean), and
carries no `Idempotency-Key`: otherwise 400 `pool_create_invalid`,
`reserved_label_invalid` or `idempotency_key_refused`. Its create receipt carries
`pool: true` when it is the room's receipt 1, nothing was in flight for it, no
request other than a read was forwarded for that id while the create was
pending, the API's answer shows `deny_all`, and its `expires_at` has an offset
and falls after now and no later than 48 hours and 60 seconds from now.

An unclaimed room accepts delete, claim and reads of its record (GET of the
room, `/wait`) only; every other route, the sealed handlers included, is
refused with 409 `pool_room_unclaimed`.

`POST /v1/sandboxes/<id>/claim` with exactly `{"cathedral_sandbox_id": <lower-case
UUID>, "lifetime_seconds": 1..172800}` binds the room. A fresh claim needs: an
unclaimed pool room this boot has the create receipt of, not marked unknown
(below), a list holding the create alone, and at least 300 s before the room's
`expires_at`. It sets the lifetime through the API and signs `claim`
(`cathedral_sandbox_id`, `lifetime_seconds`, `pooled_from` = the create
receipt's hash, `status`, `expires_at`). The lifetime call has one total
deadline of 10 seconds on a monotonic clock, not a timeout per read. A timer
sets an expired flag and cuts the connection, including one whose headers or
body are still arriving. Expiry is also checked against the monotonic clock
itself after the call, so an answer that arrives after the bound counts as
expired even if the timer thread ran late, and whatever was parsed, an expired
call is treated as no answer. The connect and every read get the time that is
left as their timeout. The caller then gets 409
`pool_claim_failed` and the signed claim says status 502, as for any lost
answer. Success answers 200 with the receipt. Any other result signs the claim with its status,
breaks the room (delete only) and answers 409 `pool_claim_failed`: one try per
room. Another sandbox id gets 409 `pool_room_claimed`. A delete meanwhile gets
409 `room_busy`.

A replay is the same sandbox id claiming a claimed room again. It makes no
lifetime call and signs nothing new. The front first does one GET of the room
(a 10 second total deadline, as above). 200 from the API, and the room not
marked unknown when the GET has returned (the mark is read under the ledger
lock after the GET, so a mark set while it was in flight counts): the stored
answer and receipt. 404 or 409: 409 `pool_room_gone`. A 5xx, no answer, the
deadline, or a room marked unknown: 409 `pool_room_unknown`. A replay is a
check at that moment that the room exists. It does not protect against a delete
that lands a moment later. A claim leaves the room's labels alone, so a bulk
delete can remove a claimed room, and this keeps a stored 200 from being
replayed for a room that is already gone.

**Bulk delete and claims.** A bulk delete by label names no room until the API
runs it, so it never runs beside a claim.
- A bulk delete that arrives while a claim is in flight waits for it for at most
  15 seconds from its arrival (one monotonic deadline; the claim's own lifetime
  call is cut at 10 seconds in all). The wait takes the ledger lock with the
  time that is left, and the deadline is checked again under the lock before
  the bulk delete starts, so a thread that was paused past it is refused and no
  counter changes. If a claim is still in flight at 15 seconds, or the lock
  could not be taken in time, the caller gets 409 `bulk_delete_claim_busy`,
  nothing is forwarded, and a line goes to stderr.
- Once forwarded, the front waits for its answer for at most 300 seconds in all
  (monotonic, with the expired flag and the clock check as for the claim, and
  the connect and reads limited to the time left). When that is hit the caller gets
  502 `hotel_api_no_answer`, the signed `bulk_delete` receipt says status 502,
  and the bulk delete counts as uncertain.
- While a bulk delete is waiting or running, a fresh claim is refused with 409
  `pool_bulk_delete_busy` before its lifetime call, so the wait cannot be
  starved, and the API then creates a cold room. Every fresh claim in that time
  is refused, and a bulk delete can run for as long as the API takes. A replay
  is not a fresh claim and is answered as above at any time.
- A caller that leaves while its bulk delete waits ends the wait and nothing is
  forwarded. The front looks every 0.2 seconds and once more right before
  forwarding. The look does not run while the request waits for the ledger lock.
  On the TLS port of a miner hotel a disconnect is not detected: the bulk
  delete is forwarded.

**An uncertain bulk delete.** Certain means a 2xx, or a 4xx, which the machine
sends only before it acts (authentication, the label filter; once it starts
removing rooms it raises no 4xx). Uncertain means any 5xx, no answer, a broken
or unreadable answer, and the front's own 300 second deadline. The machine keeps
running a bulk delete the front stopped waiting for, and it picks its targets
once, when it starts. So after an uncertain one, before the guard clears, the
front marks every pool room it knows, unclaimed or claimed, as unknown. Unknown
changes two things only: a fresh claim on the room gets 409
`pool_room_unknown`, and a stored claim answer is not replayed (409
`pool_room_unknown`). Every other request on the room, a claimed room in use
included, behaves and is signed as before. A 2xx delete of the room, or its
`room_end`, clears the mark, and nothing else does. A pool room made after the
bulk delete ended is not marked.

**A front restart.** A restart of the front in the same guest boot (a crash
under `Restart=on-failure`) makes a new receipt key and binding. A receipt is
only ever served under the binding that signed it: the new front never signs,
replays or continues a claim made before it.
- At start the front lists the pool-labelled rooms the API still has that it
  never created. Until a list is read and parsed, every authorized room request,
  create and bulk delete gets 503 `pool_state_unknown`; the list is retried every
  5 seconds.
- An unclaimed room from before the restart is stale: never claimable, and every
  route but delete, claim and record reads is refused with 409
  `pool_room_stale`. The keeper deletes it; its create's `ttl_seconds` ends it
  anyway.
- A room claimed before the restart keeps working as an ordinary room. Each
  successful claim writes a root-only marker (room, sandbox id, the API room's
  `created_at`, boot id, binding and claim receipt hash; no answer, no receipt)
  before the 200. A marker that matches the listed room, its creation time and
  this boot marks the room claimed-before. Its later receipts are signed under
  the new binding and numbered from 1, a separate (binding, room) group to the
  checker. A claim on it is refused and signs nothing: 409 `pool_room_claimed`
  for another sandbox id; for the same id 409 `pool_room_stale` while the new
  front has signed nothing for the room, and 409 `pool_room_gone` once it has.
- The claim's proof is receipts 1 and 2 under the earlier binding, plus that
  binding's attestation. The broker archives bindings, not receipts or SNP
  reports, so the caller must keep receipts 1 and 2 and the attestation it took
  at claim (`POST /room/attest` with a fresh nonce). Receipts 3 to n signed
  between the claim and the restart are no longer served after it, as for any
  ordinary room. The front keeps each binding's chain and attestation in its own
  file (`chain-<boot_id>-<binding_sha256[:16]>.jsonl`,
  `attestation-<boot_id>-<binding_sha256[:16]>.json`), so a restart never
  appends to or overwrites the earlier ones.

**Pool sizing.** A front restart, planned (a roll) or not (a crash), loses
every unclaimed pool room on that hotel. Size each lane so that the unclaimed
rooms on its other hotels cover peak claims for one refill period: broker
re-attest of the new binding, the keeper tick that retires rooms whose create
names an old binding, and the starts that refill the pool. A lane served by one
hotel has no such cover: after a restart every claim there falls back until
the keeper refills. A miss falls back to a cold create, so undersizing costs
speed, never proof.

Other refusals: 405 for any method but POST (checked before the gate), 400
`claim_request_invalid`, 409 `pool_room_stale` (no create receipt this boot),
`pool_room_claimed` (claimed for another sandbox, before or after a restart),
`pool_room_gone` (the room has ended, was deleted, or a replay finds it gone),
`pool_room_unknown` (see above), `room_not_pool`, `pool_room_used`,
`pool_room_expiring`.

Limits:
- A request that signs a receipt holds the ledger lock while the receipt is
  written. If storage blocks there, requests waiting for that lock wait with it,
  the signing step of a claim included, and so do the releases at the end of
  every request. Only the bulk delete's own wait is bounded against this, by
  taking the lock with a timeout. The front never holds the ledger lock across a
  call to the API.
- Any holder of the machine's bearer key can send bulk deletes one after another
  and keep fresh claims refused. There is no throttle for bulk deletes; the API
  side then answers those claims as sold out.
- A bulk delete by label names no room, so while one waits or runs it refuses
  fresh claims for every room, even if its label would not match that room. A
  room it removes ends with a `room_end` receipt at a later look. A create that
  overlaps a bulk delete while it runs gets no `pool` flag; one that overlaps
  only its waiting still can.
- The machine picks a bulk delete's targets under a provider lock when it
  starts. If that lock stalls for longer than the front's wait, a bulk delete
  the front gave up on could still reach a pool room made after the front gave
  up.

### Fresh report over caller data (sealed only)

`POST /room/attest` on the receipt front asks the processor for a new SNP
report whose REPORT_DATA is the caller's 64 bytes. Auth is the hotel API key
(`Authorization: Bearer <key>`), as for `/room/receipts`.

Request: `{"report_data_hex": "<128 hex characters>"}`. The hotel puts those
64 bytes in REPORT_DATA verbatim. It does not hash them. So the caller must
send a digest of what it binds (for example sha512 of its own statement)
and check REPORT_DATA against the same digest.

Answer 200:

```json
{"report_b64": "...", "cert_chain": {"vcek": "...", "ask": "...", "ark": "..."},
 "binding_sha256": "<this boot's binding sha256>", "measurement": "<hex>", "generated_at": 1761400000}
```

- `binding_sha256` is the same value as in `GET /room/attestation`. The
  report comes from the same guest: the hotel refuses (500
  `attest_failed`) when its measurement differs from the binding.
- `cert_chain` comes from the host certificate table (configfs-tsm
  `auxblob`). It is `null` unless VCEK, ASK and ARK are all there; then
  fetch them from AMD KDS.
- 400: `report_data_hex` missing, not hex, or not exactly 128 characters.
- 401: no key or a wrong key.
- 503 `{"error":"not_sealed"}`: a level 1 hotel. It has no SNP report.
- 429 `attest_rate_limit` with `Retry-After`: more than
  `ROOM_ATTEST_PER_MINUTE` reports in 60 s for that guest (default 30;
  set it in the receipts unit environment). The broker sends
  `X-Cathedral-Guest`; a direct hotel-key call shares a `_direct` bucket.
  Bad requests do not use a slot.
- Optional `"sandbox_id"`: the answer also has `"room": {"sandbox_id",
  "create_receipt"}`, that room's signed create receipt from this boot
  (`null` when there is none). Through the broker only the guest's own
  rooms are accepted (404 `room_not_found` otherwise).

## Per-room tunables

A create may carry `"tunables"`: the start-up tunables document of the TEE box
and the Escape challenge (`{"schema": 1, ...}`, `cathedral/tee_box/tunables.py`:
same keys, bounds and sha256). They act on that room only
(`cathedral/room_tunables.py`):

| key | how the room gets it |
|---|---|
| `runsc.directfs`, `runsc.overlay2`, `runsc.net_channels` | the room starts under `--runtime runsc-tun-<d1\|d0>-<root\|all>-n<1..4>` |
| `docker.log_driver` | `docker run --log-driver` of that container |
| `image.prime` | `page_cache`: `docker save` of the room's image to /dev/null before it starts |
| `pool.*`, `boot.create_concurrency` | hotel-wide: any value but the default is 400 `tunables_not_per_room` |

- The installer registers the 16 runsc variants in the room daemon
  (`lib/tunable_runtimes.py`): the hotel's `ROOM_RUNSC_FLAGS` without
  `--directfs`, `--overlay2` and `--num-network-channels`, then those three
  set explicitly. The default runtime stays `runsc`; a room without
  `tunables` starts as before. The API reads the daemon's runtimes and
  refuses (409 `tunables_unavailable`) a variant that is missing or is not
  that rule, so the room never claims flags it does not run.
- 400 `invalid_tunables`: unknown or pinned key, wrong type, out of range,
  float, wrong schema. 400 `tunables_unsupported`: a DinD image.
- The create answer and `GET /v1/sandboxes/<id>` carry `"tunables"`:
  `{"schema": "cathedral_room_tunables_v1", "status": "applied", "sha256",
  "values", "runtime", "runtime_args", "log_driver", "image_prime"}`.
  `sha256` is the document's sha256 as the challenge computes it.
- The create receipt signs `tunables`, `tunables_sha256` (computed by the
  receipt front from the values), `tunables_runtime` and
  `tunables_runtime_args`. On a sealed hotel the receipt key is in the
  binding that the boot SNP report covers, and `POST /room/attest` with
  `sandbox_id` returns that receipt beside a fresh report.
  `verify_receipts.py` checks the sha256 and lists each room's
  `room_tunables`.
- `overlay2` `root:self` and `all:self` keep writes in the room's own
  storage, but a snapshot of such a room does not see its root file
  system writes (the hotel default is `--overlay2=none` for that reason).

## Room egress policy

Each room has one policy: `internet`, `deny_all` or `allowlist`. The hotel
applies it outside the room. The room cannot change it.

`room_egress.py` (unit `<ROOM_ID>-egress.service`, root) does the work:

- **nftables.** One table per hotel (`ip` and `bridge` family). A room address
  that has no policy has no egress (deny by default). Sets hold the rooms with
  internet, the rooms with hostnames, and the pairs (room address, allowed
  IPv4 address or CIDR). A change is one nftables transaction.
- **DNS.** All DNS from a fenced room goes to the hotel resolver on the bridge
  gateway, whatever server the room asks. It answers allowed names only
  (NXDOMAIN for other names, REFUSED for `deny_all`).
- **Egress proxy for hostnames.** TCP 443 and 80 from a room with hostnames
  go to the proxy on the gateway. The proxy reads the TLS SNI or the HTTP
  Host, checks it against the room's list, resolves the name itself and
  connects to that answer only (public IPv4 only). A connection with no name
  or another name closes.
- **Port binding.** Frames from a room's bridge port must carry the room's
  MAC and address, so a room with raw sockets cannot take another room's
  address and policy.

Why a proxy and not DNS answers in an address set: many allowed names share
CDN addresses with names that are not allowed. The proxy connects to the
address of the allowed name, so an allowed address does not open other names.

Allowlist entries: hostnames, `*.suffix` wildcards (subdomains only, not the
suffix), IPv4 addresses and IPv4 CIDRs, at most 256. Hostnames and wildcards
work on TCP 80 and 443 only (`host:443` opens TLS alone; a bare hostname
opens both). Addresses and CIDRs work on every port.
`room-net.sh` still drops private and link-local ranges, so an allowlist
cannot open them. IPv6 is not supported.

The API sends the policy to the daemon over `/run/pool-room-egress/control.sock`
after each start and on each `PUT /v1/sandboxes/{id}/network`. A live switch
also closes open proxy connections the new policy does not allow and deletes
the room's conntrack entries. A room created with network `none` has no
interface and cannot switch (409 `network_not_switchable`). Set
`ROOM_EGRESS=0` to turn the daemon off; then `allowlist` and `deny_all` fail
closed to network `none`, as before.

Every create waits for the daemon. The daemon asks the room Docker daemon
(Engine API on its socket, one call) for the room address. In a create storm
that answer can take many seconds, so the API waits up to 120 s
(`CATHEDRAL_ROOM_EGRESS_TIMEOUT`, 5 to 600) and tries a connect again for 5 s
while the daemon restarts. The Docker daemon, the API, the egress daemon,
health and receipts run with `CPUWeight=1000`. Each room scope has the
default weight, so the control units stay ahead of the rooms.

## Workspaces

`ROOM_WORKSPACES=1` turns on persistent workspaces (#305). The default is 0.
A workspace is a named directory that outlives rooms. A room mounts it
read-write when its create has `"workspace": "<name>"` (or
`{"name", "path", "version_on_delete"}`; the default path is `/workspace`).

- Storage: `$ROOM_DATA_DIR/workspaces`. `room-data.sh` makes it a bind mount
  of itself with `nosuid,nodev,noexec`. The API turns workspaces off (503
  `workspaces_unavailable`) when the mount does not have these options.
- Owner: a hash of the hotel API key plus the broker guest id (header
  `X-Cathedral-Guest`, or the `broker_guest` label on a create). A workspace
  of another owner answers 404 `workspace_not_found`.
- Names: 1 to 63 of `a-z 0-9 - _`. No dots and no slashes.
- Routes: `POST/GET /v1/workspaces`, `GET/DELETE /v1/workspaces/<name>`,
  `POST/GET /v1/workspaces/<name>/versions`,
  `POST /v1/workspaces/<name>/rollback` `{"version": n}`.
- A room delete never deletes the workspace. Delete and rollback answer 409
  `workspace_in_use` while a room mounts it.
- Copies, rollback and delete run in a helper container
  (`CATHEDRAL_WORKSPACE_HELPER_IMAGE`, default `alpine:3.20`) under the room
  runtime, with no network. The API never follows a path inside a workspace.
- Limits: `CATHEDRAL_WORKSPACE_MAX_PER_OWNER` (default 10) and
  `CATHEDRAL_WORKSPACE_MAX_VERSIONS` (default 20). Bytes:
  `ROOM_WORKSPACE_MAX_BYTES` (default 10 GiB) caps each workspace's data
  (what rooms write) with an xfs project quota. A write past it fails with
  ENOSPC in the room. Versions are copies of the data, bounded by the version
  count. The workspace volume must be xfs with `prjquota`, or workspaces are
  off (503 `workspaces_unavailable`). A workspace made before the quota
  mounts uncapped (the API cannot re-tag files rooms made as root) and the
  API logs it.
- Room `/work`: each room's directory is capped at its `disk_gib` with an xfs
  project quota, set before the room starts (`CATHEDRAL_SANDBOX_WORK_QUOTA=1`).
  A room that fills `/work` gets ENOSPC. A create whose cap cannot be set
  fails 503 `work_quota_unavailable`. The API unit holds `CAP_SYS_ADMIN` for
  this only.
- Wedged rooms (AB#1162): a deleted room whose docker kill is still not
  confirmed `CATHEDRAL_SANDBOX_FORCE_KILL_AFTER` seconds (60) after its delete
  gets its runsc sandbox (`runsc-sandbox`, `runsc-gofer` naming its container
  id) killed by the API from the guest, which frees its slot without a guest
  restart. The API unit holds `CAP_KILL` for this only. `GET /v1/quota` usage
  carries `deleting_stuck_sandboxes` (rooms deleting over 10 minutes) and
  `oldest_deleting_seconds`; alert on `deleting_stuck_sandboxes > 0`.
- Sealed hotels: off by default. `SEALED_ROOM_WORKSPACES=1` in `sealed.env`
  turns them on. Without a data disk the workspaces are on the dm-crypt
  scratch whose key is made at boot in guest memory, so a workspace lives
  until the guest restarts. With `SEALED_DATA_GIB` > 0 they are on the
  sealed data volume (LUKS2, a key only that build on that chip can make):
  a workspace outlives a restart of the same build, not yet a new build
  (`sealed/README.md` "Data volume"). Both switches are in the measured
  room.env, so turning one on gives the hotel a new measurement.
- `ROOM_WORKSPACES_SOURCE`: a directory on a volume of its own that
  `room-data.sh` binds at `$ROOM_DATA_DIR/workspaces` instead. When it is
  missing or on the root file system, workspaces stay on the data volume.
## Egress credentials

A room can use a secret without holding its value (#304). The egress
daemon keeps the values and adds them to requests outside the room.

1. Put the value: `PUT /v1/secrets/<NAME>` with `{"value": "Bearer ..."}`.
   Names are `A-Z 0-9 _`, starting with a letter. The value is the full
   header value: 1 to 8,192 visible ASCII characters. No route returns a
   value. `GET /v1/secrets` lists names; `DELETE /v1/secrets/<NAME>` deletes.
2. Reference it in the room policy (create or `PUT .../network`):
   `{"mode": "allowlist", "allow": ["pypi.example"], "credentials": [{"host": "pypi.example", "header": "Authorization", "secret": "PIP_TOKEN"}]}`.
   The host is an exact hostname that the allowlist allows. One entry per
   host, at most 16.
3. In the room, call `http://pypi.example/...` (plain HTTP, port 80). The
   proxy removes any header of that name from the request, adds the value,
   and sends the request over TLS to port 443 with certificate and hostname
   checks (system CA store). It sends `Connection: close`, so there is one
   request for each connection.

- The proxy reads the value for each request: a new value takes effect at
  once, with no room restart. A missing value gives 502 with the secret name.
- A request that gets a value must have a plain head: CRLF line ends, no
  folded lines, no control characters other than tab, header names that are
  HTTP tokens, exactly one `Host` naming the credential host (`:80` allowed),
  a path that starts with a single `/` (not `//`, which a base URL ending in
  `/` joined with a path starting with `/` produces), `HTTP/1.1` or
  `HTTP/1.0`, one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, and one
  body framing: at most one numeric `Content-Length`, or `Transfer-Encoding:
  chunked` alone on HTTP/1.1, and `Expect` only as `100-continue`. Anything
  else gets 400 with the reason and no value. Common HTTP clients and SDKs
  send this form. Requests without a credential are not checked.
- The proxy also drops the room's own header of the credential's name when
  it is spelled with `_` for `-` (`X_Api_Key` for `x-api-key`).
- Port 443 from the room stays a TLS pass-through with no credential.
- The answer of the host goes to the room unchanged. A host that echoes
  request headers shows the value to the room. Give a credential only to a
  host you trust.
- Owner: a hash of the hotel API key plus the broker guest id. A secret of
  another owner is never used and answers 404.
- Limit: 64 secrets per owner, or `ROOM_SECRETS_PER_OWNER` (1 to 65536).
  Sealed hotels set 4096: the platform guest holds the secrets of many
  Polaris users under one owner, and the Polaris API caps each user at 64.
- Storage: memory, and with `ROOM_SECRETS_PERSIST=1` (default) also
  `/var/lib/pool-room-egress/secrets.json` (AES-256-GCM; key file
  `secrets.key`, root only, mode 0600). Sealed hotels set
  `ROOM_SECRETS_PERSIST=0`: values stay in SNP guest memory and a reboot
  loses them.
- Runtime mode (G4): `ROOM_SECRETS_PERSIST=0` with `ROOM_SECRETS_RUNTIME=1`
  also writes one plain file, `secrets.json` (mode 0600), in the egress
  unit's systemd runtime directory `/run/pool-room-egress-secrets` (0700,
  `RuntimeDirectoryPreserve=restart`). A crash or restart of the egress
  unit keeps the values; a stop of the unit, of the docker unit, or of the
  guest removes them. The start refuses unless `RUNTIME_DIRECTORY` is set,
  it is on tmpfs, and no swap is on. An old kit ignores the name and stays
  memory only. Sealed builds take it from `SEALED_ROOM_SECRETS_RUNTIME`
  (default 0).
- Every persisting store saves a put or a delete before it is visible; a
  failed save answers 500 `secret_store_failed` and changes nothing.
- Receipts sign the policy with the credential references (host, header
  name, secret name). No log line, answer or receipt has a value.

## Build the API tarball

The kit installs a pinned commit of this repository. Run
`./make-dist.sh <commit>` in a clone. It writes `dist/cathedral-<commit>.tar.gz`
and prints the sha256. Put both values in `versions.lock`.

## Install

1. Copy the kit to the machine.
2. Put the API key in a file on the machine, for example `/root/room-api-key`,
   mode 600. Use 32 or more characters from `A-Z a-z 0-9 _ -`. The kit does not
   make keys and does not print keys.
3. Copy `room.env.example` to `room.env` and set the values.
4. Run `sudo ./install.sh room.env`.
5. Keep the key file from step 2 (mode 0600, root): a re-run reads it
   again and stops at once without it. The kit keeps its own copy in
   `/etc/pool-room/` (root only, and the service group for health).

Run `install.sh` again to apply a changed `room.env`. The installer is
idempotent.

The installer stops before it changes anything when the key file is
unreadable, when `ROOM_CUSTOMER` is not 1 to 64 characters of
`A-Z a-z 0-9 . _ -`, when rooms are live on the room daemon (stop them or
wait; a restart would end them), or when a pinned download's checksum differs
from `versions.lock`. It fails at the end unless the API answers
`GET /v1/status` with 200 for its own key; "done" is never printed over a
hotel that answers nobody.

## Miner hotel offer

A miner hotel (`install.sh --sealed` with `SEALED_MINER=1`, see `sealed/README.md`) joins only after the miner signs an
offer with the hotkey. `hotel_offer.py` runs on the miner host (not in the guest), reads the guest's own
`GET /room/attestation`, and builds `cathedral_hotel_offer_v1`:

```
pip install py-sr25519-bindings==0.2.2 cryptography
python3 hotel_offer.py --origin https://<public ip>:<SEALED_MINER_PUBLIC_PORT> --hotkey-file <hotkey>
python3 hotel_offer.py --origin ... --hotkey-file <hotkey> --post https://<api>/v1/cathedral/snp/hotel-offers
```

- On a miner using `sealed/host-net.sh`, fetch from the guest:
  add `--attestation-url https://<guest ip>:<SEALED_MINER_TLS_PORT>` (the offer still advertises `--origin`; the
  TLS key check still applies). Since AB#822 the host also reaches its own public port (nat OUTPUT), so a broker
  on the same host can join the hotel; with an older `host-net.sh` it cannot. Or pass the attestation the installer saved, `--attestation <SEALED_DIR>/run/attestation.json`
  (read from the guest over plain HTTP on the tap, so the TLS key check is skipped; the API checks it).
- A refused offer (for example the 422 reason code) is printed to stderr and the command exits 1; only an accepted
  offer exits 0.
- `--hotkey-file` is a plaintext Bittensor hotkey file (`secretSeed`) or a file holding the 32-byte seed as hex,
  mode 600. An encrypted keyfile is refused.
- Before signing it checks that `binding_sha256` is the digest of the binding, that the SNP report commits to the
  binding, that the binding's chip is the report's chip, and that the TLS key that answered is the key in the
  binding. `machine_id` comes from the report's CPU generation and CHIP_ID, as the roster computes it.
- `--sequence` must grow with every offer for the machine (default: unix time). `--withdraw` withdraws the offer.
  `--network` and `--netuid` default to `finney` and 94. An offer is good for the age window the API sets, so
  sign a new one after each guest boot (a new boot is a new binding).
- Without `--post` it prints the offer. The offer grants nothing: the
  API fetches the attestation itself and checks the TLS key, the AMD chain, the published measurement and the
  roster machine.
- Re-offer after every boot without a person: `hotel-offer-refresh/` (a 5-minute systemd timer that posts a new
  offer when `binding_sha256` changes). Install, restart and reboot steps: `docs/ANCHOR_HOTEL_RUNBOOK.md`.
- Not covered here: the signed update channel for a miner hotel, and a miner-side view of offer status.

## What the kit installs

| Item | Location |
|---|---|
| Room Docker daemon (runsc default runtime, own socket, data root, containerd namespace, bridge, iptables off) | `<ROOM_ID>-docker.service`, `/etc/pool-room/daemon.json`, `/run/pool-room/docker.sock` |
| Data volume (xfs, prjquota, no nodev) | `<ROOM_ID>-data.service`, `ROOM_DATA_DIR`, `ROOM_DATA_IMG` or `ROOM_DATA_DEVICE` |
| Guest network rules (own chains only) | `/opt/pool-room/bin/room-net.sh` |
| gVisor runsc (pinned, sha512) | `/opt/pool-room/gvisor` |
| Python 3.12 (uv, pinned) and the cathedral package (pinned commit, sha256) | `/opt/pool-room/python`, `/opt/pool-room/venv`, `/opt/pool-room/src` |
| API (profile) on 127.0.0.1 | `<ROOM_ID>.service` |
| Health endpoint on 127.0.0.1 | `<ROOM_ID>-health.service` |
| Signed receipts (level 1 by default; listener `ROOM_RECEIPTS_LISTEN`) | `<ROOM_ID>-receipts.service` when `ROOM_RECEIPTS=1` |
| TTL reaper (every 60 s; with receipts on, the front deletes due rooms first with a signed receipt, see "TTL deletes through the front") | `<ROOM_ID>-reaper.timer` |
| Caddy (pinned, sha512) on 443. With receipts on, API calls go to the receipt listener; `/room/health` stays on the health port | `<ROOM_ID>-caddy.service`, `/etc/pool-room/Caddyfile` |
| Service user | `poolroom` |

The kit does not edit `/etc/docker/daemon.json` and does not restart the host
Docker daemon. Containers that already run on the host are not touched.

## API profiles

`API_PROFILE` selects the customer API. A profile is `profiles/<name>.sh`.
It defines the API start command, its environment, and how the API key is
passed. The API must listen on `127.0.0.1:ROOM_API_PORT` and must start guests
through `DOCKER_HOST` (the room daemon). Then every guest runs under runsc,
and so do image builds: the API uses the classic builder, because BuildKit
runs `RUN` steps in its own runc worker and ignores the daemon's default
runtime.

- `v1`: the `/v1` sandbox API from cathedral-sandbox
  (`cathedral.cli sandbox serve --runtime docker`, started through
  `room_api.py`, which applies `ROOM_CREATES_PER_MINUTE`).

To add a profile, add `profiles/<name>.sh` with the same four items.

The API refuses to start with an empty key store (`CATHEDRAL_SANDBOX_KEYS`),
a malformed key entry (the shape is `key:project[:slots]`) or a malformed
quota (`CATHEDRAL_SANDBOX_QUOTA` is `rooms:vcpu:memory_gib`). The installer
writes both from `room.env` and the sizing step, so a refusal there points
at `room.env`.

## Remove

Run `sudo ./uninstall.sh`. Options:

- `--keep-runtime` keeps runsc in `/opt/pool-room/gvisor`.
- `--keep-data` keeps the loop image file.

The uninstaller stops and removes the room units, the room containers, the
bridge and its iptables rules, the data volume, Caddy, Python, the service
user and `/etc/pool-room`. It does not touch the host Docker daemon. It does
not remove apt packages. Delete the DNS record yourself.

## Limits

- One room per machine (one Caddy on 443).
- The API keeps sandbox state in memory. A restart of `<ROOM_ID>.service`
  forgets the sandboxes, and its first reconcile pass (about 30 s later)
  removes their containers. `install.sh` stops when rooms are live; wait until
  no room is open, or set `ROOM_RESTART_WITH_ROOMS=1` to end them on purpose.
  A sealed hotel is rebuilt as a new guest, so an update there always ends its
  rooms.
- `GET /v1/status` says `runtime: docker` and `kernel_isolation: true` when
  the room daemon's default runtime is runsc (it asks the daemon). Use
  `/room/health` for the runtime the probe saw.
