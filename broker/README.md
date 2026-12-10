# Central booking (thin broker)

Central booking is one small Go service in front of several room hosts.
A room host ("hotel") is one machine with the room kit (`../room-kit`).
A room is one sandbox. A guest is one customer. The chain is all hotels.

The broker does four things:

| Function | Routes | What it does |
|---|---|---|
| Scatter | `POST /v1/sandboxes` (also `count` up to 10,000; the compat create takes `count` up to 1,000 and answers 201 `{sandboxes, count, errors}`) | Picks a hotel at random, with weight = free rooms. Each hotel has a fixed number of creates in flight (`concurrency`). If a hotel answers 429, the broker tries another hotel. If no hotel has a free room, it answers 429 `no_free_rooms`. If all matching hotels are down or draining, it answers 503 `hotels_unavailable`. |
| Gather | `GET /v1/sandboxes`, `GET /v1/quota`, `GET /v1/usage`, `DELETE /v1/sandboxes?label=` | Asks all hotels in parallel and merges the answers. A guest sees only its own rooms. `/v1/usage` gives hours per hotel, not prices (`"cost": "not_priced_here"`, AB#870). |
| Route | `/v1/sandboxes/<hotel>.<id>/...` | Sends exec, files, tar, heartbeat, delete and the other room calls to the hotel that has the room. |
| Show | `/<guest>/live` | Live view: one tile per hotel, one square per room, live counters. Private: open with the view token or a share link (`POST /v1/live/shares`). |

Room ids are `<hotel id>.<hotel room id>`. The broker adds the label
`broker_guest=<guest>` to each room it creates, and filters on it.

Creates in flight:

- A guest that cancels a create, or goes away, gets no room. The hotel does
  not see the cancel and finishes the room. The broker keeps the hotel call
  open and deletes the room when the hotel answers.
- `DELETE /v1/sandboxes?label=` also catches creates of the same guest that
  the broker received before the delete and that match every label. A
  queued create does not start. A create that a hotel already runs is
  deleted when the hotel answers. Such a create answers 409
  `deleted_during_create`. A create received after the delete runs as usual.
  The broker keeps each delete filter for 15 minutes.

## Room end reasons (AB#864)

When a room of a guest leaves for good, the broker keeps an end record for
24 hours (at most 50,000 per guest, oldest dropped first; kept in
`client-state.json` section `ended_rooms`).

- Any `/v1/sandboxes/<hotel>.<id>[/...]` call on that room answers 410
  `sandbox_gone`:
  `{"error":{"code":"sandbox_gone","message":"..."},"sandbox":{"id":"...","state":"gone","gone_at":"<RFC 3339>","reason":"...","hotel":"..."}}`.
  Background exec results (`GET /v1/sandboxes/<id>/execs/<exec id>`) still
  read. Another guest's room id, or a wrong id, stays 404 `sandbox_not_found`.
- `GET /v1/sandboxes/ended?since=<RFC 3339>&limit=<1..1000, default 100>`
  lists the guest's records gone at or after `since`, newest first:
  `{"ended":[{"id","uuid"?,"hotel","created_at"?,"gone_at","reason","detail"?}],"count":n}`.
- The live stream (`/<guest>/live/events`, also through a share link) sends
  one `event: room_gone` per new record, with the record as `data`. A new
  stream gets records of the last 60 seconds, no older backlog.
- Client path: `GET /v1/sandboxes/<uuid>` of a vanished room answers 200
  `{"id","state":"deleted","end_reason","gone_at"}`; a client delete reads
  `end_reason` `deleted`.

`reason`, best known first:

| Reason | When |
|---|---|
| `oom_killed`, `container_exited` | The hotel listed the room's container as dead before the room ended (`detail` then carries the hotel's removal reason). |
| `deleted`, `ttl_expired`, `idle_timeout`, `key_revoked` | The hotel's `ended` list named the room with this reason. |
| `deleted` | The guest deleted the room, by id or by label. |
| `hotel_removed` | The operator forgot the rooms of a dead miner hotel, or a miner hotel came back without the room. |
| `ttl_expired` | The room left at most 10 s before its listed `expires_at`, or after it. |
| `hotel_restarted` | The room left with a new hotel API start time (`api_started_at` in the hotel list). |
| `unknown` | Anything else. |

The hotel fields (`end_reason` and `container_state` per room, top-level
`ended` and `api_started_at` in the room list) come with a sealed guest
rebuild; a hotel without them gives `deleted`, `ttl_expired`,
`hotel_removed` and `unknown` only.

## Placement

- The broker picks a hotel at random. The weight is free rooms x CPU
  headroom / (create time x (1 + expected queue wait)). CPU is the hotel
  health value `host_cpu_pct`. Create time is a moving average of the hotel
  create call. Expected queue wait is creates queued and running at the
  broker / creates in flight allowed x create time. Before the first data,
  the weight is free rooms.
- A create that waits longer than `max_queue_wait_seconds` (config, default
  10; -1 turns it off) for a create slot moves to another eligible hotel
  with a free room. If there is none, it keeps waiting.
- A create may send `create_timeout_seconds` (1 to 720, native and compat).
  If no create slot (or data connection) at a hotel comes free in that time,
  the create answers 503 `create_timeout` with `Retry-After: 5` and no room
  is started. A create already sent to a hotel is not cut: it runs to the
  hotel's answer. In a batch, rooms not sent by then count as
  `503 create_timeout` in `errors`. Without the field a create waits as before.
  On a hotel with `pull_outside_slot` on (below), the deadline also ends a
  create that is still waiting for its image to pull: it answers 503
  `create_timeout` while the image is still pulling, and the pull goes on.
  The retry finds the image warm. Before, a cold create that found a free
  slot was sent at once and its pull was never cut by the deadline.
- `pull_outside_slot` (hotel config, off by default; a config reload or an
  operator join sets it, a miner join cannot): a create's image is pulled before the create takes a
  create slot (`create_pull.go`), so cold pulls no longer hold the slots that
  warm creates need. The broker asks the hotel to pull through
  `POST /v1/images/prefetch`, as the create's guest; the hotel answers only
  when the image is local. Pulls have their own bound per hotel (its
  `concurrency`), and the creates of one image on one hotel for one guest
  share one pull. A pulled image is warm for 10 minutes, or until the hotel
  goes down, and those creates send no pull. After a broker restart the
  first create of each image waits for one prefetch call (the hotel holds
  the image: no pull). A caller that leaves during the pull starts no room; a
  pull that has started goes on, and one not started yet is dropped when no
  create waits for it. A pull that fails leaves the create to pull in its
  slot as before, with the same answers. Not used for a create with
  `registry_auth`, a fork, a fresh create, an owner-signed create, or a hotel
  that is pin_only, held or at its disk line. A ready-room claim never waits
  for a pull. With it on, a cold create's pull time is in
  `X-Broker-Queue-Ms`, not `X-Broker-Hotel-Ms`.
- `refill_images` (hotel config, 0 = off by default; a config reload sets it,
  no join can): after the hotel comes up again (a sealed hotel's image store
  is empty after every reboot), the broker pulls back up to this many of the
  images its guests used there, newest use first (`refill.go`). The list
  holds the guest prefetches (as before) and the image of every room a
  create started there, except an image with `registry_auth`, a fork, a fresh
  or owner-signed create, and an image built on the hotel. It is saved in
  `state_dir/refill-lists.json` within a second of a new image (a use of a
  listed image refreshes it at most every 10 minutes), so it outlives a
  broker that died with the hotel. For each image the broker asks
  the hotel, as that guest, whether it still holds it, and pulls it, as that
  guest, only when not: a hotel that kept its store costs one GET per image.
  The refill uses the hotel's pull slots (at most 2, never more than half,
  and none while a create's pull waits), never a create slot, so it never
  delays a create. A sealed hotel must be admitted again first (up to 10
  minutes). It stops at `refill_stop_used_pct` of the scratch (default 70,
  under the image cleanup's 85 start and 70 or 75 end, so a refill never
  starts a cleanup) or the prefetch line if lower, on `image_store_full`, or
  when the hotel goes down again. Each run logs one line:
  `hotel <id>: refill: <n> held, <n> pulled, <n> failed of <n> listed`.
- Disk tiers per config hotel (`disk_tiers.go`, AB#1182), all off or today's
  value unless set, all applied by a config reload: `pool_stop_used_pct`
  (no ready-room create at this room disk use or more, and none again until
  5 points under; unset: 80, on again under 80, as before),
  `pool_release_used_pct` (at or over it the pool releases the hotel's idle
  ready rooms, never a claimed or claiming room; at least the stop line;
  default off), `disk_warn_used_pct` (early `[OPS-ALERT] DISK TIER` warning
  when `room_data_used_pct` reaches this value, e.g. 70, clearing 5 points
  under; default off), `ready_rooms_cap` (per key, the most ready rooms this hotel
  holds; the lower of it and `per_hotel` applies, and it also caps
  `spillover_stopped_hotels` when enabled via `PUT /v1/broker/ready-rooms`,
  default off, which refills stopped shared hotels' shares on eligible
  non-reserved, non-lent shared hotels, lowest `room_data_used_pct` first) and
  `disk_tier_alerts`
  (one `[OPS-ALERT] DISK TIER` line when the room disk reaches the pool stop
  line or `disk_admit_used_pct`, one when it is 5 points under again). A
  release always writes one `[OPS-ALERT] DISK TIER` line. The create line
  itself stays `disk_admit_used_pct`.
- A compat exec (`/exec`, `/execs`) without `timeout_seconds` runs under 600 s
  (`default_exec_seconds` in the catalog), not `max_exec_seconds`.
- A hotel whose host memory use is at or above `mem_full_pct` (config,
  default 90; -1 turns it off) takes no new rooms. A hotel may carry its own
  `mem_full_pct` (1 to 100; config, operator join, or PATCH
  `{"mem_full_pct": n}`, `null` back to the broker-wide value; AB#855). It
  replaces the broker-wide value for that hotel, even when that one is -1. A
  PATCH of a config file hotel is not saved: the file keeps the durable
  value. Hotel docs and `/v1/broker/stats` show the limit in force. The value is the hotel
  health value `host_mem_used_pct` (MemTotal minus MemAvailable, so page
  cache does not count). Hotel slots come from an install-time sizing with
  memory overcommit, so free slots alone cannot see rooms that use their
  full memory limit. Such a hotel shows 0 free rooms, and the operator stats
  show `mem_full: true`. When every eligible hotel is full this way, a
  create gets 429 `no_free_rooms`.
- Memory quota (`quota_mem.go`, design in
  `docs/BROKER_ADMIT_BY_MEMORY.md`). A hotel with `"mem_quota_admit": true`
  (config file or operator join; a config reload sets or clears it) takes a
  room only while the room's `resources.memory_gib` (absent: 4) fits
  `limits.memory_gib - usage.memory_gib` of the hotel's own `/v1/quota`,
  less the creates queued or in flight there and those answered since that
  read was asked that may have a room (a 2xx, a 5xx or a lost answer). The sync loop reads it every pass. A read is good for 15 s;
  with no good read (none yet, too old, or an answer without both memory
  fields) the hotel takes no room, that hotel only. The placer weighs a
  hotel by the rooms of the create's size that fit, so an 8 GiB create skips
  a hotel with 4 GiB left while a 2 GiB one still lands. A create no hotel
  has the memory for gets 429 `no_free_rooms` with `quota_mem_full` in its
  `reason`. Ready-room claims are not checked (the ready room is already in
  `usage`); pool creates are. Absent or false: free slots alone, as before.
- Disk budget (AB#831, `disk.go`). A room's disk is its
  `resources.disk_gib` (hotel default 10 GiB). A hotel with
  `"disk_extra_gib": N` in its config entry takes a room above 10 GiB only
  while the extra of its rooms (`disk_gib - 10` each, rooms queued and
  creating included) plus the new room's extra is at most N, and while its
  last health `live.room_data_used_pct` is under 80 (no reading yet passes).
  `0`: rooms of 10 GiB or less only. Absent: no disk limit and no
  `room_data_used_pct` check (the behaviour before AB#831). Rooms of 10 GiB
  or less are never affected. The broker learns each room's disk from the
  create and from the hotel room list, so a restart keeps the count; until
  a hotel's first room list answers after a start, it takes no room above
  10 GiB. When a
  hotel would take the room but none has the disk, the create gets 429
  `disk_sold_out` with `Retry-After: 60` (native and compat).
- Keep `disk_admit_used_pct` at least 10 points over the hotel's image
  cleanup start (`ROOM_IMAGE_GC_HIGH_PCT`: 75 on a shared sealed guest built
  from #940 on, 85 on dedicated, miner and older guests). A line at or just
  over the cleanup start refuses customers as soon as cleanup begins.
- Big rooms (AB#1156, `disk.go`). On a hotel with `disk_admit_used_pct` and
  `"scratch_gib": N` (the size of the volume `room_data_used_pct` is read on,
  the sealed guest's `SEALED_SCRATCH_GIB`), a room above 50 GiB is taken only
  while `N x (disk_admit_used_pct - room_data_used_pct) / 100`, less the whole
  disk of the hotel's other rooms above 50 GiB (queued and creating
  included), is at least its disk. Rooms of 50 GiB or less keep the
  admit-by-use rule. Without `scratch_gib` a big room is admitted by use as
  before. `scratch_gib` needs a restart.
- Declared disk (AB#1185, `disk.go`). On a hotel with `disk_admit_used_pct`,
  `scratch_gib` and `"disk_declared_admit": true`, the big-room test above
  applies to every room: a room of any `disk_gib` (10 GiB when absent) is
  taken only while its whole disk fits in the scratch left under the admit
  line, less the big rooms' disk and the declared disk of creates queued or
  in flight (held from pick to create end or failure). Off (the default):
  rooms of 50 GiB or less are admitted by use. A config reload changes it.
- A create a hotel fails (502 `hotel_unreachable`, or the hotel's own 5xx
  passed through, such as 504 `docker_timeout`) rests that hotel for 10 s,
  and a create in that window gets 503 `hotels_unavailable`. The 5xx carries
  `Retry-After`. It is the hotel's own value when it sent one (`retry_after`
  in its JSON body, else its `Retry-After` header; whole seconds, 1 to 300).
  Else it is the rest left on the hotel that answered, rounded up, at least
  1 s. When that hotel is not resting (a 502 `image_pull_failed` for the
  guest's own image does not rest it) it is 5 s, the value of the broker's
  own 503s. A native create error with `Retry-After` also carries it in the
  body as `retry_after` (seconds), a batch with no room started included;
  the compat path keeps `retry_after_s` (`retry_after.go`). A 2xx, and a 4xx
  that had no `Retry-After` before, get neither.

## Hotel choice

Every hotel is sealed (AB#776): there is no unsealed hotel class. The config
loader refuses a hotel without `"sealed": true`, a join without it gets 400
`invalid_hotel`, and a create (native or client path) with `"sealed": false`
gets 400 `sealed_only`. `"sealed": true` is accepted and changes nothing.

A create can limit the hotels it may use. The broker removes these fields
before it calls the hotel.

| Field | Meaning |
|---|---|
| `"hotels": ["a", "b"]` | Only these hotels. An unknown id gives 409 `unknown_hotel`. |
| `"hotel_labels": {"sealed": "true"}` | Only hotels with every pair. |
| `"exclude_hotel_labels": {"sealed": "true"}` | No hotel with any pair. |
| `"placement": "require"` | The default. A create that names hotels uses only those hotels. |
| `"placement": "prefer"` | Try the named hotels first. If all of them are down, full or fail the create, use another sealed hotel. The other label rules and the guest's hotel list or policy still apply. A create falls back only when the guest has its own hotel list or a policy. A fork never falls back. The answer has `"placement_fallback": true` and the header `X-Broker-Fallback: true`. |
| `"own_hosts_only": true` | Only Cathedral's own hotels: never a miner hotel (one with `miner_hotkey`, the label `miner=true`, or an id that starts with `miner-`), even when the guest policy opts into miner hotels. It holds on every retry, `"prefer"` fallback and queue move. With no own hotel left the create gets the usual 409, 429 or 503. A fork or workspace whose hotel is a miner hotel gets 409. `false` or absent: no limit. Any other value: 400 `invalid_hotel_selection`. |

Hotel labels come from the `labels` object of each hotel in the config.
`GET /v1/broker/hotels` lists hotel ids, labels and free rooms. When no
hotel matches, the broker answers 409 `no_matching_hotel`. When the
matching hotels are full, it answers 429 `no_free_rooms`. If matching hotels
are down or draining (not full), it answers 503 `hotels_unavailable` instead of
claiming they are full. It never uses
a hotel outside the choice, except a `"prefer"` fallback.
Each hotel in `GET /v1/broker/hotels` has `down_since`: the time the broker last
saw it go down, or null while it is up. The broker logs each change between
down and up. It also has `state` and `resting_until`, as in the capacity
catalog. `free_rooms` there is not set to 0 during a rest.

## Guest limits

Each guest in the config can have limits (`guests.go`):

| Field | Meaning |
|---|---|
| `max_rooms` | Rooms running or starting at one time. Absent or 0: 1,000. Over the limit, a create gets 429 `room_limit`. A batch that does not fit is refused as a whole. A single `count` above the limit itself can never fit: 400 `count_over_room_limit`. |
| `max_creates_per_minute` | Rooms the guest may ask for in any 60 s. Absent or 0: no limit. Over the limit, a create gets 429 `create_rate_limit` with `Retry-After`. A single `count` above the limit itself: 400 `count_over_rate_limit` (send at most that many in one call). |
| `default_sealed` | Kept for existing configs and echoed by `GET /v1/quota` and the guest views; it no longer changes placement, since every hotel is sealed (AB#776). |
| `hotels` | The hotel ids the guest may use. Absent: all hotels. Other hotels are not in the guest's hotel list, and a create that names one gets 409 `unknown_hotel`. |
| `policy` | Hotels by selector, in order: `prefer`, `allow`, `deny`. Replaces `hotels`. See "Guest policy and capacity catalog". |
| `own_hosts_only` | `true`: every create of the guest stays on Cathedral's own hotels, never a miner hotel (the same rule as the create flag `"own_hosts_only": true`), even when its `policy` opts into miner hotels. A create cannot turn it off. Miner hotels also leave the guest's capacity catalog. For reserved customers (const). |
| `pin_max_gib` | Image bytes the guest may pin on each hotel (prefetch `"pin": true`). Absent or 0: no pins; a pin gets 403 `pins_not_enabled`. Config only. |
| `ops` | `true`: the guest may run `POST /v1/broker/probe` and reset the counters with `POST /v1/broker/stats`. Other guests get 403. |
| `metered` | `true`: the guest is admitted only on the ledger's allowance, and it starts closed. Needs `state_dir`. See "Metered guests". |
| `escape_fresh_guest` | `{"slots": ["<hotel id>", ...]}`: opts the guest into the AB#683 fresh guest capability on `GET /v1/quota` (`fresh_guest.go`). Absent: off. Needs an explicit `hotels` list holding every slot (no `policy`). Even when set, nothing is advertised and no fresh create is sent unless the top-level `escape_fresh_measurements` lists the launch measurements of guest kits that enforce the guest halves (room-kit #671 #672 #676: durable single-use reservation, expected launch and binding refusal, attempt-bound plant, durable refusal after a broker restart). Each must also be in `sealed_measurements` at start; a change needs a restart. A slot is advertised only while it is in the guest's hotels, is a sealed hotel labelled `escape=true`, is admitted now, and its AMD-verified measurement is in `escape_fresh_measurements` and the live `sealed_measurements`. A fresh create pinned to any other hotel gets 409 `escape_fresh_kit_unverified`, unsent. `GET /v1/quota` is `Cache-Control: no-store`. It also gates the fresh create (`escape_fresh_create.go`): a create carrying `X-Escape-Fresh` or `X-Escape-Expected-Launch` from a guest without this opt-in, or whose expected binding is on a hotel not in its slots and current hotels, gets 403 `escape_fresh_not_enabled` before any hotel call. |
| `postpaid` | `true`: the guest is billed after the fact and never gated on balance. It cannot also be `metered` (the config is refused), and the meter's `freeze-all` answers 409 `guest_postpaid` and freezes nothing. For const (Fred, 22 Nov 2026: bill him, never block him). |

The limits apply to the native routes and to the client (Harbor, ctcli)
routes. `GET /v1/quota` shows the guest its limits.

With `operator_key_sha256` in the config, an operator reads and changes
limits without a restart:

| Route (operator key) | What it does |
|---|---|
| `GET /v1/broker/guests` | Every guest with its limits and active rooms. No key hashes. |
| `PATCH /v1/broker/guests/<id>` | Sets `max_rooms`, `max_creates_per_minute`, `default_sealed`, `hotels`, `policy` (`"policy": null` removes it) `own_hosts_only`, `ready_rooms`, `native_idempotency` and `claim_names_sandbox`. `max_rooms: 0` and `hotels: []` get 400: in config they mean 1,000 rooms and every non-miner hotel. A bad policy gets 400 `invalid_policy`. |

A runtime change stays in memory. A restart goes back to the config file.
A PATCH of a self-serve guest gets 409 `self_serve_guest` (below).

### Self-serve guests (AB#894)

The optional top-level `self_serve` block lets the Polaris API give every
customer a direct broker key without a config file change (`self_serve.go`):

```json
"self_serve": {"id_prefix": "acct-", "max_rooms_ceiling": 50, "max_creates_per_minute": 120, "policy": {"prefer": [...], "allow": [...], "deny": [...]}}
```

Absent: off, and the routes below answer 404. It needs `state_dir`. The
policy is checked like a guest policy. A change to the block needs a restart.

| Route (operator key) | What it does |
|---|---|
| `PUT /v1/broker/self-serve/<id>` | Body `{"key_sha256": "<hex>", "max_rooms": n}`, `max_rooms` 1 to `max_rooms_ceiling`. Creates the guest (201), or replaces its key or `max_rooms` (200). A new key stops the old one at once; the rooms stay the guest's. Answer: `{"id", "max_rooms", "revoked", "active_rooms", "created_at", "created", "key_changed", "max_creates_per_minute", "max_rooms_ceiling"}` (the last two are the block's). |
| `DELETE /v1/broker/self-serve/<id>` | Revokes the key: it leaves the key index at once. The guest and its rooms stay (still metered until they end); a later PUT re-keys it. A DELETE of a guest already revoked writes the file again, so its 200 always means the revoke survives a restart. Unknown id: 404 `guest_not_found`. |
| `GET /v1/broker/self-serve` | `{"guests": [{"id", "max_rooms", "revoked", "active_rooms", "created_at"}]}`. Never a hash. |

Every self-serve guest is forced: `metered: true` (closed until the ledger
sends an allowance), not postpaid, no `hotels` list, the block's `policy`,
`own_hosts_only` and `default_sealed` false, and the block's
`max_creates_per_minute`. A hotel `reserved_for` another guest stays out of
its reach whatever the policy names.

Refusals: an id that does not start with `id_prefix` or does not match
`^[a-z0-9-]{6,64}$` gets 400 `invalid_guest_id`; the id of a config file
guest (const included), the pool guest or the fresh guest gets 409
`guest_exists`; a key hash that is another guest's key, next key or view
token, or the operator, operator read, meter or miner enrollment key, gets
409 `key_in_use`. Bad `key_sha256`: 400 `invalid_key_sha256`; bad
`max_rooms`: 400 `invalid_limit`.

The guests are kept in `state_dir/self-serve-guests.json` (mode 0600,
temporary file, fsync, rename, directory fsync) before a PUT or DELETE
answers. A PUT whose write fails answers 500 `state_write_failed` and
changes nothing. A DELETE whose write fails still revokes the key in memory
and answers 500 `state_write_failed`: send it again, or a restart brings the
key back. At start the file loads after the config file guests and before
the allowances. An entry whose id is now a config file guest's is skipped
with a log line (the file wins) and kept in the file with its key cleared,
so it cannot come back if that file guest goes; a key hash already taken
revokes that entry. Such changes are written back at start. A file that does not
parse is moved aside (`.corrupt-<time>`) and the broker starts with no
self-serve guests: those keys do not work until the API sends them again.
A live reload keeps every self-serve key in the key index it builds; a
reload that adds a file guest with a self-serve id gets 409 `guest_exists`,
and one whose guest key is a self-serve key gets 409 `key_in_use`.
`reserved_for` in the config file must name a config file guest; an operator
can still reserve a hotel for a self-serve guest at runtime (hotel PATCH or
join), which only narrows who else may use that hotel.

### Console room tokens (spec 2d G7)

`room_token_key_id` and `room_token_secret_file` set the shared HMAC key for
the console room token the Polaris API mints (polariscomputer
`cathedral_room_tokens.py`): a short-lived bearer naming one room. Both or
neither. The file holds the raw secret, at least 32 bytes, mode 600 or 640,
and is the same value as the API's `SESSION_GRANT_ROOM_TOKEN_SECRET`; the
broker reads it at start only, so a change needs a restart. Neither set: no
room token verifies. `room_token.go` has the wire format and the checks.

`room_token_enabled` (default off, needs the two above) lets a valid room
token stand in for its room's guest key on that one room's command routes:
`POST /v1/sandboxes/<room>/sealed-exec` (the console terminal), `POST
.../exec`, `POST .../execs`, and `GET` or `DELETE .../execs/<id>`. The request then runs as the room's guest would send it,
with every room check. Any other route or room, an expired, unsigned or
unknown-kid token, a compat client, or the switch off gets the unknown key's
401. `room_token_route.go`.

### Meter routes (AB#890)

`meter_key_sha256` is the SHA-256 of a narrow key for an external meter (the
Polaris API meters const's broker-guest rooms against a Gamma hotkey
account). It allows the two routes below and no other route. The operator
key, the operator read key, the miner enrollment key and guest keys get 401
on them. Without `meter_key_sha256` both answer 404. The digest must be a
SHA-256 hex digest and must differ from the operator key, the operator read
key, the miner enrollment key, and every guest key, next key and view token.
An unknown guest id gets 404 `guest_not_found`.

| Route (meter key) | What it does |
|---|---|
| `GET /v1/broker/guests/<id>/rooms` | The guest's rooms on the hotels it may use, asked like the guest's own `GET /v1/sandboxes` (label `broker_guest=<id>`): `{"rooms": [{"id": "<hotel>.<room>", "hotel", "state", "memory_gib", "vcpu", "created_at"}], "hotel_errors": {"<hotel>": "unavailable"}}`. `state` and `created_at` are the hotel's; `memory_gib` and `vcpu` are the hotel's `resources.memory_gib` and `resources.vcpu` (whole numbers, the ones the hotel's usage multiplies), null when the hotel did not send one. A hotel that does not answer is in `hotel_errors` and its rooms are left out; the call still answers 200. |
| `POST /v1/broker/guests/<id>/freeze-all` | Calls the hotel's `POST /v1/sandboxes/<room>/freeze` for the guest on every room of the list above in state `running`: `{"frozen": [ids], "failed": {"<id>": "<hotel error code>"}, "hotel_errors": {...}}` (`unavailable` when a hotel call got no answer). Rooms in any other state are not touched. It never deletes and never thaws; a second call freezes nothing new. A frozen room still counts in the hotel's own usage and may still be removed by the hotel's TTL or idle sweep. |

## Usage meter

With `state_dir` set, the broker writes a numbered usage reading log for
every room of every guest (`usage_meter.go`): one JSON line per reading in
`state_dir/usage/<first seq>.jsonl`, schema `cathedral_usage_reading_v1`,
fields `seq`, `run` (the broker room id), `guest`, `hotel`, `miner_hotkey`,
`vcpu`, `memory_gib`, `started_at`, `seconds`, `state` (`running` or
`ended`) and `at`. A run gets a reading at first sight (the broker's create
answer, or the first room list that shows it), every
`usage_meter_every_seconds` (default 60) while lists show it, and once
`ended` when it leaves. `seconds` is observed time: a gap over 30 s between
two sightings (a hotel that stops answering, a broker restart) adds nothing,
and a delete adds its tail only when the hotel's last answered list still
showed the room. A bulk delete ends its rooms at the list it takes just
before the delete. A room in that list the meter has no run for yet (no
list of its hotel has answered since start, or a create still in flight)
gets, when the delete succeeds, a first reading at that list's time and its
ended reading, both not billable: the meter has no proof the guest was given
it, and it has 0 observed seconds. A failed delete writes nothing for it; the
next sync meters it as usual.
A room the broker took back from a cancelled or failed
create (its reap, the orphan cleanup, or a recorded leftover) is metered
too, with `"billable": false` (absent means billable).
Readings are cumulative, so a reader keeps the largest per run.
`seconds` is truncated to whole seconds, so a room used and deleted within
one observed second ends at 0. With `usage_meter_min_second` (default
false) the ended reading of a billable run rounds up to the next whole
second, at least 1; running readings and runs that are not billable are
never rounded. Turning it on changes what customers pay: a pricing decision.

| Route (operator key) | What it does |
|---|---|
| `GET /v1/broker/usage-meter?after=<seq>&limit=<n>` | Readings after `after` (default 0) in seq order, at most `limit` (default 500, at most 1,000): `{"readings", "next", "head", "observed_at", "write_errors", "unobserved_hotels", "pending_readings"}`. `pending_readings` counts readings observed but not durable yet (an append waiting for its retry); 0 when all is durable. `next` is the seq of the last reading returned (or `after`), so a reader never skips one. `head` is the highest seq written. `observed_at` is the oldest last answered room list among hotels with live rooms (now if none), leaving out a hotel whose latest list failed and that takes no new room (down, leaving or draining); `unobserved_hotels` counts those. Only durable (fsynced) readings are served; a file whose sync fails at start is served once a retry syncs it. The highest `after` is the acknowledged cursor, kept with the durable head and the highest issued seq in `state_dir/usage/acked.json`, so a seq is never issued twice: a file whose seqs are all at or below the cursor and that is older than 7 days is deleted, after the newest reading of each open run in it is written again under a new seq. Without `state_dir`: 404 `usage_meter_off`. |

Operator note: a usage file that can never be synced (a failing disk)
stalls the feed by design. The route serves nothing above it, so `head`
stops, the ledger stops renewing leases and metered keys close. It shows as
`pending_readings` staying above 0, `write_errors` growing, and the log line
`usage meter: <file>: sync before replay failed`. Fix the disk first. Only
if that fails, as a last resort, stop the broker, move that file out of
`state_dir/usage/` and start the broker again. What that does:

- No served seq is reused: `acked.json` holds the highest issued seq,
  saved before any page served it.
- Every reading in that file leaves the log, also ones already served (the
  ledger has those).
- A run whose newest state was in that file goes back to its last reading
  in another file, or to zero seconds if it has none. The ledger already
  holds a higher mark for it, so it charges nothing more for that run until
  the run passes that mark (the customer's favour).
- An ended run whose end was in that file may never show its final reading.

Known limits (stage 1):

- The readings are the front door's observation, not proof: nothing is
  guest-signed (stage 2).
- A front door crash loses the observed time since each run's last durable
  reading (at most `usage_meter_every_seconds`, plus a delete's tail), in
  the customer's favour. Nothing in a durable reading is lost.
- A delete can count the time from the last sighting to the delete for a
  room that vanished in between: at most one sync interval (2 s) while
  lists answer, at most 30 s when its hotel's lists fail in between.
- If the broker dies between learning that a create failed or was cancelled
  and that reading reaching the disk (milliseconds: the writer is woken at
  once and the path waits up to 3 s for it, outside the broker lock), the
  restarted broker has no record of the failure. It adopts the surviving
  room under the guest's label and meters it as billable until it leaves:
  at most that one room's remaining lifetime, and the room is in the
  guest's own list, so the guest can delete it. Persisting create outcomes
  is a follow-up.
- A room a sync adopted while its create was in flight has billable
  readings until the orphan cleanup lists it, which is as soon as the
  request's creates end (each bounded by the 12 minute create timeout);
  from then on it is `billable: false`.
- A hung disk stalls no broker work: no disk I/O happens under the broker
  lock, a path that saw a turn to not billable waits at most 3 s, and a
  route read waits at most 5 s for a write in progress, then answers what is
  durable without acknowledging or pruning.
- A file that can never be synced stalls the feed (operator note above).
- The broker trusts each hotel's room list. The sync loop adopts any room
  a hotel lists under a guest's label and meters it as that guest's
  billable room, with no check against a create the broker made or against
  the hotels the guest may use. Whoever can make a hotel list such a room
  can bill that guest: anyone holding the hotel's key, or a host that can
  alter the hotel's answers. Today an admitted miner hotel answers over its
  attested guest TLS from the measured guest, and its key is installed in
  the guest so the host never holds it; operator hotels are ours. The
  broker sets no bound on the cost: the count, size and duration of such
  rooms come from the hotel's list, and only the ledger's balance rules
  limit the charge. A room limit does not bound it either: adopted rooms
  count against the guest's `max_rooms`, so they can also refuse the
  guest's own creates. The guest sees such a room in its own list when its
  policy reaches that hotel, and can delete it by id there; a hotel that
  goes on listing a deleted room is metered again after 24 h. This must be
  closed before a hotel we do not operate, or one whose host holds its key,
  carries a metered guest.
- A room seen again after its ended reading is logged and not metered
  again for 24 h.
- While the disk refuses writes, readings queue in memory (about one per
  live room per minute); `pending_readings` counts them.
- If the whole `usage/` is lost, `acked.json` with it, seq restarts at 1: a
  reader whose cursor is above `head` must treat that as an alarm.
- A hotel left out of `observed_at` holds rooms whose seconds are not
  growing; `unobserved_hotels` counts such hotels, not their rooms.
- Replay reads and syncs every retained file at start; its time grows with
  the readings kept (7 days plus whatever is unacknowledged).

## Guest policy and capacity catalog

A guest `policy` chooses hotels by selector, not by a fixed id list
(`capacity.go`). A hotel that joins at runtime is matched by class and label
with no config edit.

```json
"policy": {
  "prefer": [{"label": {"region": "eu"}}],
  "allow":  [{"class": "sealed"}],
  "deny":   [{"hotel": "nc-sealed"}]
}
```

| Part | Meaning |
|---|---|
| Selector | Exactly one of `{"class": "sealed"}`, `{"hotel": "<id>"}` or `{"label": {"k": "v"}}` (every pair). `sealed` is the only class (AB#776); any other class is refused (`invalid_policy`, or a config load error). A hotel id need not exist yet. |
| `prefer` | Tried first. |
| `allow` | Tried only when no preferred hotel has a free room. |
| `deny` | Never used. Wins over `prefer`, `allow` and named `hotels`. |
| `miner_probation` | `true`: the guest sends test traffic, so its `miner=true` opt-in also reaches miner hotels on probation (`miner_probation_seconds`). Without it a guest reaches graduated miner hotels only. Needs a `prefer` or `allow` selector with the label `miner=true`. |

- A create with no hotel choice goes to a preferred hotel while one has a
  free room, else to an allowed hotel. Inside a tier the pick is the usual
  weighted random pick. The answer has `"placement_tier": "prefer"|"allow"`
  and the header `X-Broker-Placement-Tier` (client routes too).
- Named `hotels` must be in the policy's reach (prefer or allow, minus deny),
  else 409 `unknown_hotel`. Tiers still apply among them.
- `max_rooms` is still the cap: at the cap a create gets 429 `room_limit`.
- A miner hotel is denied unless the guest policy explicitly selects
  `{"label": {"miner": "true"}}` in `prefer` or `allow`. A broad sealed
  selector, a named hotel, and a guest with no policy cannot opt in. This
  protects existing customer and Escape guests from newly joined miners.
  Do not opt a customer guest in until the miner-host data isolation and
  attested guest TLS path are proven.
- A guest with no policy keeps `hotels` for non-miner hotels.

Example: `polaris-sealed` gets any sealed hotel except `nc-sealed`, at most
10 rooms:

```json
{"id": "polaris-sealed", "max_rooms": 10,
 "policy": {"prefer": [{"class": "sealed"}], "deny": [{"hotel": "nc-sealed"}]}}
```

### Placement policy for miner hotels (AB#336)

- Reserved customers stay on Cathedral hosts. A broker guest such as const
  sets `"own_hosts_only": true` in its guest config. A customer on the
  shared Polaris guest (Reliquary) gets `"own_hosts_only": true` on each
  create from the API.
- The shared pool uses graduated miner hotels first and falls back to the
  own fleet. A miner in probation has no `graduated=true` label, so no
  selector opts into it:

```json
"policy": {
  "prefer": [{"label": {"miner": "true", "graduated": "true"}}],
  "allow":  [{"class": "sealed"}]
}
```

- The operator adds `graduated=true` to the hotel labels at graduation
  (AB#334). An operator label PATCH replaces the whole label map, so send the
  other labels with it. A miner cannot set its own labels: the enroller join
  and PATCH refuse labels. A hotel that leaves and joins again comes back
  without the label, so it is back in probation.
- A policy replaces the guest's `hotels` list: check what `{"class":
  "sealed"}` reaches before setting it on a live guest.

### Reserved hotels

A hotel can be dedicated to one guest with `"reserved_for": "<guest id>"`
(hotel config, join body, or `PATCH /v1/broker/hotels/<id>`). Every other
guest treats it as denied: no create, no named create (409 `unknown_hotel`),
and it is missing from their catalog. The owner reaches it through its own
policy or hotel list, as before. `PATCH {"reserved_for": null}` releases it:
from then on every policy matches it by class and label, with no guest
config edit. A guest `deny` still wins after a release. An unknown guest id
gets 409 `unknown_guest`.

`nc-sealed` (const today) is the first candidate: the operator sets
`reserved_for: "const"` on it. This change does not do that.

### Lend and reclaim

An idle reserved sealed hotel can go to the pool and come back only after
a re-seal (`lend.go`, design in `docs/DEDICATED_SEALED.md`).

- Lend: `PATCH {"lend": true}` on a sealed hotel reserved for guest X, when
  X has no rooms or creates there (else 409 `owner_rooms_active`). The
  broker checks the hotel's attestation now and records `lent_from: X` and
  `lent_report_id` (the SNP REPORT_ID of the running launch), and clears
  `reserved_for`. Pool guests place there by their policies. X's creates
  never go there: naming it, or a selection only it matches, gets 403
  `hotel_lent`; X's other hotels work as before. Workspace creates skip a
  lent hotel.
- Drain anchor (#952): `PATCH {"drain": true}` on a lent hotel applies the
  drain, then fetches a fresh attestation and records its REPORT_ID as
  `drain_launch_id` (shown in the hotel document, on disk before the PATCH
  answers). A drained lent hotel starts no room, so a launch after that one
  never held a pool room. If the fetch fails, or a create is in flight when
  the drain is set, the drain still applies and `drain_launch_id` is
  `unknown`: send `drain: true` again. Un-drain, a lend, a reclaim and a
  change of the config file's drain clear it.
- Reclaim: `PATCH {"reserved_for": "X", "drain": false}` on the lent hotel.
  It needs the drain set since `drain_launch_id` was recorded (else 409
  `drain_required`), no rooms or creates on the hotel (else 409
  `rooms_active`), and a fresh attestation with a REPORT_ID other than
  `drain_launch_id` and `lent_report_id` (else 409 `reseal_required`:
  destroy and relaunch the sealed machine first). `reserved_for: null` on a
  lent hotel is 409 `hotel_lent`: reclaim is the only way back. A hotel
  lent before this rule has no `drain_launch_id`: send `drain: true` again.
- Other refusals: 409 `hotel_not_reserved`, 409 `hotel_not_sealed`, 422
  `attestation_failed` (also for a report with no REPORT_ID), 502
  `hotel_unreachable`, 400 `invalid_lend` (`lend: false`, or `lend` with
  `reserved_for`). A refused lend or reclaim applies none of the PATCH. A
  lend or reclaim that `state_dir` cannot keep answers 500
  `state_write_failed` and changes nothing.
- Restart: the lend survives it. A joined hotel keeps `lent_from`,
  `lent_report_id` and `drain_launch_id` in `state_dir/hotels.json`; a hotel from the config file
  keeps them in `state_dir/hotel-lends.json`, and that state wins over the
  config file's `reserved_for` at load. Lending a config hotel needs
  `state_dir` (409 `no_state_dir`). The config file cannot set the lend
  fields, and a `hotel-lends.json` that does not parse stops the broker. A
  reclaim removes the entry; the `reserved_for` it sets on a config hotel
  lasts until restart like any `reserved_for` PATCH, so reclaim to the guest
  the config file names.
- Fail closed: a sealed hotel reserved for X whose room list shows a room of
  another guest (or an unlabeled room) becomes lent from X with
  `lent_report_id: "unknown"`, and the broker logs `FAIL CLOSED`. X gets
  `hotel_lent`; pool guests keep placing there. The next attestation
  records the running launch as the baseline; until then a reclaim is 409
  `reseal_required`. After a restart a reserved hotel takes no rooms until
  its first room list (503 `hotels_not_admitted` meanwhile).
- Reserve: `PATCH {"reserved_for": "X"}` on a sealed hotel is 409
  `rooms_active` while another guest's room or any create is on it: drain
  it and wait until they are gone. Otherwise X's creates would land next to
  those rooms before the next room list.

### Capacity catalog

`GET /v1/broker/capacity`:

- Operator key: every hotel with `id`, `class`, `labels`, `up`, `drain`,
  `free_rooms`, `slots`, `reserved_for`, `lent_from`, `down_since`, `source`,
  `admission`, `disk_extra_gib` (null: no disk limit), `disk_extra_used_gib`,
  `room_data_used_pct` (null: no reading yet), `scratch_gib` (null: not set),
  `big_room_free_gib` (the largest room above 50 GiB the hotel takes now;
  null: no `scratch_gib`, admit line or reading), `big_room_held_gib`,
  `mem_pct` (the guest's memory in use from its last good health, as
  `GET /v1/broker/hotels/<id>` shows it; 0 before the first reading),
  `mem_quota_admit`, `quota_mem_gib`, `quota_mem_used_gib` and
  `quota_mem_free_gib` (null: no good read), `quota_mem_held_gib`,
  `quota_mem_read_age_seconds` and `free_rooms_by_mem_gib` (`"2"`, `"4"`,
  `"8"`, `"16"`: the free rooms of that memory size), `resources` (AB#1186: the
  hotel's own `/room/health` block as sent, null when its kit does not send it:
  `memory` total, available, free, `kernel_held_free_bytes` (free CMA, such as
  KHO scratch), `headroom_bytes` (free minus kernel-held), `room_limits_bytes`;
  `disk` measured as df, split into `rooms_bytes` (an estimate: what is left
  after images, snapshots, other and free), `images_bytes`, `snapshots_bytes`,
  `other_bytes` (build cache) and `free_bytes`; `images` with
  `idle_15m_count`; `snapshots` with `count` and `oldest_age_seconds`) and
  `deletes` (`open`, `stuck`, `oldest_age_seconds` from the hotel's
  `/v1/quota`; null before the first good read). Shown only; nothing places by
  them yet. Plus `classes`: for the one class (`sealed`) the totals
  `hotels`, `joined`, `up`, `placeable`, `pending_admission`, `draining`,
  `slots` and `free_rooms`.
- Guest key: only the hotels the guest can reach, each with `tier`
  (`prefer`, `allow`, or `hotels` for a guest with no policy), preferred
  first, plus `guest` with `max_rooms` and `active_rooms`, and `classes`
  over those hotels only. Each hotel also has `disk_used_pct` (how full its
  data volume is; null: no reading yet) and `disk_admit_used_pct` (the fill
  at which it takes no more rooms; null: not set) and `disk_full` (true: the
  disk admission refuses even a base 10 GiB room now; false: it takes one; null:
  no reading yet, so unknown). `free_rooms` is 0 where `disk_full` is true
  (see below). The disk budget fields stay operator only.

`free_rooms` comes from the function the placer uses (`admissibleFree`: 0
when the hotel is down, draining, resting after a failure, at
`mem_full_pct` or not admitted, else its free slots). It is also 0 when the
hotel has a `room_data_used_pct` reading and its disk admission refuses even
a base 10 GiB room (at or over `disk_admit_used_pct`); a hotel with a
`disk_extra_gib` budget, even 0, and a hotel with no reading keep their free
slots (AB#1150). A hotel listed with free rooms takes a create of the base
disk; a bigger room still needs the disk budget (`disk_sold_out`). On a
`mem_quota_admit` hotel it is also at most the 4 GiB rooms its memory quota
still takes; `GET /v1/broker/hotels` lists the same number.
`source` is `broker` for a config hotel and
`join` for a hotel that joined at runtime.

Both views give each hotel `state` and `resting_until` (`retry_after.go`):

- `state` is `down` when the hotel has had no good health answer and no
  room answer for 15 s (`up` is false), `resting` while it is up but rests
  after a failed create (no create or ready-room claim goes to it, and
  `free_rooms` is 0), else `up`. Down wins over resting.
- `resting_until` is the end of the rest in RFC 3339 UTC, rounded up to the
  second, while `state` is `resting`; else null. A create sent after it is
  not refused for the rest.
- An `up` hotel can still take no room: `drain`, `admission`, `list_silent`
  and `free_rooms` say why.

When nothing fits, the error carries `reason` with the count of matching
hotels per state (`matching`, `down`, `draining`, `resting`,
`pending_admission`, `full`). Status codes are as before (409
`no_matching_hotel`, 429 `no_free_rooms` when every matching hotel is full,
503 `hotels_unavailable` otherwise), plus 503 `hotels_not_admitted` when the
only matching hotels with room are waiting for admission.

Guests are apart: the broker labels each room with its guest, lists with
that label only, and answers 404 `sandbox_not_found` to a call on a room of
another guest. The hotel still signs one receipt chain per boot.
`GET /v1/hotels/<id>/receipts` returns that chain to an ops key. Any other
guest receives only the receipts for rooms that guest has owned on that
hotel, including rooms already deleted. A receipt left out can still be the
`previous_receipt_sha256` of a receipt that is returned; the response does
not include the other guest's room id, image name, or target path. Receipts
still omit commands, files, and outputs. One room's own receipts are
`GET /v1/sandboxes/<id>/receipts`.

| Route (guest key) | What it does |
|---|---|
| `POST /v1/hotels/<id>/attest` `{"report_data_hex": "<128 hex>"}` | Passes the body to the hotel's `POST /room/attest` and returns the hotel's status, JSON and `Retry-After` unchanged: a fresh SEV-SNP report whose REPORT_DATA is those 64 bytes verbatim (see room-kit README). A hotel outside the guest's hotel list answers 404, as for receipts. Body cap 4096 bytes (413). An optional `"sandbox_id"` must name a room of this guest on that hotel (404 `room_not_found` otherwise) and goes to the hotel as the hotel's room id. |
| `POST /v1/sandboxes/<hotel>.<room>/release-proof` | For an owned room on an allowed hotel, wraps the JSON challenge body as `{"sandbox_id":"<local-room>","challenge":...}` and sends it to the hotel's Health front at `/room/release-proof`. The local room comes only from the owned URL. Request cap 2048 bytes, reply cap 8192 bytes, 10-second guest deadline. Exact route and POST only. No redirects or application retries. Existing hotel credential and attested-TLS gate apply. The response is unverified guest evidence for the release service, not delivery or command permission. Requires a guest image implementing this endpoint. |

A hotel signs receipts only for calls that pass through its receipt front
(room kit, `127.0.0.1:18092` on a shared hotel; `:18090` in a sealed
guest). So point both `api` and `health` of every hotel in the broker
config at that front: it passes every call to the room API, signs each
create, exec, process start and delete, and serves `/room/health`,
`/room/receipts` and `/v1/sandboxes/<id>/receipts`. With `api` on 18090
and `health` on 18091 instead, broker writes skip the front, both receipt
routes answer 404, and no receipt is signed.

A shared hotel signs at level 1: an Ed25519 key held in memory, with no
hardware binding. Its receipts prove that the hotel process signed the
action, not which machine ran it. Only a sealed hotel binds its key to an
SEV-SNP report.

For a hotel behind an SSH tunnel, forward 18092 as well: a fourth port in
`/etc/thin-broker/tunnels.env` (`TUN_<id>="<dest> <api> <health> <receipts>"`),
and `permitopen="127.0.0.1:18092"` on the tunnel key in the hotel's
`authorized_keys`. Live since 2026-10-24 00:06Z: nc on 18092, c46 on 38092
and c48 on 48092.

## Metered guests

A metered guest is admitted only on the ledger's word (`allowance.go`). A
guest is metered when its config says `"metered": true` (the config decides,
so a lost state file never opens a guest). It starts closed: cap 0 and no
lease, so every create is refused until the ledger sends an allowance. A
guest that is not metered behaves as before.

| Route (operator key) | What it does |
|---|---|
| `PUT /v1/broker/guests/<id>/allowance` | Body `{"issue", "cap", "lease_seconds", "max_ttl_seconds", "max_memory_gib"}`, all whole numbers: `issue` 1 or more and above the stored one, `cap` 0 or more, `max_ttl_seconds` 1 to 172,800, the others 1 or more. Stamps `ledger_seen_at` with the broker clock, writes `state_dir/guest-allowances.json` (temporary file, fsync, rename, directory fsync; mode 0600), then applies and answers the stored allowance. Bad body: 400. Unknown guest: 404. Guest not metered in the config: 409 `guest_not_metered`, nothing changes. Issue at or below the stored one: 409 `stale_allowance`, nothing changes. A write that fails at any step: 500 `state_write_failed`, and the guest is closed (cap 0, no lease, the new issue kept) until a later PUT is saved. Optional `"stop": {"reason": "account_suspended" \| "abuse"}` (AB#948): see "Allowance stop" below. Optional `"refusal": "insufficient_balance" \| "account_suspended" \| "key_disabled"` (AB#894): stored with the allowance (the file stays version 1; absent when unset) and shown in the GET; another value gets 400 `invalid_allowance`. |
| `GET /v1/broker/guests/<id>/allowance` | The allowance, `live_rooms`, `lease_fresh`, `lease_seconds_left` and `recount_pending`; once a stop was sent since the broker started, also `stop_running` and `last_stop` (`null` while the first pass runs, else `{"at", "reason", "frozen": n, "failed": {room id: code}, "hotel_errors": [hotel ids]}`; a code is the hotel's error code for that room's freeze, `unavailable` when the hotel did not answer, or `hotel_not_found` when the guest can no longer reach the hotel; the stop log line names each room as `id=code`). A guest that is not metered: `{"metered": false, "live_rooms"}`. |

A metered create, and each lifetime extension of a metered room, is refused:

| Answer | When |
|---|---|
| 503 `allowance_recount`, `Retry-After: 5` | Until every hotel the guest may use (or has had rooms on) has answered one room list since the broker started or the hotel joined: its rooms there are not counted yet. |
| 402 `allowance_lease_expired`, `Retry-After: 30` | `now - ledger_seen_at > lease_seconds`, or no allowance yet. The message says the key is sold out right now. |
| 402 `allowance_exhausted` | Live rooms plus the new ones would pass `cap` (an extension: the live rooms pass it). `cap` may be 0. At cap 0 the message says the key's allowance is 0 and to check the account's balance and status: the ledger sends cap 0 for more than a lack of credit. |
| 402 `insufficient_balance`, `account_suspended` or `key_disabled` | As `allowance_exhausted` (creates, extensions and thaws), when the stored allowance carries that `refusal`. The message is plain: for `insufficient_balance`, "Your Cathedral balance cannot cover a room. Add credit at https://cathedral.computer/console or with Gamma, then retry." Unset: `allowance_exhausted` as before. |

Live rooms are the guest's creates in flight, every room the broker still
holds for it (rooms being removed included, until the sync loop lets them
go), and every create attempt whose answer was lost. A lost attempt counts
until the hotel has listed its room and the broker has removed it, or until
a hold of `uncertain_create_hold_seconds` has passed (config; default and
minimum 720, the broker's create timeout to a hotel, `hotelCreateTimeout`):
a proxy may time out while the hotel goes on, so a cleanup that finds no
room, at once or after failed tries, does not end the count early, and only
a list asked for after the hold's deadline ends it (an older answer that
arrives late does not). A room the hotel lists in that time is reaped as an
orphan. In a batch each lost attempt counts on its own: removing one late
room does not release the others. A hold still counts after its hotel
leaves, until its deadline; the leave itself is not blocked. Every retry of a
create on another hotel is a new admission: the lease must be fresh, the cap
must hold the live rooms with the room the failed attempt may hold, and the
create's `ttl_seconds` and memory must fit the allowance of that moment (409
`allowance_changed` when they no longer do); a retry that does not fit is
not sent, and the guest gets the last attempt's error. Lease, cap, size and
lifetime are checked against one allowance, under the lock that reserves the
rooms. `max_rooms` still applies on top (429 `room_limit`).

Size and lifetime of a metered room:

- A create always sends `ttl_seconds` of at most `max_ttl_seconds` (the
  maximum when absent) and an explicit `resources.memory_gib` (4, the hotel
  default, when absent). A create that asks for more memory than
  `max_memory_gib` gets 400 `memory_limit` before any hotel call.
- Every route that resets a room's deadline at the hotel is a new admission:
  `PATCH /v1/sandboxes/<id>`, `POST .../heartbeat`, `POST` and `PATCH
  .../lifetime`, and the client lifetime route. It is checked after the body
  is read and any hotel lookup is done, right before the hotel call. It sends
  `ttl_seconds` of at most `max_ttl_seconds`; with no `ttl_seconds` it sends
  the room's own, read from the hotel. A refused extension sends nothing, so
  the room keeps the deadline it has.
- A room claim (`POST .../claim`, room kit) gets 403 `claim_refused_metered`:
  it sets a lifetime outside the allowance.
- A thaw (`POST .../thaw`) is an admission like an extension: refused 402
  `allowance_exhausted` when the live rooms pass the cap (so always at cap
  0), 402 `allowance_lease_expired` on a stale lease, 503 `allowance_recount`
  during a recount. A refused thaw sends nothing; the room stays frozen.
- An owner-signed create on a dedicated machine signs the body the hotel
  receives: send `ttl_seconds` and `resources.memory_gib` within the
  allowance, so the broker changes nothing.

### Allowance stop

A PUT may carry `"stop": {"reason": "account_suspended" | "abuse"}`. It is
level-triggered: the ledger sends it on every PUT while the account stays
stopped; the broker keeps no stop id. It needs `cap` 0 in the same PUT (else
400 `invalid_stop`; an unknown reason is 400 too). A guest that is not
metered gets 409 `guest_not_metered` before anything changes, and a postpaid
guest can never be metered, so a stop never reaches const. The PUT saves
and answers at once (with `"stop": {"reason", "started"}`), then runs the
freeze-all pass of the meter route in the background: rooms in state
`running` are frozen, no other room is touched, nothing is deleted. One pass
runs per guest at a time; a stop while one runs starts none (`started:
false`). A repeated stop freezes nothing new, retries rooms that failed, and
freezes a room that was still `creating` at the earlier stop. The last
result shows in the GET view as `last_stop` (memory only). A frozen room
keeps its TTL and still bills to it, like the API path's prepaid hold.

Nothing else here stops a running room, and nothing here deletes one. After a restart the file is
read again: a cap of 0 stays 0, the issue is kept, and a lease keeps its
`ledger_seen_at`, so it can expire across the restart. A missing file leaves
every metered guest closed. A file that does not parse is moved aside
(`guest-allowances.json.corrupt-<time>`) and closes every metered guest; its
issues are lost, so only an issue above the broker clock at start, in unix
milliseconds, opens a guest again. An entry that cannot open admission
closes that guest and keeps its issue (or that clock value when the issue
itself is not usable). In both cases the broker writes the closed entries
and their watermarks to a fresh file at once, so every later start keeps
them; if it cannot, it does not start. The ledger sends
`issue = max(last + 1, unix ms)`.

Known limits:

- A hotel answers DELETE 204 even when the container removal fails, and
  then hides the room from its list (`cathedral/sandbox_guest.py`). A room
  the hotel hides while its removal is failing is not counted against the
  cap, with or without a broker restart: an orphan stops counting at its
  DELETE, one of the guest's rooms when the sync loop releases it (which
  keeps at most as many gone rooms as the hotel reports deleting). The
  bound is one extra room per such hidden room, until the hotel removes it,
  so repeated failed removals can add up. A hidden room is not listed, so it
  is not metered or billed. Confirming each removal would need a probe per
  delete; that is left for a follow-up.
- A lost create that the hotel completes after the hold escapes the count
  until its room is listed (then it counts as one of the guest's rooms).
- A hold on a hotel that is removed or replaced during the hold ends at its
  deadline with no further list of that hotel. A room that started there
  before the deadline and keeps running is then not counted: one extra room
  per unresolved attempt on a removed or replaced hotel, until the room ends
  or the hotel rejoins and lists it (then it counts as one of the guest's
  rooms). Repeated removals can add up.
- Holds and unreaped records of lost create attempts live in memory. A
  broker restart forgets them: one extra room per lost attempt in flight at
  the restart, and only when the hotel had not yet listed that room. A room
  the hotel lists counts as one of the guest's rooms after the restart.
- After a failed save (500) the guest is closed in memory only. A restart
  loads whatever the file holds: the allowance the ledger just sent (the
  rename was done, the directory sync failed) or the previous one (the write
  failed before the rename), which keeps its original `ledger_seen_at`.
  Either is an allowance the ledger sent, so admission after the restart
  lasts at most one `lease_seconds` from that allowance's own stamp, and the
  next push replaces it.
- A hotel that never answers a list after a restart or a join keeps its
  metered guests at 503 until it lists or is removed.
- Between the check and the hotel call an extension can wait for a hotel
  data connection: `data_conn_wait_seconds` (default 10 s), or the call's
  own deadline (30 s to 2 min) when that is negative.

## Per-room tunables

A create's `"tunables"` goes to the hotel that starts the room, unchanged, in
that create's own body; the broker never reads or rewrites it, and no other
create carries it. A hotel must answer with `"tunables": {"status": "applied",
"sha256": ...}` (room kit README, "Per-room tunables"). A hotel that starts the
room without that (a room kit before per-room tunables ignores the field) does
not keep it: the broker deletes the room and tries the next eligible hotel,
without resting the first. With none left the answer is 409
`tunables_unavailable`.

## The exact create bytes

A single native `POST /v1/sandboxes` with the request header
`X-Broker-Return-Create-Request: 1` adds `create_request_b64` to its 202
answer: the standard base64 of the exact bytes the broker sent to the hotel
that started the room. Those bytes include the broker's labels
(`broker_guest`, `broker_batch`) and its normal form of `network`, and none of
the broker-only fields (`hotels`, `sealed`, `count`). A retry on another
hotel, a queue move or a tunables reap sends the same bytes, so pair them with
the `X-Room-Receipt` of the same 202. With `count` above 1 the broker answers
400 `create_request_batch_unsupported` and starts nothing. A failed create has
no key. The compat route ignores the header, and a broker without this feature
ignores it too, so a missing key means "not supported". The keys a one-shot
create may hold are listed in `oneshot_create_keys.json`, which a test checks
against the broker's output. The same file holds `sizes`: the `resources`
object a one-shot create carries for each sealed size name, so the receipt
checker and the caller read one table.

## Ready rooms on native creates (AB#1090, spec 2c step 1)

For a guest with `ready_rooms` on, a native `POST /v1/sandboxes` of a ready
room key's exact shape takes a ready room (a claim) instead of starting one.
Every other create goes cold with today's answer, unchanged.

- **The shape** (`native_claim.go`, `nativeReadyKeyOf`): `count` 1; no
  `X-Broker-Return-Create-Request` and no owner-signature header; only the
  fields `image`, `resources`, `network`, `ttl_seconds`, `labels`, `sealed`,
  `create_timeout_seconds`, `count`, `start`, `hotels` and `placement` (a
  `template` is expanded first); no client `auto:` key; `sealed` absent or
  true; `placement` absent or `"require"` (the claim and a cold miss both
  stay on the listed `hotels`; `"prefer"` goes cold); `start` equal to
  the key's (absent is none, so a create without a start key's command never
  takes its room; a template adds its own); labels of the hotel's grammar and
  none of the broker's own; network absent, `"deny_all"`, or
  `{"mode": "deny_all"}` with `allow` absent or `[]` and no other member
  (the hotel reads a missing allow as an empty one; an internet create goes
  cold, even on a `claim_internet` key, for now);
  `ttl_seconds` a whole number from 1 to 48 hours; the key's image and
  resources. An absent resource field
  is the hotel's default (vcpu 1, memory_gib 4, disk_gib 10; a test reads
  them from `cathedral/sandbox_api.py`).
- **The answer:** 202 in the cold shape, with `id` `<hotel>.<room>` and
  `run_id`, the claim's attempt id. `run_id` names the room's usage rows. For
  a guest with `claim_names_sandbox` on (config or `PATCH`; off by default,
  never on a self-serve guest), the claim receipt names the create's
  `cathedral_sandbox_id` label when it is a lower-case UUID, as a cold
  create's receipt does; otherwise it names `run_id`
  (`verify_receipts.py --cathedral-sandbox <that id>`). The broker checks the
  label against no account, so only the guest that owns the sandbox ids it
  sends (the Polaris API's) should have the flag. A cold answer
  has no `run_id`. The receipt headers (`X-Room-*`) are the claim's, plus
  `X-Room-Pool-Receipt`: the room's receipt 1 (base64url, as
  `X-Room-Receipt`), which the claim receipt's `pooled_from` names. The
  broker sets it from the receipt 1 it verified; a hotel's own is
  overwritten. Replays, live and after a restart, carry it.
- **Errors** use the native envelope `{"error": {"code", "message"}}`, with
  `Retry-After` as a header: 503 `sold_out` (the claim journal is not read
  yet, or a won claim was not recorded), 409 `deleted_during_create`, 409
  `request_outcome_unknown`, 422 `idempotency_key_reused`.
- **The would-claim counter:** while ready rooms are configured, every native
  create that reaches admission is counted per guest, flag on or off, so one
  day of counts shows which fix would let a guest's creates claim.
  `GET /v1/broker/ready-rooms` shows it under `would_claim`: `since`, then
  per guest `creates`, `would_claim`, `gates` and `body`.
  - `gates`: the gates a create fails, joined by `+` in this order:
    `flag_off` (no `ready_rooms`), `no_pool_hotel` (none of the hotels the
    guest and the create allow is a pool hotel: sealed, not a miner, not
    reserved for any guest, the guest's own included), `no_key` (the body
    matches no key). A create that fails none counts as `would_claim`.
    Whether a room is ready at that moment is not a gate.
  - `body`: `key` (the key the body matches) or `no_key` (the first rule it
    breaks), each by the template or image it named.
  - In memory only, at most 32 names per guest, and it changes no answer. A
    create refused before admission (bad JSON, a hotel list the guest cannot
    use) is not counted.

**Idempotency-Key on native creates.** For a guest with `ready_rooms` on, a
native create runs on the same replay runner as compat creates:

- Send one random key (a UUID) per create. A retry of that create sends the
  same key and the same body. The key is kept 48 hours: within that time the
  same key and body get the first answer (status, body and receipt headers),
  live and after a restart, and never a second room. A fixed key reused for
  new creates gets the old answer, not a new room.
- Another body under the key, or the key first used by the other door
  (compat or native), answers 422 `idempotency_key_reused` in the
  requester's envelope.
- A retry while the first create is in flight waits for it and gets its
  answer. A keyed create runs to its end after its caller leaves.
- 429, 5xx, an answer with `Retry-After`, and 499 are not kept: a retry runs
  again.
- A key that was kept stays on the runner after the guest's flag is turned
  off, so its retry still replays. A guest that never had the flag keeps
  today's native create: `Idempotency-Key` is ignored and a retry can make
  a second room.

**Idempotency-Key for other guests (`native_idempotency`).** Off by default:
a guest without it, and without `ready_rooms`, keeps today's native create,
which ignores the key. Turn it on per guest in the config
(`"native_idempotency": true`) or with
`PATCH /v1/broker/guests/<id> {"native_idempotency": true}` (runtime only).
With `ready_rooms` also on, the ready-room rules above apply instead. The
code is native_idem.go; TestNativeIdemScale measures it at 1M answers.

- Send one random key (a UUID) per create, and the same key and body on a
  retry. Within the TTL (default 24 hours) the same key and body get the
  first answer (status, body, `X-Room-*`, hotel and tier headers), live and
  after a restart, and never a second room. A key is per guest and per door:
  another guest's key, or the same key at the compat door, is another key.
  A fixed key reused for new creates gets the old answer.
- Another body under a held key answers 422 `idempotency_key_reused`.
- A retry while the first create is in flight waits for it and gets its
  answer.
- Only the answer of a create that ran is kept: a 2xx, or 409
  `deleted_during_create` (your own delete by label removed the room). Any
  other answer left no room, so the key is free and a retry runs again (a
  4xx, 429, 5xx, `Retry-After`, 499).
- Caller gone: as without a key. The room is deleted and not billed, and the
  retry makes a new room. A retry that was waiting on that create runs its
  own.
- `count` is at most 1000 with a key (400 `invalid_count` above); the 202 is
  kept whole.
- A key held when the switch is turned off still replays; new keys go back
  to today's create.
- Not covered: a broker restart while a keyed create is in flight forgets
  the key, so a retry after it can make a second room. Answers kept in the
  last second before a crash (not a stop) are lost the same way. Label your
  rooms and use `DELETE /v1/sandboxes?label=k=v` to find and remove one.
- The store: `state_dir/native-idempotency/seg-<start>.jsonl`, one line per
  kept answer, appended about once a second by its own writer, never in
  `client-state.json` and never under the compat lock. Config
  `"native_idempotency_store": {"ttl_seconds": 86400, "max_per_guest":
  100000, "max_bytes_per_guest": 268435456}`: answers older than the TTL go
  (also at load). `max_per_guest` and `max_bytes_per_guest` (body, headers,
  keys; default 256 MiB) both refuse, never evict: at either, the guest's
  expired answers go first, then a create with a new key answers 503
  `idempotency_store_full` (Retry-After 60), so a live key is never dropped.
  A held key still replays and a create without a key is unaffected. A load
  keeps every answer within the TTL, so a restart never drops a live key.
  A create in flight is never evicted. A new segment starts every TTL/24 and
  is deleted once the next one is older than the TTL.
- If the state dir cannot be written, the writer retries with backoff (1 s
  doubling to 30 s) and answers pile up in memory. At `max_pending_bytes`
  (default 64 MiB, whole broker) a create with a new key answers 503
  `idempotency_store_unwritable` (Retry-After 30), because a key lost at a
  restart could make a second room. Held keys still replay; unkeyed creates
  and guests without the switch are unaffected. Nothing is dropped. The
  broker logs once when this opens and once when a write succeeds again.
- A start does not wait for the store: the answers on disk load in the
  background (about 12 s for 1.1M answers on an Apple M4). Until then a
  keyed create for a guest with the switch on answers 503
  `idempotency_store_loading` (Retry-After 2); creates without a key, and
  guests without the switch, are unaffected.
- Rollback: set `native_idempotency` back to false for the guest (config
  edit and reload, or PATCH). Held keys still replay until the TTL; the
  files in `state_dir/native-idempotency/` can be deleted after.

## Room terminals

Room terminal routes (`/v1/sandboxes/<id>/terminals` and below) reach a hotel
only when the config lists the hotel id in `"terminal_hotels": [...]`. List
only operator hotels whose room kit carries the B154 fix (hotel API b1739d0 or
later: a terminal line runs through the runtime's exec, in the room). A miner
hotel (a `miner_hotkey`, the `miner=true` label or a `miner-` id) never gets
them, listed or not. Everything else answers 403 `terminals_disabled` and the
message says why. The default is an empty list: no hotel. The broker refuses
unknown config keys, so set the key only after the broker binary knows it.

A WebSocket handshake on `GET /v1/sandboxes/<id>/terminals/<tid>/ws` (AB#405)
passes the same gates, then the broker opens the same handshake to the room's
hotel with the hotel key and pumps raw bytes both ways after the hotel's 101.
Only `Sec-WebSocket-Key`, `Sec-WebSocket-Version`, `Sec-WebSocket-Protocol` and
`X-Cathedral-Access-Ticket` go to the hotel; the guest's key, cookies and
extension offers do not. The hotel checks and spends the ticket. Before any
hotel call the broker refuses a handshake that cannot open: no key or a version
other than 13 (400 `invalid_websocket`), a `ticket` query parameter (401
`ticket_query_forbidden`), no ticket in the header or a `cathedral.ticket.*`
subprotocol (401 `access_ticket_invalid`), or the client-compat path (501
`websocket_unsupported`). A hotel refusal is relayed with its status and code; a
hotel 101 with a wrong accept is a 502 `hotel_bad_handshake` (the ticket is
spent by then). A socket with no bytes either way for 15 minutes is closed; the
hotel's own 600 s idle close normally comes first. The broker must be reached
over HTTP/1.1 for this route (an h2 or h2c proxy in front hides the Upgrade).

## Room desktop and streams

One policy for every hotel in the pool, sealed or shared, operator or miner:

| Path | Who gets it | What the broker answers |
|------|-------------|-------------------------|
| `exec`, `processes` | every hotel | passed to the hotel; a sealed hotel signs a receipt |
| PTY: `/terminals` and below, incl. `/terminals/<tid>/ws` | operator hotels in `terminal_hotels` only (see Room terminals) | passed to the hotel (a WebSocket handshake on `/terminals/<tid>/ws` is pumped as raw bytes); elsewhere 403 `terminals_disabled` |
| Desktop: `/desktop` and below, incl. `/desktop/ws` | no hotel | 403 `desktop_disabled`, before the hotel or the room lookup, WebSocket handshake or not |
| `/access-tickets` | every hotel | passed to the hotel |
| `/processes/<pid>/attach` | every hotel | passed to the hotel, which refuses it |

- Both gates key on the first path segment after the room id with any
  `;params` removed, because the hotel's router drops `;params` from the last
  segment: `/desktop;x` and `/terminals;x` are refused like the bare names.
  A room path with an encoded `?` or `#` (`%3F`, `%23`) is 400 `invalid_path`
  before either gate: it would become a query or fragment at the hotel.
- The broker upgrades a WebSocket on `/terminals/<tid>/ws` (above) and on
  `GET /v1/sandboxes/<id>/ports/<port>/ws` (same ownership gates as
  `POST .../ports/<port>/http`; `X-Guest-Target` names the path inside the
  room; raw byte pump after the hotel's 101, `guest_port_ws.go`). A compat
  caller (`ctcli/`, `cathedral-harbor/`, `computesdk-cathedral/`) opens the
  same socket on its UUID, `/v1/sandboxes/<uuid>/ports/<port>/ws`: the
  upgrade takes the native path and gates with the real writer, so its
  refusals come in the native error format (`{"error": {"code", "message"}}`),
  not the client envelope. An ended room is the native 410 `sandbox_gone`.
  `ctcli desktop` uses it for `ports/6080/ws`. The bytes pass through
  Cathedral's broker host, which can read them. One guest holds at most 32
  live port sockets on one hotel, every kind counted together (native, compat
  and, later, the viewer). The slot is taken before any hotel call and held
  until the socket ends or is refused; a client that leaves mid-handshake
  holds it at most the 30 s handshake bound. Past it: 429
  `port_sockets_guest_limit` with `Retry-After: 5`, before the hotel, and a
  log line naming the guest and hotel. There is no per-guest override yet:
  add one only if those log lines show a guest needs it. Any other
  ticketed WebSocket route that reaches a hotel arrives as a plain GET,
  so a ticket minted through `/access-tickets` opens no other stream through
  the broker.
- The hotel's `/desktop` answer names the hotel's own address in `ws_url`.
  The broker keeps it from guests for that reason too.
- A desktop in a room runs over exec: the Desktop template starts
  `desktop-up` with an exec, and a computer-use agent drives it with
  receipted exec (cathedral-desktop). This gate does not close that path,
  nor `/expose` and `/ports/<port>/http`, which reach any server the room
  runs, a desktop web server included.
- Opening the desktop routes needs the terminal WebSocket pump extended to
  `/desktop/ws` and an allowlist of hotels whose kit runs the desktop through
  the runtime, like `terminal_hotels`. Neither exists, so there is no config
  key.

## Room network policy

A create takes `"network": {"mode": "internet" | "deny_all" | "allowlist", "allow": [...]}`.
`PUT /v1/sandboxes/{id}/network` with the same object switches the policy of a
live room. The broker passes both to the room's hotel. The hotel applies the
policy outside the room (see `room-kit/README.md`, "Room egress policy") and
answers with the canonical policy and its sha256. A sealed hotel also signs a
receipt for the switch (`X-Room-Receipt`).

A create that names no mode gets `deny_all`: no `network`, `null`, `""`,
`{}`, or an object whose `mode` is missing, `null` or `""`. The hotel reads a
missing mode as `internet`, so the broker sets it first. A mode other than
`internet`, `deny_all`, `allowlist` (or the old names `public` and `none`) is
a 400 `invalid_network_mode` before any hotel is asked.

Clients (Harbor plugin, ctcli) send `"network": "allowlist"` with
`"network_allow": [...]`, and the same PUT with `{"mode", "allow"}`. The
catalog shows `dynamic_network_policy: true` and the entry types in
`network_allowlist`. Client `deny_all` and `none` both become hotel
`deny_all`: the room keeps an interface, so it can switch later. A client
create that names no network fails closed to `deny_all`; egress is asked
for with `"network": "internet"` (or an allowlist), never granted by an
omitted field. A live change must always name its mode (400 otherwise).

## What a room answer says about isolation

Every room document the broker returns (create, get, list, on the native
and the client routes) carries an `isolation` object:

```json
"isolation": {
  "hotel_sealed": true,
  "hotel_tee": "amd_sev_snp",
  "room_runtime": "runsc",
  "attested_per_room": false,
  "network_mode": "deny_all",
  "attestation_of_host": "/v1/hotels/nc-sealed/attestation"
}
```

`hotel_sealed` is true when the room's hotel is a sealed (SEV-SNP) guest;
`hotel_tee` is the TEE kind: `amd_sev_snp`, or the hotel label `tee` when set. `room_runtime` is
the `runtime` of the room document when it has one, else the runtime the
hotel last reported in `/room/health` (`runsc`, `docker`, `kata`), else
`unknown`. The broker never guesses it; a failed health fetch keeps the last
known value. The operator stats view lists it per hotel as `runtime`. `attested_per_room` is
always false: a TEE covers the hotel VM, rooms on it are separated by the
room runtime, and the hotel's attestation is at `attestation_of_host`. A
guest reads the level from this object, never from the hotel id.

## Snapshots and forks

A snapshot stays on the hotel that made it.

| Route | What it does |
|---|---|
| `POST /v1/sandboxes/<room>/snapshot` | Snapshots the room on its hotel. The answer gives `snapshot_id` = `<hotel>.<hotel snapshot id>`. |
| `POST /v1/sandboxes` with `snapshot_id` | Forks. The broker sends every room of the fork to the hotel in the id, and to no other hotel. A bare snapshot name also works when one hotel has it. |
| `GET /v1/snapshots` | The guest's snapshots on all hotels. |
| `DELETE /v1/snapshots/<id>` | Deletes the snapshot and its image on the hotel. |
| `POST /v1/snapshots/<id>/push` | Pushes the snapshot image to a registry: `{"image": "<ref>", "registry_auth": {"username": "...", "password": "..."}}` (login optional). A create with that `image` can then go to any hotel. The image has the root file system only, not `/work`. |

A guest sees, forks, pushes and deletes only its own snapshots (the broker
labels each snapshot with the guest). An unknown or foreign snapshot gives
404 `snapshot_not_found`. A fork whose hotel is full, draining or down gives
503 `snapshot_hotel_unavailable`. A fork whose hotel is outside the hotel
choice gives 409 `snapshot_hotel_excluded`.

A bare name (or bare id) asks every hotel of the guest (AB#866). If none has
it and a hotel that is up did not answer, the answer is 502
`hotel_unreachable` naming that hotel: it may hold the snapshot, so retry, or
use the `<hotel>.<snapshot id>` id. A busy hotel gives 503 `sold_out`
(AB#819). A hotel already known down is not a reason to retry: the answer
stays 404 `snapshot_not_found` and names it. The `<hotel>.<snapshot id>` id
asks only that hotel: 502 `hotel_unreachable` if it does not answer, 404 if
it answers without the snapshot. A snapshot lives only on its hotel: a hotel
restart or roll drops it before its ttl.

## Workspaces

A workspace is a named directory on one hotel that outlives rooms (#305).
The hotel needs `ROOM_WORKSPACES=1` (see `room-kit/README.md`).

| Route | What it does |
|---|---|
| `POST /v1/workspaces` `{"name"}` | Makes a workspace on one hotel. Takes the hotel choice fields. The answer gives `id` = `<hotel>.<name>`. |
| `GET /v1/workspaces` | The guest's workspaces on all hotels. |
| `GET` or `DELETE /v1/workspaces/<id>` | One workspace. |
| `POST` or `GET /v1/workspaces/<id>/versions` | Makes or lists versions. |
| `POST /v1/workspaces/<id>/rollback` `{"version": n}` | Replaces the files with version n. |
| `POST /v1/sandboxes` with `"workspace": "<id>"` | The room goes to the hotel that holds the workspace and mounts it. |

A bare name works when one hotel has it. A name is unique for each guest.
The broker sends the guest id to the hotel in `X-Cathedral-Guest` and copies
no guest header, so a guest cannot act as another guest. A workspace of
another guest answers 404 `workspace_not_found`. A create whose hotel choice
excludes the workspace hotel gets 409 `workspace_hotel_excluded`. A fork and
a workspace on different hotels get 409 `workspace_snapshot_conflict`. A
full workspace hotel gets 503 `workspace_hotel_unavailable`.
## Guest secrets (egress credentials)

A secret is a named value that the hotel egress proxy adds as a header to
plain HTTP requests from a room to one allowed host (#304). The room never
holds the value. See `room-kit/README.md`, "Egress credentials".

| Route | What it does |
|---|---|
| `PUT /v1/secrets/<NAME>` `{"value": "..."}` | Stores the value on every hotel the guest may use, except miner hotels. The answer gives the state on each hotel, never the value: a miner hotel shows `withheld`. When no other hotel stored it, the answer is 409 `secrets_withheld`. |
| `GET /v1/secrets` | Names and the hotels that hold them. |
| `DELETE /v1/secrets/<NAME>` | Deletes it on every hotel. |

The broker keeps no value and logs no request data. A secret of another
guest answers 404 `secret_not_found`. A hotel that joins later does not have
the secret: put it again.

A secret value is never sent to a miner hotel (a miner hotkey, label
`miner=true`, or an id starting `miner-`), whatever the guest's policy: its
operator is not Cathedral. Rooms may still be placed there; a call from such
a room through a credential gets 502 from the hotel egress proxy. A list and a delete
still reach miner hotels, so a copy stored before this rule can be cleared.
Before labelling a hotel `miner=true`, list each guest's secrets and delete
any held on it: the label stops new puts, not old copies.

The rule has no opt-in: no guest, a miner's own included, stores a secret
on a miner hotel. An `own_hosts_only` guest never has a room on a miner
hotel (placement skips them), so its put skips them without naming them,
as every other view of that guest does.

## Image prefetch

`POST /v1/images/prefetch` with `{"images": [...]}` pulls the images on
every hotel, or on the hotels that the hotel choice fields select. An
optional `registry_auth` goes to the hotels for that pull only. The broker
does not keep it and does not show it. The answer (202) gives a
`prefetch_id`. `GET /v1/images/prefetch/<id>` gives the state on each
hotel (`pulling`, `done` with image sizes, or `failed` with the error).
The broker keeps a job for 24 hours, in memory.

Each image is its own hotel call, up to 4 at once per hotel, so a long list
does not run past one call's limit. Each entry of a hotel's `images` has
its own `state` (`pulling`, `done`, `failed`) and `error`. A hotel is
`failed` when any image failed; its `error` is the first failed image's
error (with 2 or more: "n of m images failed; first: ...").

A hotel whose scratch is at its admission line (`disk_admit_used_pct`, or
80% used) pulls nothing: it reads `failed` with `image_store_full` (AB#861).

Warm steering (AB#859): once an image is `done` on a hotel, that guest's
creates of the same image reference prefer the hotels that hold it. Like
the catalog prewarm, it only narrows the hotels that have a free room; when
none of them does, a cold hotel serves. The reference must match exactly
(`alpine` does not warm `alpine:latest`). Other guests are not steered.
Config `"prefer_guest_warm": false` turns steering off. A compat
`POST /v1/images/import` pulls as the guest and warms the same way.

When a hotel comes back after being down, the broker asks it, as the guest,
whether it still holds each image the guest prefetched there in the last
7 days (up to 256 per guest and hotel). A held image is warm again with no
pull; a missing one (a reboot wiped the scratch) is pulled again. Images
pulled with `registry_auth` are not pulled again: the broker never keeps
the login, so prefetch those again after a hotel restart. A broker restart
forgets the list, unless the hotel has `refill_images` set (above), which
also saves the list and adds the images creates used.

`"pin": true` also asks each hotel to keep the images from its image
cleanup. It needs the guest limit `pin_max_gib` (else 403
`pins_not_enabled`); the broker sends it in bytes in `X-Pin-Max-Bytes`. A
hotel answers 507 `pin_cap_exceeded` when the guest's pins there would pass
the cap (or the hotel's own pin ceiling). Each image entry then has `pin`
(`pinned`, `not_pinned`, or `not_supported` for a room kit without pins),
and each hotel `pin` (`pinned`, or `not_supported` when any image there was
pulled without a pin; `partial` when only some were pinned) with the `pinned`
refs. The hotel-up replay pins a pinned ref again after a reboot; an unpin
stops that.
`DELETE /v1/images/pins?ref=<ref>&hotel=<id>` unpins one image there.

`GET /v1/images?hotel=<id>` lists the images the guest pulled or was given
on that hotel: `ref`, `digest`, `size_bytes`, `last_used_at`, `pinned`.
Without `hotel`, the broker asks every hotel the guest reaches that is up
(4 at a time, 10 s each) and answers `{"hotels": [...]}`, one entry per
hotel, with `error` for a hotel that did not answer. A hotel outside the
guest's reach is 404 `hotel_not_found`; a hotel whose room kit has no list
says `"images_list": "not_supported"`.

Each hotel entry also has `store`, from the hotel's last good health (no
extra call): `images_bytes` and `images_count` (what the image store holds),
`volume_total_bytes` and `volume_used_pct` (the whole room data volume, which
the rooms' disks share with the images), and `cleanup`: `enabled`,
`starts_at_used_pct`, `frees_down_to_used_pct`, `min_idle_minutes` and a
`rule` sentence, all as the hotel runs them (room.env `ROOM_IMAGE_GC*`).
A field with no reading is `null`; a room kit that does not report its
cleanup rule has `"cleanup": null`. Nothing is filled in by the broker.

`DELETE /v1/images/<ref>?hotel=<id>` removes one of the guest's images from
that hotel's store (the ref may hold slashes; escape them or not). The hotel
removes it only when no container (running or stopped) uses it, no other
guest holds or pinned it, it is a registry image (not a snapshot or build
image) and it is not the hotel's health probe image; else 409 (`image_in_use`,
`image_held_by_other_guest`, `image_pinned_by_other_guest`,
`image_not_removable`), with every tag left in place. An image the guest does
not hold is 404 `image_not_found`. The guest's own pin of it goes with it, and
on 200 or 404 the broker drops the ref, under any spelling
(`alpine:3.20` = `docker.io/library/alpine:3.20`), from the guest's replay and
refill list on that hotel, so a hotel-up replay or a refill does not pull or
pin it again. A hotel with an older room kit: 501
`image_delete_not_supported`. `store` counts the whole hotel's image store,
every guest's images together, not only this guest's.

`GET /v1/broker/stats` gives per-hotel counts and latency percentiles
(hotel call, wait in the broker queue, broker overhead). `POST` resets them.
Each hotel also has `pull_slots_used`, the pull slots held now by creates'
pulls outside the slot and by the refill (`pull_outside_slot`,
`refill_images`), and `refill_pulls`, the refill's share of them.
Each create answer has `X-Broker-Hotel`, `X-Broker-Queue-Ms`,
`X-Broker-Hotel-Ms` and `X-Broker-Overhead-Ms`.

## Client limits and state

- Exec: the longest exec is `max_exec_seconds` in the config (default
  14,400). Keep it at or below the hotel limit
  `CATHEDRAL_SANDBOX_EXEC_TIMEOUT_MAX` (default 14,400).
  On the Harbor/ctcli path the exec body field is `cmd` (a non-empty JSON
  **array** of strings) or the alias `command`; a string value gives 400
  `invalid_exec`. The native `/v1` route reads `cmd` only and runs a string
  through `sh -c`. Exec output is capped by the hotel at 16 MiB per stream;
  the response includes `"truncated": true` when that happens.
- Image build (client path): `POST /v1/images/build` answers 409
  `shared_hotel_build_refused`. Every hotel is a shared sealed hotel, and a
  shared hotel never builds (AB#650, AB#776): a Dockerfile could reach
  another guest's local snapshot on the hotel's Docker store. Push the image
  to a registry and create from it. A built image left in older state reads
  as `failed` with the same error, and a create from it gets the same 409.
- With `state_dir` set, the broker keeps client room ids, Idempotency-Key
  answers (48 hours), deleted-room tombstones, room end records (24 hours),
  images, and guest→hotel→room mappings in `state_dir/client-state.json` (mode 0600). After a restart, a repeated create with
  the same key returns the first answer (compat creates, and native creates
  of a guest with `ready_rooms`; see "Ready rooms on native creates"; native
  creates of a guest with `native_idempotency` keep theirs in
  `state_dir/native-idempotency/`), a
  room keeps its client id, and
  `GET /v1/hotels/<id>/receipts` still filters correctly for each guest
  (the room→guest mapping is persisted, so a reload does not expose another
  guest's receipts).

## Customer VMs (AB#991)

Off by default. With `"vms_enabled": true` (needs `state_dir`,
`operator_key_sha256` and `vm_hosts`) the broker drives `vm-ctl.sh` on VM
hosts (`room-kit/vm`) over SSH; while off, every `/v1/broker/vms` route
answers 404 `route_not_found`. A change to either field needs a restart.

```json
"vms_enabled": true,
"vm_hosts": [{"id": "vmh-1", "ssh_target": "vmctl@10.0.0.5", "ssh_key_file": "/etc/thin-broker/vmctl.key",
  "known_hosts_file": "/etc/thin-broker/vmctl.known_hosts", "public_ip": "203.0.113.9",
  "port_min": 22000, "port_max": 22099, "max_vcpus": 16, "max_mem_gib": 64, "max_disk_gib": 500}]
```

The host's `authorized_keys` line for the broker key forces
`vm-ctl.sh --from-broker`. The broker runs ssh with `BatchMode=yes`,
`StrictHostKeyChecking=yes` and the configured known_hosts, sends only
validated tokens as arguments and the customer key on stdin. start, stop
and reboot carry `--generation N`; the host answers exit 3 when N is not
its current authorized generation.

| Route (operator key) | What it does |
|---|---|
| `POST /v1/broker/vms` | Body `{"account", "vcpus", "mem_gib", "disk_gib", "ssh_public_key", optional "host"}`. Picks a host with room (every VM counts, stopped or not) and its lowest free port, makes id `vm-<12 hex>`, runs `create`. 201: the VM, stopped in generation 0, with `host_status` from the host's `create` answer (a sealed VM's launch values and `identity_document`, the exact `vm-identity.json` text the customer's `verify_vm.py` needs; a replay answers without it, and GET has it). Optional idempotency key: `Idempotency-Key` header and/or body `request_id` (1 to 128 of letters, digits, `_.:-`; both must match). A repeat with the same key and body answers 200 with the existing VM and holds nothing more; same key with a different body is 409 `idempotency_key_reused`; a repeat while the first is in flight is 409 `vm_busy`. The key is saved on the record. A create the host refused leaves no record, so its key is free to retry. |
| `GET /v1/broker/vms[/{id}]` | The record(s) with `host_status` from the host's `list` / `status`, or `host_status_error`. `host_status` is passed through unchanged, `identity_document` included. Every VM answer (create, replay, list, read and the action routes) carries `request_id`, the create's `Idempotency-Key` (or body `request_id`), when the VM was created with one; a VM created without one has no `request_id` member. A caller must read an absent member as unknown, not as a different create. |
| `POST /v1/broker/vms/{id}/authorize` | `{"paid_through": <unix s>, "generation": n}`. A stopped VM takes only generation+1, a running (or starting) one only its own; paid_through never goes down within a generation, a new generation may be funded for less. Else 409 `stale_authorization` (also host exit 3). |
| `POST /v1/broker/vms/{id}/start` | Optional `{"generation": n}`. Needs the generation+1 authorization installed with paid_through after now (409 `not_authorized`), records `starting` in that generation, `running` once the host confirms. A start whose host answer was lost stays `starting` and may be repeated with the same generation; a refused repeat also stays `starting` (the first attempt may have run). GET moves it to `running` when the host's status runs that generation, or to `stopped` when the host is stopped with another or a closed generation; a Stop of that generation also settles it. Only a refused first attempt goes back to stopped. Host exit 4: 409 `not_paid`. |
| `POST /v1/broker/vms/{id}/stop` | Body `{"generation": n}` (400 without). On a stopped VM, generation+1 cancels that run before it starts: the host closes it (its `stopped_at`, or now when the host answers exit 3 because it never got that authorization), the generation is consumed, and a late start or authorize of it is refused. Any other generation: 409 `stale_generation`, no host call, no change. Answers the host's `stopped_at`; a repeat for the same stopped run answers the stored one, once it is saved (500 until then). The run then takes no more authorizations. The disk stays. |
| `POST /v1/broker/vms/{id}/reboot` | Running VMs only, optional `{"generation": n}` that must be the current one. |
| `POST /v1/broker/vms/{id}/rebundle` | `{"generation": G, "expect_revision": N, "op_id": X, "to": B2}` (AB#999 VM6, spec r3 7.5 step 1). Selects another bundle for a stopped VM on its host; a restore is the same call back. G is the VM's current, closed run (0 if it never ran), N its `host_status.bundle_selection_revision`, X 32 hex (128 random bits) resent unchanged on every retry. The host fences and is idempotent by X, so the broker keeps no state for it and **any 5xx is retried with the same X**: `vm_host_unreachable`, and 502 `selection_committed_sync_failed` (host exit 21: the change is committed and only `vm.env` or the unit is behind; the same X finishes it). The broker checks state before the host's retry rule, so a retry whose first answer was lost, sent after the VM started a new run, gets 409 though its change applied (as for an X the host evicted); GET `host_status` shows the selection. 409: `vm_not_stopped`, `stale_generation` (also an authorized next run: cancel or run it first), `stale_selection` (host exit 19: N is stale, or X was used for another request) and `bundle_incompatible` (host exit 20, reason `host_config_invalid`, `bundle_not_enabled`, `no_bundle`, `cpu_family_differs`, `no_verified_build` or `base_root_differs`). The host's `reason` token is in the message. Host refusals are mapped by exit code and error token together, for this route only: start's gate exits 17 and 18 stay 502. |
| `POST /v1/broker/vms/{id}/rewrap` | `{"generation": G, "answer": {"schema", "offer_sha256", "epk", "nonce", "ct"}}` (AB#999 VM6, spec r3 7.5 step 4). Running VMs only. The customer's answer to the offer in `host_status.rewrap_offer`: exactly those fields (400 `invalid_rewrap_answer`), sent to the host as canonical JSON on stdin, never as an argument. 409: `vm_not_running`, `stale_generation`, and the host's `generation_closed`, `no_rewrap_offer`, `rewrap_offer_changed` (the guest restarted with a new offer) and `mailbox_invalid`. `rewrap_offer`, `guest_status` and `vm_state` in `host_status` are guest-controlled data: the customer's tool verifies them; the broker and the API only pass them on. |
| `DELETE /v1/broker/vms/{id}` | Body `{"confirm": "<id>"}` or 400 `confirm_required`. The only route that removes a disk. |

State is `state_dir/vms.json` (0600, fsynced). An operation records its
intent before the host call. A host that does not answer gives 502
`vm_host_unreachable` and leaves the intent with `last_error`: a timeout is
never read as success or failure. A host refusal gives 502
`vm_host_refused` with the exit code only; stderr never reaches the client.
One exception: host exit 5 with `{"error": "host_capacity"}` (the host's
admission ledger, room-kit/vm/README.md) is 409 `no_vm_capacity`, naming the
resource when it is a known one. A refused create leaves no record; a refused
first start stays stopped.

### Premade VM pool (AB 1033, piece 14; off by default)

With `vm_pool` set, a keeper (`vm_pool_keeper.go`, `vm_pool_prep.go`) keeps
running pool VMs waiting for a claim (the claim is below). Empty: no keeper
runs, no pool file is read or written beyond one read at start, and nothing
changes. With `vm_reservation_journal` on, pool VMs write no journal line and
are exempt from its birth checks until claimed (`vm_pool_journal.go`);
`vm_pool_claims` is refused while the journal is on. A change needs a restart.

```json
"vm_pool": [{"host": "vmh-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 20, "count": 2}],
"vm_pool_front": "<hotel id whose front runs ROOM_VM_SIGNER>"
```

- Prep, every step durable before the next call: pool record `prepping` in
  `state_dir/vm-pool-state.json`, the VM in `vms.json` under account
  `pool:<host>`, a `pool_create` line in `vm-pool.jsonl`; then the front's slot
  key (`POST /room/vm-slot-key`), host `create --pool --assignment-key K` (no
  SSH key), authorize and start of generation 1 through the operator handlers.
  Ready: host status shows generation 1 running, a live SSH banner with its
  launch id, and the guest in `waiting`. The VM is not stopped.
- Renew: `paid_through` is raised on the same generation 300 s before it ends
  (600 s windows). A pool VM whose window ran out is retired.
- Retire (`retiring` is the durable fence): a `pool_retire` line, then the
  normal delete. Reasons: `prep_interrupted` (a prep cut by a restart is never
  resumed), `lapsed`, `over_target` (count lowered, oldest first),
  `no_target`, and the prep failures `slot_key_refused`, `create_failed`,
  `authorize_refused`, `start_refused`, `not_ready`, `history_unavailable`,
  `state_not_saved`. After a failed prep its entry waits 300 s before the
  next, so a front or host that keeps refusing does not churn records.
  A retiring VM counts toward its entry's count until it is gone, so a host
  that refuses deletes never lets the pool grow past its size.
- Operator routes other than GET answer 409 `vm_in_pool` for a pool VM. If
  `vm-pool-state.json` does not read at start, the broker still starts (an
  OPS-ALERT), the keeper does nothing, the file is never overwritten, and
  every VM under a `pool:` account is held the same way.

#### Bundle check on claim (AB 1033, r6 rule R6; `vm_pool_bundle_check`, off by default)

Every VM has its own launch measurement, so the listable unit is the bundle id
(sha256 of the bundle's manifest.json).

Off (default): the pick is as before, no bundle is recorded, vm-pool-state.json
is as an older broker wrote it. Needs `vm_pool_claims`; a change needs a
restart.

On: at ready the pool record keeps the `bundle` host status named. A claim
picks only a VM whose bundle is in the allowed set; a ready VM of that shape
that is not (or has none recorded) moves to `retiring` (`bundle_not_listed`)
and the claim takes the next, or answers 409 `pool_empty`. The set is read
again under the lock right before the claim line: a bundle dropped meanwhile is
retired, not handed over. With `vm_pool_claim_birth` on the order is: that
re-read, the claim line, the journal birth, then `vms.json`. Once the claim
line is on record the set is not read again, so a repeat that finishes a
hand-over is never refused by it.

The allowed set is unreadable, expired or empty: every claim answers 409
`pool_empty` and no ready VM is retired; create is not touched.

Source, one of two:

- `"vm_pool_bundles_file": "/path/vm-bundles.signed.json"`: the signed VM
  bundle list (`vm_pool_bundles_signed.go`, schema `cathedral_vm_bundles_v1`),
  a second signed file beside the sealed hotels list, signed with the same
  owner key (`sealed-hotels-local-1`, the signer config's `sealed_hotels`
  entry; there is no separate VM bundle key) and checked against the same pins
  (`signed_measurements_pins`, or the built-in owner pin). The broker reads and verifies the local file on
  every claim, with no cache: a new file counts at the next claim and needs no
  restart. Refused, so every claim answers `pool_empty`: no file, not the
  signer's exact canonical bytes, a key that is not pinned, a bad signature,
  not yet valid, at or past `valid_until`, a lifetime over 14 days, no bundle
  ids, a release below one accepted since the broker started, or the same
  release with other bytes. Sign it with
  `scripts/cathedral_vm_bundles_publish.py` (`--dry-run` shows the exact bytes
  and signs nothing).
- `"vm_pool_bundles": ["<64 hex>"]`: an unsigned config list, read only when
  no file is set. A stand-in for tests and rehearsals.

Limit: the bundle id is the host's word. The check stops an old-bundle pool VM
after a bundle change; it does not stop a lying host. The customer's
`verify_vm.py` is that check.

Order when the host's `default_bundle` changes: add the new id to
`vm_pool_bundles` first, then change the host; otherwise every new pool VM is
retired at the next claim.

Rollback: a broker older than this one does not read a vm-pool-state.json that
has a `bundle` field. Before going back, turn the check off and let the pool
turn over (count 0) so no record carries one.

#### Claim (AB 1033, piece 15a; `vm_pool_claims`, off by default)

**Activation gate. 15a alone is not a usable claim.** `vm_pool_claims` stays
off in every deployment until ALL of these are true:

1. API PR 2417 is merged and live (the API reads the claim's source in all
   three readers).
2. Piece 13 part 2 (the journal's pool exemption) is merged, and where
   `vm_reservation_journal` is on, `vm_pool_claim_birth` is on too (piece
   15c: the claim writes the customer's journal birth, source `claim`, after
   the claim line and before `vms.json`). `vm_pool_claim_birth` is off by
   default, needs `vm_pool_claims` and the journal, and must stay off until
   item 1 holds. Before a rollback to a broker without it: stop claims, wait
   until no pool record is `claiming` or `signed`, and remove the key (an
   older broker refuses a config key it does not know).
3. The R6 measurement-list check exists.
4. Piece 15b (holds and eviction) is merged.
5. A claim has passed against a real host (`vm-ctl assign` on a sealed host,
   not the fake).

Off (the default): `POST /v1/broker/vms/claim` answers 404 `vm_not_found` as
today, no claim code runs, no file is written for it, and the keeper leaves
`claiming` and `signed` records exactly as they are. `vm_pool_claims` without
`vm_pool` refuses to load. A change needs a restart. The create route is not
changed by 15a.

On: `POST /v1/broker/vms/claim` (operator key) `{account, vcpus, mem_gib,
disk_gib, ssh_public_key, request_id, paid_through}` hands over the oldest
ready pool VM of that shape, or answers 409 `pool_empty` (the caller then
creates one). Every step is durable before the next call:

- Pick: pool record `claiming` (the request, a fresh assignment id) in
  `vm-pool-state.json`.
- R3: host status shows the guest `waiting` on the ready launch with the same
  identity; otherwise the VM is retired (`not_waiting`) before any signature.
- Sign: the front's `POST /room/vm-assign`; the proof must name this VM, this
  identity and these keys. Then `signed` with the proof.
- Assign: host `vm-ctl assign` with the signed record; an ack timeout retries
  the same VM once (R9); a refusal retires it (`assign_refused`) before the
  next VM is picked.
- R1: authorize the customer's `paid_through` on generation 1 before the
  answer; a refusal retires the VM.
- Hand-over: a `claim` line in `vm-pool.jsonl`, then the owner in `vms.json`,
  then `claimed`. One claim tries at most two VMs.

The proof and the claim live in `vm-pool-state.json`, never in `vms.json`: a
rollback to an older broker reads `vms.json` unchanged.

One request id maps to one VM across claim and create (r5 4.2): a repeat
answers the same VM (200, the same proof); a cut-short claim resumes on the
same VM with the stored proof; a VM that already holds the request id wins
over a claim in flight. A claim that finds another VM holding its request id
before its claim line refuses with 409 `request_id_in_use` and retires its VM.
After its claim line, the keeper leaves it fenced with an OPS-ALERT for an
operator: never two owners. With claims on, the keeper finishes a hand-over
whose claim line is on record and retires a claim with no worker after 60 s
(`claim_abandoned`).

**Front breaker.** When the front fails a signature (no answer, an error, or
a bad proof), claims pick no VM for 60 s and answer 409 `pool_empty` (the
caller creates the VM). Then one claim at a time tries. Each failure in a row
doubles the wait, up to 1 h; any answer of the front for a slot closes it. So
a front outage retires at most one ready VM per wait: about 7 in its first
hour, then 1 an hour. A claim resumed on its own VM is not held back. Memory
only: a restart closes it.

**Switching claims off: drain first.** Off, the keeper leaves `claiming` and
`signed` records exactly as they are. They keep counting toward their pool
entry (the pool does not refill those slots), and a VM whose hand-over
reached `vms.json` stays fenced, so its customer cannot stop or delete it.
So never switch `vm_pool_claims` off with claims in flight:

1. Stop the API from sending claims.
2. Wait until no record in `vm-pool-state.json` is `claiming` or `signed`.
   Each finishes, or the keeper retires it after 60 s with no worker
   (`claim_abandoned`) or finishes its hand-over.
3. Set `vm_pool_claims` off and restart.

A record found frozen after a switch-off: switch claims back on, let the
keeper finish or retire it, then drain as above.

#### Holds and eviction (AB 1033, piece 15b; `vm_pool_evict`, off by default)

Off (the default): no hold is read, counted or written. Holds found in
`vm-pool-state.json` at start are dropped and the file is saved once in the
older shape. Create, placement and admission answer exactly as before.
`vm_pool_evict` without `vm_pool` refuses to load. A change needs a restart.

On: a cold create with a request id that finds no room may evict ready pool
VMs. Never for a `pool:` account, never without a request id.

- Victims: a `ready` pool record on the host with no worker on it, whose
  `vms.json` record is the pool's own (account `pool:<host>`, no request id,
  running generation 1) and whose `pool_create` line is on record. Nothing
  else is ever evicted. A ready pool record whose `vms.json` record or line
  disagrees raises an OPS-ALERT.
- Choice: the first host (or the requested one) where at most 4 of them,
  oldest first, cover all the create lacks, by the broker's count (records,
  the other open holds, one SSH port per hold) and by the host's own ledger
  (`vm-ctl capacity`, read once per eviction): the stricter number. A ledger
  that does not answer, has no `enforced` key, lacks a field, or lists
  unaccounted items or a custom guest host evicts nothing. No full cover:
  nothing is evicted and the create answers 409 `no_vm_capacity`. `capacity`
  is among vm-ctl's broker commands (`room-kit/vm/vm_ctl.py` `COMMANDS`); a
  host whose kit predates that change refuses the read and nothing is evicted
  there until its kit is updated.
- W1: the hold (`request_id`, `request_hash`, `account`, `host`, size,
  `victims`, `created_at`, `expires_at` = +300 s) and every victim's `ready ->
  retiring` (reason `evicted`) in one save of `vm-pool-state.json`, before any
  call. A failed save evicts nothing (500 `state_not_saved`).
- Each victim then takes the retire path: `pool_retire`, the operator delete
  (the stop with its receipt, then the host delete), out of `vms.json`, out of
  the pool state. Its compute is free only after the receipt, its disk and
  port only after it left `vms.json`. The create waits at most 15 s for its
  victims, then places under its hold or answers 409. A repeat with the same
  request id places under the same hold until it expires; a repeat with
  another body answers 409 `idempotency_key_reused`.
- While open, a hold counts on its host for every other admission (create,
  pool prep, admission) and keeps one free SSH port back. It is released when
  the create's record is saved, at `expires_at` (keeper), or at a start that
  finds a record holding its request id.
- A host that refuses the create placed under a hold (exit 5,
  `host_capacity`) gets no eviction for 600 s, with an OPS-ALERT.
- A host that refuses a victim's stop or delete leaves it `retiring` and
  counted (its compute until the stop receipt, its disk and port until it
  leaves `vms.json`, and toward its pool entry); the keeper retries it.
- `startVM` ignores holds: a customer's Start may take freed room, and the
  holder then refuses. Nothing is over-admitted.
- Admission (`GET /v1/broker/vms/admission`) also answers true when evicting
  ready pool VMs would make room, by the broker's count. It writes nothing.

Holds live in `vm-pool-state.json` (`holds`, absent when none is open), never
in `vms.json`. An older broker (piece 14 or 15a) that reads the file while a
hold is open refuses it (strict decode): an OPS-ALERT, the keeper idles, every
`pool:` VM is fenced, the file is never overwritten, and customer VMs and
sandboxes are unaffected. Rollback: set `vm_pool_evict` off and restart (holds
are dropped and the file is saved in the older shape), then roll back.

## Live config reload (AB#946)

New customer keys, new hotels and new measurements need no restart.

```
POST /v1/broker/config/reload   operator key   {"sha256": "<sha256 of the config file>"}
```

- The broker reads its config file again and runs the start's config checks on it. `thin-broker -check-config -config <file>` runs the same checks with no side effect (exit 0 or 1). Not covered (checked only at start; a reload cannot change them anyway): `listen`, `uncertain_create_hold_seconds`, `usage_meter_every_seconds`, `ready_rooms`.
- The file is compared with the last file applied, not with live state, so a runtime PATCH stays unless the file changed that field.
- Applied live: a new guest; a guest's `key_sha256` / `next_key_sha256` (the old hash stops at once); each guest limit the file changed; `sealed_measurements`, `sealed_host_data`, `miner_hotkey_caps`, `miner_max_hotels`; a new hotel; a config hotel's `drain`, `disk_admit_used_pct` (set, changed, or removed back to the `disk_extra_gib` rule; the same 1 to 99 check as a start) and `hippius_admit_used_pct` (the line for a Hippius sandbox room, needs `disk_admit_used_pct` and at least it; the answer lists the hotel ids in `hotels_disk_admit_changed`); a config hotel's `pull_outside_slot` (`hotels_pull_outside_slot_changed`), `refill_images` and `refill_stop_used_pct` (`hotels_refill_changed`), `mem_quota_admit` (`hotels_mem_quota_admit_changed`), and `pool_stop_used_pct`, `pool_release_used_pct`, `ready_rooms_cap` and `disk_tier_alerts` (`hotels_disk_tier_changed`).
- Anything else (a removed guest or hotel, any other field) answers 409 `needs_restart` naming each field, and nothing changes. A wrong sha256 answers 409 `config_changed`; a file that would not start answers 400 `invalid_config`.
- A measurement that leaves the list refuses its hotels at once; every gated hotel is checked again under the new lists. A removed `sealed_host_data` entry applies at the hotel's next successful check.
- The answer lists ids and counts only, never a key or hash.

A config hotel's runtime `PATCH {"drain": ...}` is kept in `state_dir/hotel-drains.json` and survives a restart, unless the file's own `drain` changed since (the file wins). The PATCH needs `state_dir` writable: on a full disk it is refused rather than kept in memory only. A file that does not parse is kept aside as `.corrupt-<time>` with an ops alert; its drains must be set again. The drains file and `hotels.json` (joined hotels' drains) are fsynced, file and directory, before the PATCH answers; a directory sync that fails after the rename puts the old file back, so a failed PATCH changes neither memory nor disk. An operator undrain of a hotel the file drains stays open across restarts and reloads while the file still says `drain: true` (AB#875).

## Hotels at runtime

With `operator_key_sha256` (SHA-256 of the operator key) and `state_dir` in
the config, an operator adds and removes hotels without a restart:

`miner_enroll_key_sha256` is a separate control-plane key for the miner
reconciler. It can read miner hotel documents and a miner-only capacity view,
request sealed miner hotel
joins with HTTPS API and health endpoints, set `drain=true` (optionally with a
signed `drain_notice`) on a miner hotel,
and leave an empty miner hotel. It cannot read or change operator hotels,
change guest policy, plant Escape nonces, opt out of join verification, set
custom labels or reservations, or undo a drain. The digest must differ from
the operator key and every guest key or view token. The approved hotkey cap
still applies. Scoped joins require guest HTTPS and keyless SNP attestation.

`operator_read_key_sha256` is a read-only operator key for dashboards such as
the admin fleet feed. It allows `GET /v1/broker/capacity` with the operator
view (every hotel and the admission policy) and `GET /v1/broker/miner-exits`,
and no other route: it cannot
read hotel documents, join, change or leave hotels, read or change guests, or
open rooms. The digest must differ from the operator key, the miner
enrollment key, and every guest key or view token. `meter_key_sha256` is a
separate key for the two meter routes (see "Meter routes" under Guest
limits).
The observed TLS key must match the AMD-verified binding before the broker
sends the hotel key. Miner calls pin the guest key on both data and control
connections. Plain HTTP, a client-supplied pin, and `verify=false` are refused.
The guest must install its hotel key inside the attested room before join.
A miner guest keeps its rooms in memory, so a dead or rebooted guest takes
them with it, but the broker cannot see that: its pinned calls fail, and a
new attested guest at the same origin does not prove the old one stopped (a
host can run both on one chip). So the broker never forgets rooms on its own.
A person with the operator key does, with `forget_rooms=true` on the leave of
a drained miner hotel that has been down for 10 minutes. This also frees the
hotkey cap slot of a machine that is gone for good.
The operator and miner-only capacity views report `admission_policy` with the
configured measurement allowlist and hotkey caps. `miner_tls_pin` is `true`
for this broker build; customer guests never
receive this policy document.

| Route (operator key) | What it does |
|---|---|
| `GET /v1/broker/hotels/<id>` | The hotel with `class`, `up`, `slots`, `max_slots`, `free_rooms`, `rooms_in_use` (rooms the broker holds there plus queued and in-flight creates; what a guest TLS re-seal waits to reach 0), `miner_hotkey`, `reserved_for`, `lent_from`, `lent_report_id`, `admission` (with `report_id` once attested, and `hotel_key_install` on a hotel the broker installs the key into), `disk_extra_gib`, `disk_extra_used_gib`, `room_data_used_pct`, `resources` and `deletes` (as in the capacity catalog, AB#1186) and `commitment` (null, or the declaration with its delivery; see Capacity commitment). |
| `POST /v1/broker/hotels` | Adds a hotel: `{"id", "api", "key", "health"?, "name"?, "concurrency"?, "labels"?, "sealed"?, "threads"?, "ram_gib"?, "max_slots"?, "reserved_for"?, "miner_hotkey"?, "require_attestation"?, "guest_tls"?, "commitment"?}`. A sealed hotel with `"guest_tls": true`, or any sealed hotel when `require_sealed_guest_tls` is on, joins like a miner hotel: HTTPS, attested guest TLS pinned before the first keyed call, 409 `guest_tls_required` otherwise. A miner hotel must set `"sealed": true` and use HTTPS with attested guest TLS; the broker pins that key before its first keyed call. `"verify": false` is refused for miners (409 `guest_tls_required`). Every hotel must set `"sealed": true` (AB#776); a join without it gets 400 `invalid_hotel`. For operator hotels, the broker calls `GET /v1/status` with the key and checks attestation; `"verify": false` is refused (400 `verify_required`). `"sealed_admission": "off"` is refused at join (400 `invalid_hotel`): a joined hotel is always gated. `miner_hotkey` (SS58) adds `miner=true` and `miner_hotkey` labels, which a PATCH cannot remove. `commitment` is for miner hotels only (see Capacity commitment). |
| `PATCH /v1/broker/hotels/<id>` | Sets `drain`, `labels`, `max_slots` (a per-hotel room cap; a lower cap applies at once) and `reserved_for` (a guest id, or null to release the hotel to the pool). `lend: true` lends a reserved sealed hotel to the pool; `reserved_for` on a lent hotel reclaims it (see Lend and reclaim). `drain_notice` (with `drain: true`, miner hotels only) records a miner-signed planned-maintenance notice and drains the hotel at once; see `drain_notice.go`. |

| `GET /v1/broker/hotels/<id>/restart-check` | Operator key. The restart guard for hotel restarts and rolls (AB#875): 200 `{"restart_ok": true, ...}` only when the hotel is drained, its room count is known (a room list answered since start and the last one did), and it holds 0 rooms (ready pool rooms included), 0 creates queued or in flight (pool creates included), 0 pool claims in flight (claim paths that call `poolClaimBegin`; none do yet), 0 unreaped create batches, and its own health count of running rooms is 0. Otherwise 409 `restart_refused` with every reason in the message and the counts in `check`. Reads only. Roll scripts call it right before they restart a hotel. |
| `GET /v1/broker/hotels/<id>/workspaces` | Operator key. The workspaces of every guest on the hotel, for the drain guard before a re-seal. The broker asks the hotel once per guest, as that guest (hotel key + guest header, no guest key), at most 8 at a time, 30 s each: 200 `{"hotel", "count", "count_known", "workspaces": [{"guest", "id", "name", "created_at", "in_use", "persistent", "version_count"}], "unanswered_guests"}`. Ids and state only, never files or keys. `count_known` is false when any guest got no answer (that guest is in `unanswered_guests`): do not read the count as 0 then. A hotel that answers 501 has no workspaces. Unknown hotel: 404 `hotel_not_found`. Reads only. |
| `DELETE /v1/broker/hotels/<id>` | Removes a runtime hotel that has no rooms. Drain it first. `?forget_rooms=true` (operator key only, miner hotels only): when the hotel is drained, has been down for 10 minutes and has no create in flight, it asks the old guest once more on its attested key (an answer refuses and starts the 10 minutes again), writes the rooms' `deleted` tombstones to disk, removes the hotel from the runtime list, and only then releases the rooms. A failed write answers 500 and leaves every room, client id and tombstone as before. Otherwise 409 `forget_refused` with the reason. |
| `GET /v1/broker/miner-exits` | Also for the read-only operator key. Miner hotels that went down holding customer rooms, oldest first: `hotel`, `miner_hotkey`, `down_at`, `drained_at_down`, `ended` (`up` when the same guest answered again, `forgotten` after a forget, absent while down), `ended_at`, `rooms_checked` and `rooms` (`id`, `uuid`, `guest`, `lost`: null until known, then whether the room was gone when the hotel came back; every room of a forgotten exit is lost). `?since=<RFC 3339>` keeps records that went down at or after that time. Kept in the client state file for 8 days, at most 50 per hotel and 1,000 in all. It is the input for forfeiting the miner's delivered hours for that window (AB#329); the broker itself forfeits and re-creates nothing. `drained_at_down` is not proof of notice: the miner's enroll key can set drain. |

For incremental exit collection, `GET /v1/broker/miner-exits?after=` starts
an explicit snapshot; subsequent calls pass its `next_cursor`. Records have
an `event_id` and a decimal-string `sequence`. Always inspect `reset_required`:
restart and retention gaps cannot be treated as clean history. See the
[exit cursor contract](../docs/AB329_EXIT_CURSOR.md) for persistence limits,
reset reasons and the future collector's obligations. This does not enable
reward forfeiture.

The broker keeps runtime hotels in `state_dir/hotels.json` and their keys in
`state_dir/hotel-keys/<id>.key` (mode 0600). A hotel from the config file
cannot be removed at runtime. Runtime join, PATCH and leave return
`state_write_failed` if `hotels.json` cannot be saved. A failed join cannot
take rooms; a failed PATCH restores the previous values, and a failed leave
keeps the hotel and its key.

### Capacity commitment

A miner hotel declares at join the slots it commits and the hours per UTC
day it keeps them up: `"commitment": {"slots": 8, "daily_hours": 20}`. The
broker config field `miner_min_commitment` (for example `{"slots": 4,
"daily_hours": 12}`) is the floor, and it is published to miners as
`admission_policy.miner_min_commitment` in the capacity view (null: none).
The checks run before the broker calls the hotel, and a refused join stores
nothing:

| Join | Answer |
|---|---|
| `slots` below 1, `daily_hours` not in (0, 24], or `slots` above the join's `max_slots` | 400 `invalid_commitment` |
| a commitment on a hotel without `miner_hotkey` | 400 `invalid_commitment` |
| a miner without a commitment while a floor is set | 422 `commitment_required` |
| a miner below the floor in `slots` or `daily_hours` | 422 `commitment_below_minimum` |

Without a floor a commitment is optional. The floor governs new joins: a
hotel restored after a restart keeps the commitment it joined with. A config
file hotel cannot carry a commitment (miner hotels join at runtime).

The sync loop measures delivery against the declaration per UTC day:
`hours_up` (up, admitted, not drained), `hours_at_commitment` (of that, the
time it offered at least the committed slots) and `slot_hours` (offered
slots over time, capped at the committed slots). Offered slots are the
hotel's reported slots this tick, capped by `max_slots`, so an operator
`max_slots` below the commitment shows as a shortfall. A gap of more than 40
s between ticks is not credited. A day is `met` when `hours_at_commitment`
reaches `daily_hours`. `since` is the first tick of the day: the join day
and the day of a broker restart are partial. The counters are in memory and
restart with the broker. Each closed day is logged once
(`hotel <id> commitment <day>: ...`).

Testnet example (broker with `"miner_min_commitment": {"slots": 4,
"daily_hours": 12}`; values are illustrative, not a recorded run):

```sh
# Below the floor: refused, nothing stored.
curl -s -X POST "$BROKER/v1/broker/hotels" -H "Authorization: Bearer $ENROLL_KEY" \
  -d '{"id": "miner-a", "api": "https://miner-a:8443", "health": "https://miner-a:8443",
       "key": "'"$HOTEL_KEY"'", "sealed": true, "miner_hotkey": "'"$HOTKEY"'",
       "commitment": {"slots": 2, "daily_hours": 20}}'
# {"error": {"code": "commitment_below_minimum", "message": "commitment of 2 slots for 20 hours a day is below the minimum of 4 slots for 12 hours a day"}}

# At or above the floor: 201, and the hotel document reads back the delivery.
curl -s "$BROKER/v1/broker/hotels/miner-a" -H "Authorization: Bearer $ENROLL_KEY" | jq .commitment
# {"slots": 8, "daily_hours": 20,
#  "today": {"day": "2026-11-14", "since": "2026-11-14T00:00:02Z", "hours_up": 9.5,
#            "hours_at_commitment": 9.25, "slot_hours": 75.8, "slot_hours_committed": 160, "met": false},
#  "previous_day": {"day": "2026-11-13", "since": "2026-11-13T15:02:11Z", "hours_up": 8.97,
#                   "hours_at_commitment": 8.97, "slot_hours": 71.76, "slot_hours_committed": 160, "met": false}}
```

### Admission of sealed hotels

Every sealed hotel (`"sealed": true`) takes rooms only after it passes
admission (`admission.go`), whether it came from the config file or a
runtime join, and every miner hotel is sealed (AB#596). It is the check
miner hotels have always taken.

- Health: a good `/room/health` answer. A hotel that goes down leaves
  placement and must pass again (attestation too).
- Attestation: `GET <health>/room/attestation` must give an SEV-SNP binding
  and report that agree: `binding_sha256` is the SHA-256 of the binding as
  served, REPORT_DATA commits to it, measurement, chip id, TCB, policy and
  HOST_DATA equal the binding, debug is off (policy bit and
  `cathedral.debug=1`).
- Measurement pin: the measurement must be in `sealed_measurements`. An
  empty list refuses every gated hotel. Pin a hotel's measurement before it
  boots a new build: until then it is up but `refused`, with
  `measurement <16 hex>... is not in sealed_measurements` as the reason.
- AMD chain (VCEK, ASK, ARK, report signature): the broker runs the
  repository's own `room-kit/verify_receipts.py` on the attestation as
  served (`--require-sealed --ark-sha256 <pin>`, one flag per pin); its
  verdict decides. Without `amd_verifier` every gated hotel is refused. It
  runs once per binding, so an AMD KDS outage does not refuse a hotel that
  already passed with its binding; a reboot (a new binding) needs KDS or a
  filled `kds_cache`.
- One miner hotel per chip: a miner hotel whose CHIP_ID is already an
  admitted miner hotel's is refused (join: 409 `chip_in_use`; sync loop:
  `refused` with the other hotel's id). It is admitted once the other hotel
  leaves placement. Operator hotels are exempt: several sealed guests of
  ours on one machine share its CHIP_ID (live: nc-sealed, nc-sealed-2 and
  nc-sealed-3; c46-sealed, c46-sealed-2 and a joined miner), each with its
  own slots.
- A pass is good for `attest_ttl_seconds` (default 600); the sync loop checks
  again every `attest_every_seconds` (default 60), every 5 s while not
  admitted. A check that gets no answer keeps the pass until the TTL runs
  out; a check that fails refuses the hotel at once.
- A hotel that is not admitted (pending, refused, expired or down) gets no
  new rooms. Rooms already on it keep working; the broker deletes none.
- After a broker restart every sealed hotel is `pending` until its first
  check, normally within a second or two of start.
- Fresh attestation of miner hotels (AB#947, `fresh_attest.go`). Every keyed
  call to a miner hotel is pinned to the guest TLS key its boot report names,
  so a replayed document cannot finish the handshake. What the boot report
  cannot show is that the chip still vouches for the guest answering now: a
  guest TLS key that leaked and is used after that guest died would keep
  passing. So a miner hotel takes a new room only with a fresh report younger
  than `miner_fresh_attest_seconds` (default 30). The sync loop asks every
  half window, one check at a time per hotel: `POST /room/attest` over the
  pinned client, guest id `_broker_fresh` (reserved), REPORT_DATA
  `sha512("cathedral.broker.fresh/v1" || hotel id || admitted binding sha256
  || 32-byte nonce)`. A pass needs REPORT_DATA equal to the value sent,
  REPORT_ID non-empty and equal to the admitted one, measurement, CHIP_ID,
  policy and LAUNCH_TCB equal to the admitted report's, debug off, the
  measurement still listed, the AMD chain signature (`verify_receipts.py
  --fresh-report`) and the firmware floors. A 429, a timeout or a busy
  verifier keeps the last pass until its window ends; an answered failure
  clears it. Stale, failed or never checked: the hotel is not a candidate
  (the create goes elsewhere, or 503 `hotels_not_admitted`). Rooms already
  running are untouched. Admission itself, the one-chip check and probation
  do not read fresh state. The hotel document shows `admission.fresh`
  (`at`, `ok`, `reason`, `max_age_seconds`); the operator capacity view
  shows `miner_fresh.held_out`, the miner hotels up and admitted but held
  out for a stale proof. Operator hotels are unchanged. One verifier slot of
  four is reserved for fresh checks, so slow joins cannot starve them.

`"sealed_admission": "off"` on one hotel's entry in the config file `hotels`
list is the emergency ops escape: that hotel skips the gate, as config
hotels did before AB#596. The broker logs one line for it at start, its
hotel document shows `admission.sealed_admission: "off"`, and the operator
capacity view lists it in `admission_policy.sealed_admission_off`. The
config loader refuses `"off"` on a miner hotel or a
`require_attestation` hotel, and any value other than `"gate"` or `"off"`.
A join refuses it, and a joined hotel is gated even if `state_dir` says
otherwise. The top-level `"sealed_admission": "off"`, which ungated joined
operator hotels, now stops the broker from loading the config; `"on"` and
absent load.

Guest TLS for config hotels (AB#378). `"guest_tls": true` on a sealed
hotel's config entry makes the broker reach it the way it reaches a miner
hotel: only over the TLS key the guest made and named in its attested
binding (`tls_spki_sha256`), with the hotel key installed inside the guest
(`hotel_key_source: "install"`), so the host never holds it.

- The guest must be built in that mode (`SEALED_MINER=1`, see
  `room-kit/sealed/README.md`). Both `api` and `health` must be its
  `https://` port: the plain ports answer `GET /room/attestation` only.
- The broker never takes the pin from the config file (`tls_spki_sha256`
  there is refused). The sync loop fetches the attestation without the hotel
  key, runs the miner join check on it (measurement allowlist, binding,
  REPORT_DATA, AMD chain, the TLS peer is the key the binding names, key
  installed in the guest), checks that the binding names this hotel id, and
  then pins the key. Until then no call carries the hotel key and the hotel
  is not admitted. `sealed_measurements` and `amd_verifier` are required.
- After a reboot the guest has a new key. While the hotel does not answer
  on its pin, the sync loop asks again every 5 s and accepts a new key only
  after the same check, for the same hotel id and the same chip as the key
  it replaces. Moving a hotel to another machine needs a broker restart.
- The hotel key must be installed in the guest (`POST /room/hotel-key`)
  before the hotel answers keyed calls, and again after every reboot (the
  guest keeps it in memory). Until then the hotel is down (401).
- `"hotel_key_install_signing_key_file"` (AB#817, needs `"guest_tls": true`)
  makes the broker do that install. The file holds base64 of a 32-byte
  Ed25519 seed, mode 600 or 640 (root:<broker group>, as the hotel key files), one per broker host; its public key (logged at
  start, and `admission.hotel_key_install.signer_ed25519_b64` in the hotel
  documents) must be in the guest build's `SEALED_HOTEL_KEY_INSTALL_SIGNERS`.
  Right after the broker pins a new guest key it reads
  `GET /room/hotel-key-install-key` over the pinned client (statement signed
  by the binding's receipt key, for this binding, naming the binding's
  install key), seals `key_file`'s key to it (the room-kit envelope, AAD
  `hotel-key-install:<binding_sha256>`) and posts a signed
  `cathedral_hotel_key_install_v1` request. `installed` or `unchanged` is
  done. Anything else (a refusal code, a lost answer) is logged once by code
  and tried again on the 5 s pin recheck. The hotel is not admitted until an
  install on its current pin succeeded. No log line names the key or the seed.
  Make a seed: `head -c 32 /dev/urandom | base64 > <file>; chmod 640 <file>; chgrp <broker group> <file>`.
- `"require_sealed_guest_tls": true` (top level, default off) makes this
  every sealed hotel: a sealed config entry without `"guest_tls": true`
  stops the config from loading, and a sealed join must pass the same
  keyless HTTPS check (409 `guest_tls_required` otherwise). Turn it on only
  after every sealed hotel runs a guest-TLS guest.
- A config file with either field does not load on an older broker
  (unknown field): roll back the config with the binary.

`"require_attestation": true` was the config hotel's opt-in before AB#596.
It still loads (and needs `"sealed": true`), but is redundant: the broker
logs one deprecation line naming the hotels that set it. Remove it after
the broker that knows `sealed_admission` is live everywhere; an older
broker reads it as the opt-in. Deploy a broker that knows a field before a
config file sets it: the config loader refuses unknown fields.

Config (all optional):

| Field | Meaning |
|---|---|
| `sealed_measurements` | A gated hotel's measurement must be in this list. Empty: every gated hotel is refused. |
| `miner_hotkey_caps` | Operator-approved map from miner SS58 hotkey to maximum joined hotels. Missing hotkeys are refused. The broker counts all joined hotels for a hotkey, including pending or draining ones, and refuses the next join at the cap. Changing a cap requires a config restart; the broker has no cap hot reload yet. |
| `miner_min_commitment` | `{"slots", "daily_hours"}`: the floor a miner join's commitment must meet (see Capacity commitment). Absent or zero: a commitment is optional. Changing it requires a restart. |
| `miner_max_hotels` | Operator-approved maximum joined miner hotels across all hotkeys. Zero refuses miner joins. Pending and draining hotels count; the next join is refused with `miner_global_cap_reached`. The approved founding cut is 64; configure it explicitly before enabling enrollment. Changing it requires a restart. |
| `miner_probation_seconds` | Miner probation (AB#334, `probation.go`). 0 or absent: off. Otherwise a joined miner hotel takes test traffic only until the broker has observed it for this many seconds; it graduates to the shared pool when it was up (health, fresh attestation, not draining) for at least `miner_probation_min_uptime_pct` of that time, else a new window starts. Only a guest whose policy opts in to `miner=true` and sets `"miner_probation": true` reaches a hotel on probation. State is in `state_dir/miner-probation.json`; turning it on for the first time (no file) grandfathers the miner hotels already serving. Hotels and capacity entries show a `probation` object. A miner hotel off probation (or every miner hotel, with probation off) carries the computed label `graduated=true`; a stored `graduated` label is ignored while on probation. |
| `miner_probation_min_uptime_pct` | Minimum verified uptime to graduate, in percent, (0, 100]. Absent or 0: 99. Exactly the minimum graduates. |
| `miner_max_rooms_per_hotkey` | Room cap per miner hotkey across all its hotels (rooms in use, creating or queued). 0 or absent: no cap. A hotkey at the cap gets no new room; its hotels show `free_rooms: 0`. |
| `miner_pool_share` | Share of the shared pool that miner hotels may hold, between 0 and 1 (exclusive). 0 or absent: no cap. Miner rooms on unreserved hotels stay at or under `share / (1 - share)` times the slots of our own unreserved sealed hotels, so a full pool is at most that share miner. The cap is checked when a create is placed; rooms already placed are never moved. The operator capacity view shows both values under `admission_policy` and, with a share set, `miner_pool` (`own_slots`, `miner_room_cap`, `miner_rooms`). A create refused only by a cap counts the hotel as `full` and adds `miner_capped` to the reason. |
| `sealed_host_data` | Its HOST_DATA must be in this list. A dedicated sealed machine (one owner, `SEALED_OWNER_PUBKEY_FILE`) has its own HOST_DATA, which names the owner key: add that value (the sealed install prints it). On `POST /v1/sandboxes` the broker passes `X-Cathedral-Owner-Signature` and `X-Cathedral-Owner-Timestamp` to the hotel unchanged; the machine checks them (`room-kit/sealed/README.md`, "Dedicated machine"). Its 403 `owner_signature_*` does not rest the hotel. |
| `min_genoa_snp_spl` | Optional Genoa SNP component floor, 0 to 255. Zero leaves it unset. When nonzero, after AMD-chain verification the broker checks current, reported, committed and launch TCB SNP bytes on every gated Genoa hotel. Missing or older values refuse admission; a sealed hotel with `sealed_admission: "off"` makes the config invalid. Set it to `30` (`0x1e`) only after a patched canary is verified and the operator approves the capacity impact. This checks the AMD-SB-3059 SNP TCB component; it does not prove the separate OEM PI or microcode mitigations in AMD-SB-3059 and AMD-SB-3061. |
| `min_genoa_microcode_spl` | Optional Genoa microcode component floor, 0 to 255 (AB#809). Zero leaves it unset. Same checks as `min_genoa_snp_spl` but on the microcode byte (byte 7) of the current, reported, committed and launch TCBs; a newer SNP byte does not compensate. AMD-SB-3061 (CVE-2026-40671) is fixed by Genoa microcode 0x0A10115B (RS-B1) / 0x0A10125B (RS-B2), which only an OEM BIOS with Genoa_100J Patch 3 delivers; the floor for it is `91` (`0x5b`). Set it only after every admitted Genoa hotel reads microcode 0x5b or later, and the operator approves the capacity impact. |
| `attest_ttl_seconds`, `attest_every_seconds` | As above. |
| `miner_fresh_attest_seconds` | A miner hotel takes a new room only with a fresh report younger than this (above). Default 30, 5 to 300. |
| `require_sealed_guest_tls` | Top level, default false. Every sealed hotel must be reached over its attested guest TLS key (above). Per hotel entry: `"guest_tls": true` (sealed, `https://` api and health, not with `sealed_admission: "off"`). |
| `sealed_admission` | Top level: `"on"` or absent; `"off"` is refused. Per hotel entry: `"gate"` (default) or `"off"`, the ops escape for one operator hotel (above). |
| `amd_verifier` | `{"command": ["python3", "/opt/room-kit/verify_receipts.py"], "ark_sha256": "<AMD ARK DER sha256>", "kds_cache"?: "<dir>", "timeout_seconds"?: 120}`. `ark_sha256` is one pin or a list (one per product: Milan, Genoa, Turin; values in `amd_chain.go`); the verifier passes if the report's product chain has any listed ARK, in one run. The host needs Python with `cryptography` and HTTPS to `kdsintf.amd.com` (or a filled KDS cache). |

`admission.state` in the hotel document and the catalog is `admitted`,
`pending` or `refused` (with `reason`). `GET /v1/broker/hotels` (guest key) lists all
hotels with labels and free rooms.

## Preview URL certificates (DNS-01 challenge service)

AB#423. One Let's Encrypt wildcard per sealed hotel, `*.<hotel id>.<zone>`,
with the private key made in the guest. The guest's ACME client proves the
name over DNS-01 through the broker, which lets each hotel set only its own
record: `_acme-challenge.<hotel id>.<zone>`.

`PUT /v1/broker/acme-challenge` takes no Bearer key. Body:

```json
{"purpose": "cathedral-acme-dns01-v1", "zone": "<zone>", "hotel": "<hotel id>",
 "binding_sha256": "<current binding>", "values": ["<43 char base64url>"], "ts": <unix seconds>}
```

Header `X-Cathedral-Hotel-Signature`: standard base64 of the Ed25519
signature, by the receipt key the hotel's binding names, over
`cathedral-acme-dns01-v1\n` followed by the raw body. The broker uses the key
it stored at admission, and only when the AMD chain passed for that binding,
the measurement is on `sealed_measurements` and the hotel is admitted now.
Every untrusted request gets the same `403 forbidden`. After that: up to 2
values (the wildcard and the bare name share the record), `[]` removes the
record, `ts` within 120 s of the broker clock and later than the last accepted
one from that hotel. The record is replaced as a whole (TTL 60).

| Key | Meaning |
|---|---|
| `acme_dns` | Absent: the route answers `404 not_enabled`. `{"zone": "hotels.example.com", "cloudflare_zone_id": "<32 hex>", "token_file": "<path>"}`. The zone must hold hotel names only (miners choose their hotel id). The token needs DNS edit on that zone only; it is read at each call and never logged. Hotel ids must be one lower-case DNS label to get a name. |

## Alerts

- First missed heartbeat: the first `/room/health` call that fails after a
  hotel has answered health once sends `[OPERATOR-ALERT]` to the hotel's
  `alert_chat_id` (the miner operator), or to `alerts.hotel_chat_id` when the
  hotel has none. One per miss streak; the streak ends
  at the next good health answer. A late health while room calls still answer
  counts as a miss.
- Customer-affecting drop: a hotel that was up goes down while it holds guest
  rooms, queued or in-flight creates. `[OPS-ALERT]` goes to
  `alerts.ops_chat_id`. One per down episode.
- Each audience also waits 10 minutes between two alerts about one hotel, so
  a flapping hotel does not spam.
- Delivery: `"alerts": {"webhook_url_file": "<file with the https URL>",
  "ops_chat_id": "<chat>", "hotel_chat_id": "<chat>"}`. One chat for every
  hotel (the Core Engineering group): set `hotel_chat_id` and `ops_chat_id`
  to the same id and leave `alert_chat_id` unset. The URL is a Telegram
  `https://api.telegram.org/bot<token>/sendMessage`; the broker POSTs
  `{"chat_id", "text"}`, never logs the URL, and logs a failed delivery by
  kind only. Without a URL or a chat the alert is a log line only.
- `alert_chat_id` (a Telegram chat id or `@channel`) is set in a config file
  hotel's entry, in a join body, or by an operator `PATCH` of a joined hotel.
  The miner enrollment key cannot change it. It is not in any hotel document.
- An alert names the hotel id, name and miner hotkey, how long health has
  been missing and a room count. No guest, room id, label, image or key.
- Autopilot alarms (AB#1183, `autopilot_alarms.go`), off without the block,
  turned on, changed or off by a config reload. `"autopilot_alarms": {}`
  turns both on with the defaults: floor guest `cathedral-customer-sealed`,
  floor 8 rooms or 20% of slots, held 60 s, silence WARN at 120 s and CRIT
  page at 600 s (hotel-operations checklist). Each of `floor_guests`,
  `floor_free_rooms`, `floor_free_pct`, `floor_hold_seconds`,
  `silent_alert_seconds`, `silent_page_seconds` overrides one default; -1
  turns a rule off.
  - Capacity floor: free rooms (the capacity catalog's `free_rooms`) summed
    over the hotels the floor guests reach (not reserved for another guest,
    not lent away from them, not pin_only), against their slots. Under
    `floor_free_rooms` or under `floor_free_pct` of the slots for
    `floor_hold_seconds`: `[OPS-ALERT] CAPACITY FLOOR`, with each hotel's
    free/slots; the same hold over the floor: `CAPACITY FLOOR CLEAR`. Slots are
    room places, not RAM. Not read in the first 2 minutes after a start.
  - Silent hotel: a hotel whose room list is silent (out of placement after 3
    failed lists over 120 s, `list_silence.go`) for `silent_alert_seconds`
    (default 120): `[OPS-ALERT] HOTEL LIST SILENT WARN`; at
    `silent_page_seconds` (default 600, -1 off): `HOTEL LIST SILENT` (CRIT);
    `HOTEL LIST ANSWERS` when it answers again. Do not auto-restart.
  - Alarms only: nothing is moved, drained or ended. Remediate skips silent /
    never-listed hotels (empty list proves nothing).

## Secrets

- The config file is private (not in git). It holds hotel addresses, the
  path of each hotel key file, and per guest the SHA-256 of its API key and
  of its view token. The broker never stores a guest key or a view token.
- Hotel keys stay on the broker host. Guests never see them.
- The broker logs no request data.

## Live view

`/<guest>/live` without the cookie shows a sign-in form. The form posts
the view token to `/<guest>/live/sign-in`, so the token does not stay in
the browser history. A good token sets an HttpOnly, Secure, SameSite=Lax
cookie for that guest path and redirects to `/<guest>/live`. The older link
`/<guest>/live?token=<view token>` still works the same way. Every request
to the page and to its data stream (`/<guest>/live/events`, server-sent
events, 1 per second) needs that cookie. A wrong token and an unknown guest
both get 401. The page shows hotel names, threads and RAM from the config,
never addresses. Squares of other guests are grey. The page lists only the hotels that guest may use (the same rule as its capacity view), plus any hotel where it still owns a room. `rooms_all` and `deleting_all` are sent only for a hotel where the guest owns a room.

### Share links (AB#584)

No live view is public. To drop people into a run, the guest mints a share
link for that run with its own key and sends the link instead of the view
token. Share links are off unless the guest has `"live_shares": true` in the
broker config; with it off the three calls answer 403 `live_shares_off` and
no share link or cookie opens the view.

```
POST   /v1/live/shares        {"ttl_s": 14400, "label": "scale run 3"}  -> 201 {id, label, url, created_at, expires_at}
GET    /v1/live/shares        -> {shares: [{id, label, created_at, expires_at}]}
DELETE /v1/live/shares/<id>   -> 204
```

- `url` is a path, `/<guest>/live?share=<token>`; put the broker's public
  host in front of it. The token is shown once, in that answer only.
- `ttl_s` is 60 to 604800 seconds (default 4 hours). `label` is optional,
  one line of at most 80 bytes. A guest can hold 50 unexpired links.
- Opening the link sets an HttpOnly `bvs_<guest>` cookie that ends with
  the link and redirects to `/<guest>/live`, so the token leaves the
  address bar (it stays in that browser's history until the link ends).
- The link shows the same view as the view token: that guest's hotels and
  rooms only. A link for one guest never opens another. It works for a
  guest with no view token.
- Every page and stream request rechecks the link. A revoke or expiry
  closes the page on the next request and ends an open stream within a
  second.
- The broker keeps only sha256 of each token, in memory. A broker restart
  ends every link.

## Run

```
go build -o thin-broker .
./thin-broker -config /etc/thin-broker/config.json
```

On a host, run it with `thin-broker.service` (in this directory) as the
`thinbroker` user. Its `StateDirectory` makes `/var/lib/thin-broker/amd-kds`
(the `amd_verifier` `kds_cache`) owned by `thinbroker` on every start: a cache
dir owned by root fails every new chip's join with 422.

The unit sets `OOMScoreAdjust=-900`, and
`deploy/thin-broker-caddy/oom-score.conf` does the same for the Caddy proxy as
a drop-in. Both take effect at the next start after `systemctl daemon-reload`.
On a running host this applies it now, without a restart:

```
choom -n -900 -p "$(systemctl show -p MainPID --value thin-broker)"
choom -n -900 -p "$(systemctl show -p MainPID --value thin-broker-caddy)"
```

Guest memory is not in any process's RSS, so on 2 Dec 2026 the OOM killer
picked the broker before the guests.

Put a TLS proxy (for example Caddy) in front of `listen`. Reach hotel APIs
on a private path (an SSH tunnel per hotel, or a private network). Hotel
APIs must not be public.

## Load test

`blast/` sends N creates at once through the broker, holds the rooms with
heartbeats and a light exec on a sample, stops the heartbeats, and watches the
hotels clean up. It writes `results.json`, `creates.json` and `timeline.csv`.
It stops and deletes its rooms if a hotel's RAM goes above `-memstop` or if
the `-stopfile` exists.

```
go build -o blast ./blast
./blast -url http://127.0.0.1:18100 -keyfile guest.key -n 4000 -ttl 600 -hold 6m -out run1
```
