# Ready rooms: switch-on runbook (AB#894, work order PR 14)

Toby, 2 Dec 2026: "please switch on now". This page is the exact switch-on for the first, smallest step. Production steps are Toby's (go-live) and Spock's (roll). Nothing here is code: the claim stack is on main (#667, #897, #898, #899, #900) and the last fixes are #932.

Scope of the first step:
- One key, `node-22` (1 vCPU, 4 GiB, 10 GiB disk, digest-pinned; broker/catalog.go). This is the 1x4 size. In this first step the `room-1x4` template could not be a key: its image `alpine:3.20` was not pinned by digest (broker/pool_settings.go, loadReadyRooms), and a config naming it made the broker exit at start. "Switch 2" below moves `room-1x4` to the pinned pool desktop; `room-2x8` and `room-4x16` stay on alpine and still cannot be keys.
- `per_hotel` node-22: 2. From the live config (read 2 Dec): expect nc-sealed-2 and nc-sealed-3 eligible (nc-sealed is reserved for a guest, nc-sealed-4 is drained); confirm with the GET before the PUT. That is 4 ready rooms, about 140 MiB idle in all.
- One guest, which production does not have yet (see "The guest"). Only compat creates (ComputeSDK, ctcli, Harbor) of the node-22 shape with count 1 from a guest with `ready_rooms` claim. With AB#1090 (spec 2c step 1), native `POST /v1/sandboxes` creates of the node-22 shape from that guest claim too, and its native `Idempotency-Key` is honoured (broker/README.md, "Ready rooms on native creates"). Self-serve `acct-*` guests never claim (broker/self_serve.go, newSelfServeGuest sets no ReadyRooms), and creates through the Polaris API never claim. Every other create takes today's cold path unchanged.

## Before (all must be true)

- [ ] #932 merged (client `auto:` keys refused on the claim path; the claim slot wait bounded by the create deadline). Both were "before switch-on" items in Reviewbot's PASS on #897 and #898.
- [ ] The broker binary being rolled is main at or after #932's merge.
- [ ] M1: run after switch-on; gates #903/#904 only. (It is the speed measurement for the score: 25 simultaneous claim-then-first-command pairs on a non-customer sealed guest. It is not a safety check.)
- [ ] The guest exists in the config file and its client uses its key (see "The guest"). Until then "on" changes nothing for anyone.
- [ ] Hotels carry the receipts front with the claim route (room-kit, #553, merged 16 Nov). Settle it per hotel from the attested `binding.software.room_kit` before the roll. No kit roll is expected; if a hotel's kit predates #553 it gets no pool rooms (no verified receipt key), it does not break.
- [ ] Memory: not a gate at this size. An idle pool room is about 35 MiB (broker/pool.go `poolIdleRoomMiB`, measured 11 Nov: 3,100 idle rooms in about 108 GiB), so 2 ready rooms pin about 70 MiB per hotel. A claimed room is the customer's and may grow to its 4 GiB limit, as a cold node-22 room may. The pool also caps itself per hotel at the smaller of 20% of slots and 5% of memory at 35 MiB a room.
- [ ] Known open items accepted for this step (see "Known limits").
- [x] P1 from #898 (no admission re-check after the claim slot wait): fixed by AB#1090. After the slot wait the broker reads the hotel's attestation and admissible free again under its lock; on a failure the slot goes back, the room is ready again, and the create takes the next hotel or goes cold (broker/ready_rooms.go `claimHotelStillFits`, test TestClaimRechecksAfterSlotWait). The note below is the reason it had to be fixed before a second claiming guest: a claim queues only when a hotel already has 40 claims in flight (claimInFlightMax). A target does not cap that (refill goes on during claims, and a claiming room leaves the ready count), but in this step the one guest that claims has max_rooms 30, so its claims in flight stay under 40. Re-read before raising that guest's max_rooms to 40 or more, or adding a guest with ready_rooms.

## Steps

### 1. Config file (`/etc/thin-broker/config.json`), applied by the roll-2 restart

None of these fields is reloadable (broker/reload.go `configReloadable`, `guestLimitFields`), so they take effect only at a restart. Write them right before the roll-2 restart: between the edit and the restart a config reload would refuse the changed fields.

a) The pool block, with `state_dir` already set (targets and the claim journal live there):

Three members of the config object (one per line so a test can parse the first alone; separate them with commas in the file):

```json
"ready_rooms": {"guest": "cathedral-pool", "keys": [{"template": "node-22"}]}
```

The guest id must be exactly `cathedral-pool`, and no configured guest may use that id.

b) The guest's entry (see "The guest") gains `"ready_rooms": true`. A live `PATCH /v1/broker/guests/<id>` with `{"ready_rooms": true}` also works but is memory only (broker/guests.go): a later restart would turn claiming off while the pool keeps making rooms. Keep the config file and the runtime state the same.

c) Image warmth: no change. The pool makes rooms only on hotels where node-22's image is warm (broker/pool.go, poolNeedsLocked callers), and only the catalog prewarm marks an image warm (broker/prewarm.go, prewarmHotel; started only when `prewarm_catalog` covers the hotel). Live (2 Dec): `prewarm_catalog` is true and `prewarm_catalog_hotels` is nc-sealed, nc-sealed-2, nc-sealed-3 and nc-sealed-4, so no hotel outside that list gets pool rooms. There is no per-hotel target (`per_hotel` is one number per key for every eligible hotel); narrowing `prewarm_catalog_hotels` is the only way to confine pool rooms, and it is not used for this step.

### 2. Roll (restart) the broker

Spock's roll 2. After it, read `GET /v1/broker/ready-rooms` (operator key) with targets still 0. Confirm only two things: the journal state is `complete`, and nc-sealed (reserved for a guest) and nc-sealed-4 (drained, takes no room) show `pool_creates: false`. With every target at 0 this read cannot show image warmth: `cold_keys` lists only keys with a target above 0 (broker/pool.go, poolColdKeysLocked), so it is empty everywhere. Warmth is checked after the PUT (step 4, the stop rule).

### 3. Targets (live, no restart)

```
PUT /v1/broker/ready-rooms
{"per_hotel": {"node-22": 2}, "refill_per_second": 4, "refill_during_claims": 1, "reserve_share": 0.25}
```

Written to `state_dir/ready-rooms.json` before it applies, so it survives restarts.

### 4. Check

- **Stop rule, first:** `GET /v1/broker/ready-rooms` right after the PUT and again as rooms arrive. Per hotel, read `ready`, `creating` and `cold_keys`. Expect `ready` to reach 2 on nc-sealed-2 and on nc-sealed-3. If any other hotel shows a ready or creating pool room, PUT the target back to 0 at once (rollback step 2) and stop.
- One compat create of the node-22 shape from the guest: 201, and the room is a claimed pool room (claims on the hotel go up by one, ready refills to 2).
- One create from another guest, and one `room-1x4` create from the guest: both cold, as today.
- The usage meter: the claimed room's run bills from the claim, with no pool time.

## Rollback (live, no restart)

1. `PATCH /v1/broker/guests/fred-agents-sealed` `{"ready_rooms": false}`: new creates go cold at once. Rooms already claimed stay the customer's.
2. `PUT /v1/broker/ready-rooms` with `{"per_hotel": {"node-22": 0}, ...}`: the manager deletes every ready room it proved unclaimed; quarantined or unverified rooms wait out their 4 h lifetime.
3. Set the guest's limits back: `max_rooms` 2 and `max_creates_per_minute` 10 (PATCH live, and the same in the config file).
4. At the next planned restart, set the guest's config `ready_rooms` back to false. The `ready_rooms` block may stay. Do not use the status route's `mapped` to decide whether the block can go: it always reads 0.

## The guest

The work order turns ready rooms on for "the benchmark guest" (metered, default_sealed, cap 150). No production guest is that guest (live config, 2 Dec): the config guests with default_sealed or metered are const (a customer's, not ours to change), fred-agents-sealed (max_rooms 2) and meter-test (metered, max_rooms 1).

Where a ComputeSDK client lands today:
- A customer's direct broker key is a self-serve guest `acct-<id>`, minted by the Polaris API (broker/self_serve.go). A self-serve guest can never take ready rooms: its limits are forced and carry no `ready_rooms` (newSelfServeGuest), and `PATCH /v1/broker/guests/<id>` refuses it with 409 `self_serve_guest` (broker/guests.go).
- A limited (agent) key cannot get a direct key at all today (the Polaris API answers 403).

So switch-on needs a config file guest whose client sends compat creates with that guest's broker key. Toby, 2 Dec (Core): "A", an existing internal config guest, no new keys.

**The guest: `fred-agents-sealed`.**
- Key held by the operator in the credentials folder as `broker-guest-key-fred-agents-sealed` (the file name only; the key is never printed or committed).
- Not a customer's: it is Fred's internal agents' guest. Its keeper (heartbeats only, never creates) last logged 0 rooms on 13 Nov 11:02Z. Check the broker log for its use in the last 24 h before the roll; if it is busy, say so before switching on.
- Not metered, so no ledger allowance is needed; the claim path does not depend on metering.
- Only its compat creates of exactly the node-22 shape claim (broker/ready_rooms.go `readyKeyOf`: sealed, network `deny_all` with no allow list, node-22's image and resources, only the listed fields). Any other create it sends goes cold as today, so a create that needs egress is never handed a deny_all room.

**Config change at the roll-2 restart** (its guest entry):
- `"ready_rooms": true`
- `"max_rooms": 30`, up from 2. M1 needs 25 simultaneous claims plus the 2 refills.
- `"max_creates_per_minute": 30`, up from 10. M1 sends 25 creates at once.
- Both limits are reloadable and can be PATCHed live, so they can go back to 2 and 10 after M1 without a restart.

**The client** (what makes a claim happen): a compat create, which the broker recognises by a User-Agent starting with `ctcli/`, `computesdk-cathedral/` or `cathedral-harbor/` (broker/compat.go `compatAgents`), sent to the broker with the guest's key:

```
POST https://live.cathedral.computer/v1/sandboxes
Authorization: Bearer <fred-agents-sealed key, read from its file>
User-Agent: computesdk-cathedral/1.0
Content-Type: application/json

{"template": "node-22", "lifetime_seconds": 600, "network": "deny_all", "sealed": true}
```

A small script (curl with the key in a 0600 header file, as the agent room keeper does) is the most exact client for the first check and for M1. ctcli or the ComputeSDK provider pointed at the broker with this key work too, as long as their create body stays within the listed fields.

Until this guest's config is in place and its client sends creates, "on" changes nothing for any customer.

## Known limits (accepted for this step, each with an owner)

- The ops drop alert counts pool rooms as customer load (broker/alerts.go `customerLoad`: pool rooms have the guest `cathedral-pool`). A hotel that drops while holding only pool rooms sends the customer-drop alert. Noise, not harm. Follow-up PR (one line, leave the pool guest out).
- Pool rooms block a lent hotel's reclaim and any re-seal that needs 0 rooms, for up to about 3 h 40 min. Before a reclaim or a re-seal window (AB#1115), set the targets to 0 first.
- A claimed room's network changes like any room's (spec 2a, AB#894). Expose still answers 409 `ready_room_network_fixed`.
- A create asking for `internet` claims only from a key with `claim_internet: true`; its room is switched to internet before the claim is won. A switch that fails or times out loses the attempt (the room is deleted, nothing billed) and pauses internet claims on that hotel for 30 s.
- `node-22` keeps `claim_internet` off (the default, as in the block above) until Fred answers "all or desktop". No default or example config sets it (broker test `TestNode22ClaimInternetStaysOffInEveryExample`).
- `idle_mib` and `claim_internet` in a `ready_rooms` key are new config fields. The broker config is strict: a rollback to a broker older than spec 2a must take them out of the config first, or the old broker will not load it.
- This step serves one config file guest only. Instant rooms for every customer need self-serve guests (`acct-*`) to reach the claim path; that is later work.

## Switch 2: `room-1x4` is the pool desktop (spec 2a 3.6, chain step 8, AB#894)

The switch commit changes one catalog line: `room-1x4` (1 vCPU, 4 GiB, 10 GiB disk) moves from `alpine:3.20` to `ghcr.io/cathedralai/cathedral-desktop@sha256:2bbb6194a63caba5448ff5d42bca369100aa77cc275725cef094cc4e53eca24c` with `Start: "image"`, and `broker/catalog.digest` moves from `D_pre` `sha256:f06611e898219a1593d7d6f49b1864c8ee46100917049d96c13a37af661be1a6` to `sha256:b31c15eb7368ce44922f5347c8a9b9c4bb2c8c59c276a45214631d2268245e9b`. `DefaultNetwork` stays empty: a create that names no network stays `deny_all` (spec 2a 3.4), and the API turns egress on after the claim (spec 2d). `room-2x8` and `room-4x16` are unchanged.

### Gate (all before the merge, spec 2a 3.6)

- [ ] Chain step 6 bench numbers on chi-ur: cold start, disk per room, idle memory per room (`nr_free` minus `nr_free_cma`). The idle memory sets `idle_mib` below.
- [ ] Toby says when.
- [ ] One day of the would-claim counter shows no outside `room-1x4` template creates.
- [ ] Every hotel that can take a cold `room-1x4` create carries the #953 allowlist entry for 2bbb6194 (a hotel roll pinned to a main at or after #953). A hotel without it answers every cold `room-1x4` create 400 `start_command_not_allowed`.
- [ ] Only hotels meant to hold desktop ready rooms say `pool_start` in health: a start key's pool create goes only there (broker/pool.go `poolStartOK`). Read every hotel's health before the PUT.
- [ ] chi-ur is a config-file hotel (in `hotels` of config.json). The load checks `prewarm_catalog_hotels` against the hotels known at that point (broker/main.go `loadBroker`), before runtime-added hotels are read from `state_dir/hotels.json` (`loadRuntimeHotels`); a runtime-added chi-ur there fails the load, and the swap's `-trial` refuses it.
- [ ] Disk: the restart pre-pulls every live catalog image, now the desktop image too, onto every hotel in `prewarm_catalog_hotels` (broker/prewarm.go; the disk guard skips a pull at the prefetch line). Spock reads each listed hotel's scratch and room-data % first.

### 1. Config file, applied by the swap-2 restart

`ready_rooms.keys` and `prewarm_catalog_hotels` are not reloadable (broker/reload.go `configReloadable`). Write them right before the restart. Read the live lists first and add to them; the values below are the live ones of 2 Dec plus this switch.

```json
"ready_rooms": {"guest": "cathedral-pool", "keys": [{"template": "node-22"}, {"template": "room-1x4", "idle_mib": 2048}]}
"prewarm_catalog": true,
"prewarm_catalog_hotels": ["nc-sealed", "nc-sealed-2", "nc-sealed-3", "nc-sealed-4", "chi-ur"]
```

- `idle_mib`: 2048 above is a placeholder; write the idle MiB from chain step 6. A whole number from 1 to 65,536; absent means 35, which is node-22's and far too low for a desktop. The pool bound per hotel is the smaller of 20% of slots and 5% of memory at each key's `idle_mib`.
- `claim_internet` stays off in this block (TestNode22ClaimInternetStaysOffInEveryExample: no doc or example sets it true until Fred answers). Setting `claim_internet` on the `room-1x4` key later (after Fred answers) makes a create that names `internet` claim a `room-1x4` room, whose egress is switched on through the front before the win (spec 2a 3.3 item 7). Native creates naming the string `"internet"` still go cold (follow-up F3, broker/native_claim.go `nativeDenyAll`).

### 2. Swap

Record the pre-switch binary (built from the switch commit's parent) and `D_pre` before the swap. The pin check compares the new binary with `broker/catalog.digest` on main, so the switch commit must be on main first. After the restart: `GET /v1/broker/guests` (a swap keeps runtime limits) and `GET /v1/sandboxes/catalog` (readback mode of `scripts/broker_catalog_pin_check.sh`).

### 3. Targets (live, no restart)

```
PUT /v1/broker/ready-rooms
{"per_hotel": {"node-22": <current>, "room-1x4": 2}, "refill_per_second": <current>, "refill_during_claims": <current>, "reserve_share": <current>}
```

The PUT replaces `per_hotel` whole and needs all four fields: re-send node-22's current target and the current refill fields from the GET.

### 4. Check

- **Stop rule, first:** `GET /v1/broker/ready-rooms` after the PUT and as rooms arrive. `room-1x4` ready and creating rooms appear only on chi-ur. If any other hotel shows one, PUT with `room-1x4` omitted at once (rollback step 1).
- One `room-1x4` create from the proof guest: a claim, and the room runs the desktop.

### Rollback (one swap, spec 2a section 6)

1. `PUT /v1/broker/ready-rooms` with the `room-1x4` key **omitted, never 0** (`{"room-1x4": 0}` still names the key).
2. In the same PUT, re-send node-22's current target and all three refill fields.
3. Take the `room-1x4` key out of the config file (and chi-ur out of `prewarm_catalog_hotels` if it was added only for this).
4. Swap to the pre-switch binary with `ALLOW_CATALOG_DIGEST=sha256:f06611e898219a1593d7d6f49b1864c8ee46100917049d96c13a37af661be1a6`. The pre-switch binary's `-trial` refuses a config that still names `room-1x4`, and the live broker is then unchanged.
5. `GET /v1/broker/ready-rooms`: node-22's target is unchanged. Read the catalog back.
6. `git revert` the switch commit on main, so the next routine swap does not switch again. Until it merges, every swap needs `ALLOW_CATALOG_DIGEST`.

Rooms: new `room-1x4` creates get alpine at once; desktop ready rooms match no key and are deleted; claimed desktop rooms keep running as the customer's.
