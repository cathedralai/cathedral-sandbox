# Ready rooms: switch-on runbook (AB#894, work order PR 14)

Toby, 2 Dec 2026: "please switch on now". This page is the exact switch-on for the first, smallest step. Production steps are Toby's (go-live) and Spock's (roll). Nothing here is code: the claim stack is on main (#667, #897, #898, #899, #900) and the last fixes are #932.

Scope of the first step:
- One key, `node-22` (1 vCPU, 4 GiB, 10 GiB disk, digest-pinned; broker/catalog.go). This is the 1x4 size. The `room-1x4` template cannot be a key: its image `alpine:3.20` is not pinned by digest (broker/pool_settings.go, loadReadyRooms), and a config naming it makes the broker exit at start.
- 2 ready rooms per eligible hotel, and one eligible hotel (see step 1c).
- One guest: the benchmark guest. Only compat creates (ComputeSDK, ctcli, Harbor) of the node-22 shape with count 1 from a guest with `ready_rooms` claim. Self-serve `acct-*` guests never claim (broker/self_serve.go, newSelfServeGuest sets no ReadyRooms), and creates through the Polaris API never claim. Every other create takes today's cold path unchanged.

## Before (all must be true)

- [ ] #932 merged (client `auto:` keys refused on the claim path; the claim slot wait bounded by the create deadline). Both were "before switch-on" items in Reviewbot's PASS on #897 and #898.
- [ ] The broker binary being rolled is main at or after #932's merge.
- [ ] M1 (work order: 25 simultaneous claim-then-first-command pairs on a non-customer sealed guest) has been run, or Toby has waived it in words for this first step.
- [ ] Hotels carry the receipts front with the claim route (room-kit, #553, merged 16 Nov). Settle it per hotel from the attested `binding.software.room_kit` before the roll. No kit roll is expected; if a hotel's kit predates #553 it gets no pool rooms (no verified receipt key), it does not break.
- [ ] Memory read on the chosen hotel: guest headroom (`nr_free - nr_free_cma`) comfortably above what the pool adds. An idle pool room is about 35 MiB (broker/pool.go `poolIdleRoomMiB`, measured 11 Nov: 3,100 idle rooms in about 108 GiB), so 2 ready rooms pin about 70 MiB. A claimed room is the customer's and may grow to its 4 GiB limit, as a cold node-22 room may. The pool also caps itself per hotel at the smaller of 20% of slots and 5% of memory at 35 MiB a room.
- [ ] Known open items accepted for this step (see "Known limits").
- [ ] P1 from #898 (no admission re-check after the claim slot wait) noted: a claim queues only when a hotel already has 40 claims in flight, which cannot happen while every hotel's target is 40 or less. Re-read before raising any target above 40.

## Steps

### 1. Config file (`/etc/thin-broker/config.json`), applied by the roll-2 restart

None of these fields is reloadable (broker/reload.go `configReloadable`, `guestLimitFields`), so they take effect only at a restart. Write them right before the roll-2 restart: between the edit and the restart a config reload would refuse the changed fields.

a) The pool block, with `state_dir` already set (targets and the claim journal live there):

```json
"ready_rooms": {"guest": "cathedral-pool", "keys": [{"template": "node-22"}]}
```

The guest id must be exactly `cathedral-pool`, and no configured guest may use that id.

b) The benchmark guest's entry gains `"ready_rooms": true`. A live `PATCH /v1/broker/guests/<id>` with `{"ready_rooms": true}` also works but is memory only (broker/guests.go): a later restart would turn claiming off while the pool keeps making rooms. Keep the config file and the runtime state the same.

c) Image warmth. The pool makes rooms only on hotels where node-22's image is warm (broker/pool.go, poolNeedsLocked callers), and only the catalog prewarm marks an image warm (broker/prewarm.go, prewarmHotel; started only when `prewarm_catalog` covers the hotel). So:
- `"prewarm_catalog": true` must be on.
- To keep the first step to ONE hotel: `"prewarm_catalog_hotels": ["<hotel id>"]`. There is no per-hotel target (`per_hotel` is one number per key for every eligible hotel). Side effect: the other hotels stop the catalog prewarm, so their first cold create of each image pulls it.

### 2. Roll (restart) the broker

Spock's roll 2. After it, read `GET /v1/broker/ready-rooms` (operator key) with targets still 0: the journal state must be `complete`, and per hotel it shows `pool_creates`, `bound`, `bound_by_memory`, `free_slots` and `cold_keys`. Exactly the chosen hotel should be eligible with node-22 warm.

### 3. Targets (live, no restart)

```
PUT /v1/broker/ready-rooms
{"per_hotel": {"node-22": 2}, "refill_per_second": 4, "refill_during_claims": 1, "reserve_share": 0.25}
```

Written to `state_dir/ready-rooms.json` before it applies, so it survives restarts.

### 4. Check

- `GET /v1/broker/ready-rooms`: `ready` reaches 2 on the chosen hotel and 0 elsewhere.
- One compat create of the node-22 shape from the benchmark guest: 201, and the room is a claimed pool room (claims on the hotel go up by one, ready refills to 2).
- One create from another guest, and one `room-1x4` create from the benchmark guest: both cold, as today.
- The usage meter: the claimed room's run bills from the claim, with no pool time.

## Rollback (live, no restart)

1. `PATCH /v1/broker/guests/<benchmark guest>` `{"ready_rooms": false}`: new creates go cold at once. Rooms already claimed stay the customer's.
2. `PUT /v1/broker/ready-rooms` with `{"per_hotel": {"node-22": 0}, ...}`: the manager deletes every ready room it proved unclaimed; quarantined or unverified rooms wait out their 4 h lifetime.
3. Then, at the next planned restart, set the guest's config `ready_rooms` back to false. The `ready_rooms` block may stay. Do not use the status route's `mapped` to decide whether the block can go: it always reads 0.

## Known limits (accepted for this step, each with an owner)

- The ops drop alert counts pool rooms as customer load (broker/alerts.go `customerLoad`: pool rooms have the guest `cathedral-pool`). A hotel that drops while holding only pool rooms sends the customer-drop alert. Noise, not harm. Follow-up PR (one line, leave the pool guest out).
- Pool rooms block a lent hotel's reclaim and any re-seal that needs 0 rooms, for up to about 3 h 40 min. Before a reclaim or a re-seal window (AB#1115), set the targets to 0 first.
- A claimed room keeps `deny_all` for life: network changes and expose answer 409 `ready_room_network_fixed`.
- This step serves the benchmark guest only. Instant rooms for every customer need self-serve guests and the Polaris API path to reach the claim path; that is later work.
