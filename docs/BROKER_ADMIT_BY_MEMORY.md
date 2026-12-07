# Broker: admit rooms by the hotel's free memory

Status: design for `mem_quota_admit` (broker/quota_mem.go). Off by default.

## Problem

The broker admits a create by free slots (`slots - rooms - creating - queued`).
A slot does not know the room's size. The hotel itself admits by its
`/v1/quota` (cathedral/sandbox_api.py `evaluate_quota`): a create is refused
with 429 `project_quota_exhausted` once `usage.memory_gib + memory_gib` would
pass `limits.memory_gib`. room-kit sizes that limit at slots x 4 GiB
(room-kit/size.py), so a hotel of 8 GiB rooms runs out of memory with half its
slots free. On 4 Dec 2026 chi-ur stood at 64 of 64 GiB with 8 slots free:
the broker kept sending creates, and the hotel refused each one.

## Where the count comes from

- The sync loop already reads `GET /v1/quota` on every pass (2 s). It now
  also keeps `limits.memory_gib` and `usage.memory_gib`, and the time the read
  was asked.
- `usage.memory_gib` is the sum of `resources.memory_gib` of every resident
  record on the hotel: running, creating, frozen and deleting. It counts rooms
  the broker does not track (leftovers of lost creates, rooms being deleted,
  ready rooms), so the broker needs no room sum of its own.
- What the read cannot see yet is held on the hotel by the broker:
  - creates queued or in flight there (held from pick to answer; a queue move
    takes the hold along, like the disk hold);
  - creates answered after the read was asked that may have a room (a 2xx,
    a 5xx or a lost answer; not a 4xx or a create never sent), dropped at
    the first read asked after the answer.
- `free_gib = limits.memory_gib - usage.memory_gib - held`. A create that the
  read and the hold both count is a short false refusal, never an over-admit.

## How a size maps to free rooms

- A room's memory is its create's `resources.memory_gib`; absent, 4 GiB (the
  hotel default). Sizes 1x2, 2x4, 4x8 and 8x16 are 2, 4, 8 and 16 GiB.
- Rooms of a size the hotel takes now:
  `min(free slots and the other rules as today, floor(free_gib / size))`.
- The placer weighs a hotel by that number for the create's own size, so an
  8 GiB create skips a hotel with 4 GiB left while a 2 GiB create still lands.
- `free_rooms` in the capacity reads and the guest hotel list is the 4 GiB
  count. Operator docs add `free_rooms_by_mem_gib` (`2`, `4`, `8`, `16`) and
  the quota numbers.
- vCPU is not counted: since AB#857 the hotel's vCPU quota is the CPU pool,
  so memory binds first.

## Staleness: fail per hotel, never globally

- A read is good for 15 s (`okWindow`) from when it was asked. A failed read
  keeps the last good one until then: every create since its ask is held, and
  deletes since are not credited, so an old read only under-admits.
- With the flag on and no good read (none yet, too old, or an answer without
  both memory fields), that hotel takes no room. It counts as `full` in the
  429 `no_free_rooms` reason (`quota_mem_full`). Other hotels keep placing.
- A down hotel is already out of placement; nothing changes there.
- A lost create (5xx or no answer) is held until the first read asked after
  its answer, and the hotel rests 10 s (`hotelFailBackoff`), so a start a
  few seconds late is in `usage` before the hotel is placed again. A start
  later than that can book one room past the quota; the hotel then refuses
  it (429) and the broker tries another hotel. Holding to the create
  deadline instead would hide that memory for up to 12 minutes.

## Interactions

- `max_slots`, `mem_full_pct`, the host guard, disk rules and miner caps stay
  as they are. Memory only lowers a count, never raises one.
- Reserved, lent and `pin_only` hotels: no special case. The rule applies
  inside whatever selection already allowed the hotel.
- Ready-room claims are not checked: a ready room is already in `usage`.
  Pool creates are checked at dispatch, as disk is.
- A workspace create counts as one 4 GiB room (the room that mounts it).

## Flag and rollout

- Per hotel: `"mem_quota_admit": true` in the config file (a reload sets or
  clears it, no restart) or an operator join. A miner enroller cannot set it.
  Absent: placement is exactly as today.
- The operator readback shows the quota numbers with the flag off too, so an
  operator compares before switching. Canary chi-ur, watch hotel 429
  `project_quota_exhausted` fall to 0 and no false `no_free_rooms`, then the
  rest of the sealed fleet.
- Out of scope: a guest whose quota overstates its real memory (overcommit
  above 1.0) can still run out of memory. This rule enforces the hotel's own
  quota; it guards memory only as well as that quota is sized.

## Second rule: the sum of room limits (mem_limit_reserve_gib)

The quota rule reads what the hotel sized. It does not stop a hotel taking rooms whose memory limits add up to more than the guest has. On 4 Dec 2026 nc-sealed-2 (128 GiB guest) took 35 rooms with 228 GiB of limits and the guest ran out of memory.

A hotel with `mem_limit_reserve_gib: N` (and `ram_gib`) takes a room only while `sum(limits of its rooms and in-flight creates) + new limit <= ram_gib - N`. Off when the field is absent. Fails closed after a start until the first room list answers. Stacks with `mem_quota_admit` (the smaller room count wins). Set by config file and reload; a miner enroller cannot set it. Source: broker/mem_limits.go.

## Which hotel among those that fit (placement_mem_strategy, AB#1185)

The two rules above refuse a room a hotel cannot hold. They do not choose between hotels that can all hold it: the weighted pick spreads rooms by free slots.

The broker-wide `placement_mem_strategy` chooses. The hotels that run the limit rule (`mem_limit_reserve_gib`) share one pick between them, as before, and that pick goes to:

- `"most_free"` (the default, also when absent; Toby, Core 22646, 7 Dec): the hotel whose memory left is the largest (emptiest first), so no one guest runs hot.
- `"best_fit"`: the hotel whose memory left after the room is the smallest. Small rooms fill the fuller guests, so big rooms (16 GiB and up) still find a guest.
- `"spread"`: the weighted spread, as before.

Only hotels with `mem_limit_reserve_gib` are ordered, so the default changes no placement until an operator sets that on a hotel.

Hotels without the limit rule keep the share they had; a hotel at or above 85% CPU is not a target and keeps its own weight. Ties share by their old weights. It runs after every other pick rule, so it only orders hotels that can already take the room. The operator capacity row shows `mem_limit_free_gib` (null with no limit rule), the number the strategy ranks by. A config reload changes it (`placement_mem_strategy_changed` in the answer). Source: broker/placement_bestfit.go.

Turn on: set `ram_gib` (the real guest RAM, not slots x 4 GiB; restart) and `mem_limit_reserve_gib` (the headroom, proposed 10% of guest RAM: 13 GiB on a 128 GiB guest; reload) per hotel, one hotel at a time; read `mem_limit_free_gib` and free rooms across the pool; most_free then applies by default; set `placement_mem_strategy` by reload only to choose another.
