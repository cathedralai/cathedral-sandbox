# Decisions — auto slots (Doc 3) + key handover (Doc 4)

Date: 2026-12-09. Chosen so build can move without waiting on a second meeting;
Fred/Toby can still veto before canary.

## Doc 3 — Automatic room limits (Q0)

**Choice: (a) limit factor = 2× usable RAM, plus the live real-memory stop.**

Locked default: `auto_slots.limit_factor = 2`.

| Option | Why not / why |
| --- | --- |
| (a) factor on limits + real-mem stop | Chosen. Matches Spock’s note: strict 1× would cut nc-sealed-3 ~in half of what it holds at ~9% real use. Shadow first, then enforce. |
| (b) real use + growth reserve | No per-room real-use reading on the broker today. |
| (c) strict 1× + buy RAM | Correct eventually, wrong for this week’s capacity. |

Other Doc 3 knobs locked with the plan defaults:

- Divisors: 2 GiB RAM / slot, 10 GiB disk / slot under the create line  
- Reserve: max(8 GiB, 6% of reported RAM)  
- Kernel-held: `kernel_held_free_bytes`, else `cma_total_bytes`  
- Modes: `off` (default) → `shadow` on nc-sealed-3 → `enforce` after 24h quiet  

Code: `broker/auto_slots.go`, `broker/settings_store.go` (GET + durable PATCH), factor applied in `mem_limits.go`.

Durable store: with `settings_store: true`, `PATCH /v1/broker/settings` writes
`state_dir/settings.json` rows (`value`, `source=patch`, `who`, `when`) for
`auto_slots.mode` / `limit_factor` and `mem_limit_reserve_gib`, and reapplies them
after a broker restart. Drains/lends/reservations keep their own files.

## Doc 4 — Key handover so files survive a hotel update

**Choice: Option A — old guest seals the disk key to the new guest on the same chip.**

| Fred question | Answer |
| --- | --- |
| 1. Option A: yes or no? | **Yes.** Key never exists outside a sealed guest; reuses attested seal pattern. |
| 2. May the hotel-list signing key also approve a successor build? | **Yes for v1** (same trust as a release already). A second custody-only key can be added later without changing the protocol. |
| 3. First update to the handover build carries no files? | **Accepted.** Documented; first roll that brings handover has nothing to hand. |
| 4. Dead machine still loses its workspace disk? | **Accepted.** Same as today; cross-machine restore is Hippius/K3, not this path. |
| 5. May build start now, switched off? | **Yes.** `SEALED_DATA_HANDOVER` default off; no hotel change until a second go. |

Rejected: Option B (wrapping key outside the guest) — breaks confidentiality promise.

One story (not two PRs): `room-kit/sealed/data_handover.py` (verify + seal helpers) +
`cathedral/data_successor.py` (route agent) + `room-kit/sealed/data_handover_mailbox.py`
(host mailbox offer/wrap). Off → `501 handover_off`. On → M1 verifies approval +
offer and returns a sealed LUKS-key envelope (protocol steps 3–4). Still behind the
switch for canary: short rekey guest launch (steps 1–2) and M2 `luksAddKey` + soak
remove M1 slot (steps 5–6).
