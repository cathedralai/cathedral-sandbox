# Set-and-forget sealed reliability — activation + human boundary

Ship date: 2026-12-09. Code lands the closed loop; **prod flags stay off until canary gates pass**. Never auto-drain, cut dedicated slots, or delete rooms/snapshots/workspaces.

## What “set and forget” means

The platform protects running customer work and self-heals create/renew/capacity without daily Spock babysitting. Humans only:

- buy/grow disk / new hotels / Hippius lines
- decide dedicated/const capacity
- handle CRIT after safe auto-remediation already tried
- unblock cross-hotel snapshot restore until Fred K3 exists

## Phase 0 — Stop lying (ops)

1. Canary hotel: `ROOM_HEALTH_RESOURCES=1` → roll image → drain → zero → undrain (AB#1186). Then pool. Const/dedicated last.
2. API staging: `CATHEDRAL_ADMIN_AUTOPILOT_HISTORY=true` → desk samples fill.
3. API staging: `CATHEDRAL_HONEST_REFUSALS=true` → create refusals show reason.
4. Clear `nc-sealed-3` list hang (AB#1204): broker ctl now has `ResponseHeaderTimeout=5s` so a hung list cannot stall forever; ops still restart the hotel if it stays silent.

**Gate:** Autopilot desk shows real mem/disk on canary; history fills; refusals match broker truth.

## Phase 1 — Protection that cannot kill running rooms (broker config)

On canary, then sealed pool (const/dedicated last), reload:

```json
"autopilot_alarms": {},
"disk_tier_alerts": true
```

Per hotel (or defaults): `pool_stop_used_pct` ~80, optional `pool_release_used_pct` for **idle ready only**, `disk_admit_used_pct` as needed.

Keep renew keep-alive / redrive on (API default).

**Do not** enable desk `CATHEDRAL_ADMIN_AUTOPILOT_ACTIONS` / `PUBLIC_AUTOPILOT_ACTIONS` as the primary control yet.

**Gate:** 48h canary, zero customer-room kills; alerts only on floor/silent/disk; creates fail honest.

## Phase 2 — Closed-loop controller (code + config)

Broker block (off until present):

```json
"autopilot_remediate": {}
```

Safe action: resume fleet ready-room refill when the customer floor stays low and refill was stopped, and at least one open non-held hotel can take rooms. Held / reserved / pin_only / const / paused hotels are **page only**.

Per-hotel freeze: `PATCH /v1/broker/hotels/<id> {"autopilot_pause": true}` (also desk **Pause remediate** when actions on). Persists in `state_dir/autopilot-pause.json`. Journal: `autopilot-remediate.jsonl`.

**Gate:** synthetic disk/floor pressure recovers without human click; audit/OPS-ALERT shows `AUTO-REMEDIATE`; no dedicated plan disruption.

## Phase 3 — Error-budget paging + hotel keeper

API (off by default):

- `CATHEDRAL_SEALED_SLO_PAGES=true`
- optional: `CATHEDRAL_SEALED_SLO_MIN_CREATE_OK_RATIO`, `CATHEDRAL_SEALED_SLO_MIN_RENEW_OK_RATIO`, `CATHEDRAL_SEALED_SLO_MIN_SAMPLES`
- `CATHEDRAL_HOTEL_KEEPER=true` — checklist 1.2 / 1.6: >5 failed renews in 10 min; DB vs broker `rooms_in_use` drift after two agreeing passes (skips silent/empty). Alert only.

Read: `GET /api/admin/reads/sealed-slo`, `GET /api/admin/reads/hotel-keeper`.

Broker silence defaults (with `autopilot_alarms`): WARN at 120 s, CRIT page at 600 s (`silent_alert_seconds` / `silent_page_seconds`). Remediate never treats silent / never-listed hotels as open capacity.

Then enable desk dual action flags for **human override** only (`CATHEDRAL_ADMIN_AUTOPILOT_ACTIONS` + `PUBLIC_AUTOPILOT_ACTIONS=1`).

## Phase 4 — Permanent human boundary

| Always human | Never Autopilot |
|---|---|
| Buy/grow disk, hotels, Hippius | Delete rooms, snapshots, workspaces |
| Dedicated billing / plan end / slot policy | Auto-drain busy customer hotels |
| Cross-hotel restore until K3 | Lower slots on reserved/dedicated/const |
| CRIT after safe fixes failed | Fleet actions without canary first |

## Success metric (14 days sealed pool)

- Zero Spock manual refill/slot/drain except dedicated/const exceptions
- Customer rooms never deleted/stopped by Autopilot
- Create/renew budgets green, or pages fire after auto-remediation tried
- Desk is exception + dedicated monitor — not daily watch
