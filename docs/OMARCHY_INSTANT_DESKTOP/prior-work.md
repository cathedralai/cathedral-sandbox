# Prior work: Omarchy desktop, under 1 s, every size, direct path (2 Dec 2026)

Goal (Fred, 2 Dec): sell every customer sandboxes in each defined size, each opening in under 1 s from click, with a full desktop, Omarchy as the base image, on the direct path only (CLI or SDK to the Go broker, no API in between).

Read-only sweep, 2 Dec 05:55Z to 06:20Z. No host, broker, hotel, API, Railway or DB call. No build, no test. Live settings NOT read (see "Live settings").

## Headline

- **Omarchy on our sealed rooms is a measured NO-GO (AB#758, Done, 18 Nov).** Hyprland 0.55.2 aborts at compositor init (`CBackend::create() failed!`, exit 134) in 3 of 3 fresh gVisor rooms on nc-sealed-3: no `/dev/dri`, no DRM, no udev. Decision that day: keep Omarchy out of the catalog; a GPU or VM route needs separate approval and proof.
- **The direct path's sizes are room-1x4, room-2x8 and room-4x16**, not 1x2/2x4/4x8. Self-serve keys reach only the 4 GiB one.
- **No desktop product exists on the direct path.** One direct desktop run exists (AB#956, 25 Nov, chi-ur, tester key, <= 4 GiB, n=1): running at 1.3 s, but first frame at 69.97 s because the viewer went through a quick tunnel; 2 of 4 earlier starts failed.

## Code read (fresh shallow clones in `src/`)

| Repo | Commit | Commit time |
|---|---|---|
| cathedralai/cathedral-sandbox | `fcff4c9f4d62e297bebc0940524df000e9e11ebf` | 2 Dec 05:49Z |
| bigailabs/polariscomputer | `f32a1c3c2f216ea35829a7d1f0f490926cd8a8c3` | 2 Dec 05:49Z |
| cathedralai/cathedral-desktop | `db83e8e7c934bdc5d1ef8380ee7a4dcb1f1c896e` | 1 Dec 18:59Z |
| cathedralai/cathedral-pool | `334dd8f67648b8a69f88c5ec915b9bd9b7df0bd9` | 29 Nov 15:47Z |
| cathedral-sandbox PR #898 head | `cc845905d8c39366b3860f93e50aff3931c978f0` | `broker/ready_rooms.go` only |

Paths: `B/` = cathedral-sandbox `broker/`, `H/` = cathedral-sandbox `cathedral/`, `PC/` = polariscomputer, `CD/` = cathedral-desktop, `CL/` = cathedral-pool `cli/`.

## Table

| Item | State | Evidence | Note |
|---|---|---|---|
| Direct size room-1x4 (1 vCPU, 4 GiB, 10 GiB disk) | BUILT, ON (code) | B/catalog.go:79-84 (`Live: true`, sealed ready, image `alpine:3.20`) | The only room size a self-serve key can create. Direct create measured 0.79 s for one (AB#525, 6 Nov) |
| Direct size room-2x8 (2 vCPU, 8 GiB) | BUILT, ON (code); refused for self-serve | B/catalog.go:85-90; 400 `memory_limit` above the guest cap (B/allowance.go:672-691) | AB#1088 (To Do, 30 Nov) records the refusal |
| Direct size room-4x16 (4 vCPU, 16 GiB) | BUILT, ON (code); refused for self-serve | B/catalog.go:91-96 | Same |
| sealed-1x2, -2x4, -4x8, -8x16 | NOT ON DIRECT (API names) | PC/polaris/services/cathedral_broker_sealed.py:142-148; prices AB#315 ($0.005 to $0.04/h, live 25 Nov). Direct create naming them: 404 `template_not_found` (B/catalog.go:259-262) | Direct also takes raw `image` + any `resources` (B/compat.go:500-503), bounded by the guest's `max_memory_gib` and hotel slots |
| Other direct templates | BUILT | 7 LFM/d1 at 2x4 and node-22 at 1x4, all digest pinned, sealed-only (B/catalog.go:97-148) | node-22 is the only digest-pinned general 4 GiB image, so the only room-like pool key today |
| Direct catalog for ctcli | PARTLY | Compat catalog lists `templates` only, no `sealed` sizes (B/compat.go:269-283). ctcli with a broker set and no `--template` raises "the catalog lists no sealed size" (CL/sandbox.py:945-951, 2411-2416). No agent templates on direct (AB#1094) | INFERRED from code, not run. `--template room-1x4` works by code |
| Self-serve caps | BUILT; ON per cards | 3600 s and 4 GiB at mint (PC/polaris/api/routers/cathedral_direct_keys.py:65-68, :266); per-guest DB row default 3600 / 4 (PC/polaris/db/models.py:6495-6496), operator-changeable (PC/polaris/cli/admin.py:266-301); broker enforces (B/allowance.go:377-380). AB#1088 | No tester list on mint (cathedral_direct_keys.py:170-190). AB#1089 (To Do): the CLI approval page stamps a budget and expiry on every login, so no current login can mint a direct key (card claim; site code not read) |
| Desktop image | BUILT, published copy stale | CD/Dockerfile:14 `debian:trixie-slim@sha256:a72b44...`; TigerVNC 1.15.0, noVNC 1.6.0, openbox, tint2, Chromium, cloudflared, KasmVNC opt-in; CMD `desktop-up --tunnel --foreground` (:38). X11 throughout | Last published 24 Nov at 3a7bbe71 (AB#1116). Hotel `start: image` allowlist holds 3 digests up to that build (H/start_commands.json). The 1 Dec P0 changes (#38 to #59) are not in a published or allowlisted image |
| Desktop on the direct path | MEASURED ONCE, NOT BUILT | AB#956 comment 25 Nov 14:15Z: run `ab956-direct-20261125T141339Z`, chi-ur, `start: image` with image aa77f919, tester key, memory <= 4 GiB, n=1: create 0.853 s, running 1.305 s, tunnel link 8.2 s, page 200 at 69.3 s, first frame 69.97 s (79 ms after WS open); "Earlier starts 2/4 failed, reliability remains open". Broker refuses `/desktop` routes on every hotel, 403 `desktop_disabled` (B/main.go:2297-2304; AB#121). `ctcli desktop` is a stub answering `desktop_unavailable` (CL/main.py:331, :1324-1336). No desktop template in B/catalog.go | A raw direct create of an allowlisted desktop digest with `start: image` works (AB#956), on chi-ur only. The 8 GiB try was refused `memory_limit` (AB#956, 14:01Z). The desktop fits 4 GiB: AB#956 proof ran at memory_gib <= 4; TEE box at 4 GiB (n=1 each) |
| Viewer with no tunnel (guest port WS) | BUILT, hotel half on chi-ur only | Broker route B/main.go:2354-2356, fail closed 501 unless hotel health advertises it (B/guest_port_ws.go:58-62). Hotel half #872, #874, #875, pinned by #878 (30 Nov). Only chi-ur built after it (hotel-batch-roll PLAN.md, build dates read 2 Dec 00:15Z) | (1) chi-ur is UR's dedicated hotel; a self-serve guest cannot reach a hotel reserved for another guest (B/self_serve.go:16-21): 0 hotels for self-serve. (2) Needs the guest bearer key plus `X-Guest-Target`; a browser cannot send them. Browser tickets exist only on the API path, off (`cathedral_port_stream_tickets_enabled`, PC/polaris/core/config.py:1005-1012, AB#1046). (3) New open hotel `chi-open-1` planned 30 Nov (`INBOX/port-ws-all-hotels-plan-20261130.md` section 7), not in the 2 Dec hotel list |
| Ready-room hand-out | PARTLY, OFF | Pool manager on main, targets 0 (B/pool_settings.go:1-28); no claim path (B/restart_guard.go:32; AB#1090). Claim stack, all OPEN drafts: #667 (6147920f, reviewer PASS 2 Dec 00:22Z), #897, #898, #899, #900; plus #902, #903, #904. AB#894 (Deferred): "Pool stays off in prod until that call" | Key = live, sealed-ready, digest-pinned catalog template (B/pool_settings.go:10-13; #898 B/ready_rooms.go:85-122). Pool rooms boot `sleep infinity`, `deny_all` (B/pool.go:1089-1095). **A claimed room keeps `deny_all` for life** (#898 B/ready_rooms.go:41-42, :332-343): an instant desktop's browser has no internet |
| Default image (direct) | NONE | Hotel needs exactly one of image, build or snapshot_id (H/sandbox_api.py:603); compat create with none answers 400 `invalid_source` (B/compat.go:513-514). `alpine:3.20` is only the room-* templates' image, by tag (B/catalog.go:83, 89, 95) | room-* cannot be pool keys (not digest pinned) |
| Pricing per size (direct) | BUILT; direct usage view unpriced | Memory only, per 4 GiB-hour (PC/polaris/services/cathedral_direct_meter.py:316-322); pool rate $0.01 per 4 GiB-h = $0.0025/GiB-h (PC/polaris/core/config.py:308-314) | Estimate from code: room-1x4 $0.01/h, 2x8 $0.02/h, 4x16 $0.04/h. vCPU unpriced: direct 1x4 has half the vCPU of API sealed-2x4 at the same price. AB#1095: direct usage shows `not_priced_here`. AB#1140: meter keeps charges for a failed create's seconds. Dedicated VM 1.6x: on no card and not in code (`vm_term_prices_json` empty by default, config.py:1671); memory note only |
| Go-live gates | PARTLY | Direct flags all default off in code (PC/polaris/core/config.py:397-447); ON per AB#871 and AB#894 (22 to 24 Nov) | Open: claim merge + switch-on (Toby); hotel roll for port WS and start allowlist (Toby; AB#1115: Toby 29 Nov "no kit rebuild, drain nothing", vs Fred's 2 Dec batch-roll plan); image build (Fred); self-serve memory cap; claimed-room egress; AB#1089 login; AB#937 homepage Desktop "Coming soon" until computer-use receipts are published; AB#709 Deferred, "blocked on Fred" since 30 Nov |
| computerd | NOT BUILT (spec only) | No code, branch or PR in any repo; only mention CD/desktop/settle-rules.json:2. AB#1131 Doing: spec r6 PASS 1 Dec, phase A may start | In-guest daemon for computer-use agent steps (input, settle, screenshot over one X connection, `jezek/xgb`). Not a desktop, not a viewer, no direct-path part. X11 only: would not drive a Wayland/Hyprland desktop |
| Omarchy / Arch / Hyprland | MEASURED NO-GO (sealed rooms); REFERENCE ONLY | AB#758 Done 18 Nov (comments 15:58Z and 16:01Z): 3/3 rooms abort at `CBackend::create()`. cathedral-sandbox `docs/OMARCHY_HYPRLAND_TEMPLATE_FEASIBILITY.md` (#585), `images/hyprland-trial/` (#586; Debian trixie + Hyprland 0.55.2 + WayVNC; `ghcr.io/cathedralai/hyprland-trial@sha256:41ebe94d...`, run 44321191546). CD/README.md:26-27. PC #1878 (AB#760): `machine_families` empty, Omarchy not enabled | No Arch image anywhere. Trial evidence path on the card is `/root/Documents/INBOX/omarchy-trial-20261118/RESULT.md` (not on this Mac). Room ready 28.3 s cold, 4.2 and 3.9 s warm (2 vCPU / 4 GiB, n=3) |
| Snapshot or restore for fast start | MEASURED NOT BUILT (memory); BUILT (disk, API only) | gVisor checkpoint spike AB#672 (To Do), `docs/ROOM_MEMORY_CHECKPOINT_SPIKE.md`, dev machine, 13 Nov: idle 4 GiB room restore 0.06 s, running 0.63 s; 3.5 GiB filled 0.26 to 0.45 s, running 0.9 to 1.5 s. Never measured on a sealed machine | Disk snapshot (docker commit) and create from `snapshot_id` exist (H/sandbox_guest.py:3752, H/sandbox_api.py:603), but the direct compat path drops `snapshot_id` (AB#1092). Fork p50 2.13 s, API, sealed-1x2, n=8 (AB#604) |
| Measured desktop boot or click to pixels | MEASURED; one direct run | Below | Direct: AB#956 only (n=1, tunnel-bound). No 1x2, 2x4 or 8x16 desktop measured. No Hyprland frame ever reached |

## Measurements (all measured; where, size, n)

| What | Number | Where, size, n | Source |
|---|---|---|---|
| Desktop template, click to room running | 3.7 s | API, chi-ur, 4x8, n=1, 1 Dec 18:52Z | `fast-desktop-20261201/baseline-20261201/results/desktop-template-1852Z/times.txt` |
| Desktop link written | about 5.6 s | same room | `fast-desktop-20261201/desktop-1s-all-sizes-steps.md` |
| Fresh browser to first pixels | 1.5 s median (1.3 to 2.4) | chi-ur tunnel, n=5 | `.../desktop-template-1852Z/open-cold.json` |
| Click to pixels | about 7 s | same room, n=1 | steps file |
| Viewer open through a fra12 tunnel | 3.0 s cold, 1.6 s cached | n=8 each, 1 Dec | handoff `2026-12-01-fast-sealed-desktop-p0.md` |
| Direct desktop (only direct run) | create 0.853 s, running 1.305 s, first frame 69.97 s after create (79 ms after WS open, quick tunnel); 36.6 fps; input median 30.7 ms (p90 32.5) | DIRECT, chi-ur, tester key, <= 4 GiB, n=1, 25 Nov; 2 of 4 earlier starts failed | AB#956 |
| Keypress to pixel | 186 to 195 ms Frankfurt, 70 ms Chicago | AB#802 | AB#802 |
| Pilot Desktop create | 3.8 s | API, chi-ur, n=1, 1 Dec 05:44Z | PC PR #2421 body |
| Desktop start (desktop-up) | warm 14 to 17 s (median 16, n=7); 15 s (n=5, 21 Nov); cold 48 to 81 s; 67 s cold from pull | 4x8 | ops/roll/PREFETCH_DESKTOP.md:65-66; AB#670 |
| Same, first start after prefetch | 12.0 s | n=1, 13 Nov | PREFETCH_DESKTOP.md:66 |
| `start: image` Desktop | 71.7 s | nc-sealed-4, n=1 | AB#709 |
| TEE box desktop (separate SNP VM) | boot 11,019 ms; desktop ready at 5.58 s uptime | Frankfurt, 2 vCPU / 4 GiB, n=1, 1 Dec 16:13Z | `fast-desktop-20261201/chip-20261201/result.json`; AB#1129 |
| Agent sealed exec (ctcli `--sealed`, API) | `true` median 3.56 s (n=10); screenshot 4.03 s (n=10); step 4.58 s (n=30) | desktop room, 1 Dec | `baseline-20261201/results/exec-bench/exec_bench.json` |
| ctcli create (API) | 3.7, 3.7, 3.5 s | n=3, 1 Dec | AB#1111 / AB#1112 |
| Direct room-1x4 create | 0.79 s for one; 10 at once 0.69 / 0.81 / 0.83 s | 6 Nov | AB#525 |
| Direct, 100 at once | p50 7.34 s, p95 9.40 s | n=3 runs, 23 Nov | AB#894 |
| Faked pool hand-out, direct | 234 ms | 11 Nov | AB#535 |
| API pool claim | 1.85 and 2.46 s (n=2, 21 Nov); 4.2 to 4.4 s client, 2.4 to 2.9 s server (n=3, 1 Dec) | sealed-1x2 | AB#535; handoff |
| Hyprland room ready (trial) | 28.3 s cold; 4.2 and 3.9 s warm | nc-sealed-3, 2 vCPU / 4 GiB, n=3 | AB#758 |

## Beliefs

- **B1 wrong.**
  - Direct catalog sizes are room-1x4, room-2x8 and room-4x16 (B/catalog.go:79-96), 1 vCPU per 4 GiB. Defined in code; no card decides a direct size list.
  - 1x2, 2x4, 4x8 and 8x16 are the API's sealed sizes (2 vCPU per 4 GiB) and 404 on direct. B1 also dropped 8x16.
  - Direct also takes any raw `resources` with an image, so "defined sizes" on direct are three templates plus anything under the guest's memory cap.
- **B2 confirmed** (code and AB#1088). Corrections:
  - The cap is a per-guest row; an operator can raise one guest without code. Live values UNVERIFIED.
  - "Below the desktop's size" is the API template's choice (4x8). The desktop ran at <= 4 GiB (AB#956 on direct, TEE box), so the cap blocks the API template, not the desktop. It did refuse the 8 GiB direct try (AB#956).
- **B3 confirmed.** B/main.go:2297-2304 at fcff4c9; AB#121.
- **B4 confirmed in code; useless to self-serve today.**
  - No egress, no tunnel (B/guest_port_ws.go:1-5).
  - Only chi-ur has the hotel half (by build date, not a health read), and chi-ur is reserved for UR: 0 hotels for self-serve.
  - A browser cannot open it on the direct path (bearer key and `X-Guest-Target`; the browser ticket is API-only and off).
- **B5 half wrong.**
  - No direct default image. A create must name an image, build, snapshot or template. `alpine:3.20` is only the room-* templates' image.
  - Pool key rule confirmed on main and #898. Open stack: #667, #897 to #900, plus #902 to #904, all drafts.
- **B6 partly stale.**
  - Image and stack confirmed. Published copy is the 24 Nov build (AB#1116).
  - Fixed at sealed-4x8 confirmed (PC cathedral_agent_templates.py:263-274, `template_size` fixed :74).
  - Pilot list: Toby asked 1 Dec 05:45Z to "open the small hotel to everyone"; the try hit `disk_sold_out`; #2421 merged 06:02Z; the setting change was to follow. Live list UNVERIFIED.
  - "Reached only through the API template" is wrong: AB#956 ran a desktop on the direct path with `start: image` on chi-ur (25 Nov, n=1).
  - Legacy mode (exec `desktop-up` in a plain room) is not tied to chi-ur unless `CATHEDRAL_DESKTOP_LEGACY_ADMISSION_BLOCKED` is on (PC config.py:987-988).
  - AB#1116 says "the catalog has no desktop template at any size". That is the size catalog; the API's agent template `desktop` exists at 4x8 in code.
- **B7 incomplete.** Also needed:
  - a digest-pinned desktop template per size on the broker;
  - the start allowlist and port WS hotel half on hotels self-serve can reach (hotel roll; AB#1115 freeze);
  - viewer auth a browser can use on direct, or a ctcli proxy;
  - the memory cap raised for 8 and 16 GiB;
  - claim stack merged and switched on;
  - an egress answer for claimed rooms;
  - AB#1089 (no login can mint), AB#1095 (unpriced view), AB#1140 (meter bug), AB#937 (receipts before Desktop leaves "Coming soon");
  - the 1.6x dedicated rate is on no card and not in code.
  - "No API in between" holds for requests only: keys are minted and usage billed by polariscomputer.
- **B8 wrong.** AB#758 (Done, NO-GO measured 18 Nov), #585, #586, the published trial image, CD/README.md:26-27, AB#573, AB#760 / PC #1878, cathedral-site #669/#677/#683 (Omarchy as design reference).
- **B9 resolved.** computerd is spec only (AB#1131 Doing; r6 PASS 1 Dec). Nothing merged, no branch. It speeds the computer-use agent's in-guest steps; it gives no desktop, no viewer and nothing on the direct path. It is X11 only. Merged in that lane: cathedral-desktop #38 to #59 (1 Dec).

## What we missed

- **Omarchy was already tried and failed** on sealed rooms (AB#758). Reaching it needs a DRM render node, which means a GPU or VM route with its own trust review. The desktop, `step`, `settle` and computerd are all X11, so a Wayland desktop would also break the agent tooling.
- **A desktop already ran on the direct path** (AB#956, 25 Nov): room running in 1.3 s, then 68 s lost to the quick tunnel before the first frame. The room side is near the goal; the viewer path is the gap.
- **The VM lane is the named fallback.** The broker has customer VMs and a premade VM pool with claim (B/vms.go:1 "Operator key only; off by default"; #880 to #891, 1 Dec). VMs are reached through the API, testers only (AB#1033), so not direct.
- **The TEE box is a second desktop path**: a whole SNP VM with a TigerVNC desktop and an attested sealed-stream viewer, no tunnel. Desktop ready at 5.58 s uptime, boot 11.0 s (n=1). Not on the broker.
- **Instant rooms have no internet for life** (`deny_all` after claim): the desktop's browser cannot browse.
- **Direct sizes give half the vCPU per GiB** of the API sizes at the same memory price.
- **ctcli on the broker** has no default size, no desktop verb and no mint verb.
- **Every image change rides a hotel roll** (digest allowlist), and Toby froze kit rebuilds on 29 Nov (AB#1115).
- **gVisor restore** was measured under 1 s to running for an idle 4 GiB room (dev machine); never on a sealed host.
- **Preview URL with TLS in the guest** (AB#421 to #423): in-guest ACME and broker DNS-01 exist; the hotel's `/expose` answers 501 (H/sandbox_guest.py:4064-4070).

## Live settings (search 2): all UNVERIFIED, ask Spock

Broker `/etc/thin-broker/config.json` and state_dir:
- B1: live `GET /v1/sandboxes/catalog` and the running `catalog.digest`.
- B2: per self-serve guest `GET /v1/broker/guests/<id>/allowance` (`max_memory_gib`, `max_ttl_seconds`); `self_serve.policy` hotels, `max_rooms_ceiling`.
- B4: each hotel's `/room/health` `guest_port_ws`; chi-ur `reserved_for`; whether chi-ur is in `self_serve.policy`; whether `chi-open-1` exists.
- B5: `ready_rooms` (guest, keys); `state_dir/ready-rooms.json` `per_hotel`; `prewarm_catalog`.
- VM lane: `vm_pool`, `vm_pool_claims`.

API (Railway production) and DB:
- B2, B7: `CATHEDRAL_DIRECT_SELF_SERVE_ENABLED`, `CATHEDRAL_DIRECT_METER_ENABLED`, `CATHEDRAL_DIRECT_ALLOWANCE_PUSH_ENABLED`, `_STOP_ENABLED`, `_REFUSAL_ENABLED`; `cathedral_direct_guests.max_memory_gib`, `max_ttl_seconds`, `rate_usd_per_4gib_hour`.
- Pricing: `CATHEDRAL_BROKER_CUSTOMER_SEALED_RATE_USD`, `VM_TERM_PRICES_JSON`.
- B6: `CATHEDRAL_DESKTOP_IMAGE`, `CATHEDRAL_DESKTOP_IMAGE_START_ENABLED`, `_PIN`, `_HOTELS`, `_ACCOUNTS` (empty = fleet), `_DISK_GIB`, `CATHEDRAL_DESKTOP_LEGACY_ADMISSION_BLOCKED`.
- Viewer (API path only): `CATHEDRAL_SEALED_PORT_WS_ENABLED`, `CATHEDRAL_PORT_STREAM_TICKETS_ENABLED`.

Hotels: which kit carries which `start_commands.json`.

## Board cards read (by a read-only helper; 758, 1116 and their comments re-read by the lead)

| Card | State | Date | What matters |
|---|---|---|---|
| 758 Omarchy/Hyprland template | Done (NO-GO) | 18 Nov | Measured abort in 3/3 rooms; "keep Omarchy out of the customer catalog; a GPU/VM route would need separate approval". Trial host approved by Toby |
| 573 Sealed desktop | Done | 18 Nov | "Try Omarchy is a Mac-only app and cannot run in a gVisor room" |
| 760 Machine families | Doing | 17 Nov | Omarchy family reserved, not enabled |
| 1116 Desktop for every account | To Do | 1 Dec | Done line (Fred): "any account, any sealed size, gets a desktop that is already installed, measured" |
| 1125 Fast desktop plan | Doing | 1 Dec | No WebRTC on the sealed path; image builds and TEE rebuilds need Toby's go |
| 1131 computerd | Doing | 1 Dec | Spec r6 PASS; phase A may start; not built |
| 1126 to 1129 | Done | 1 Dec | JPEG shots, picom off, settle; TEE box chip-confirmed |
| 1130 Baseline real path | To Do | 1 Dec | Started with an own-account key; no result on the card |
| 670, 709, 956, 802 | Done / Deferred | 18 to 30 Nov | Start times above; AB#709 blocked on Fred |
| 699, 937 | Done | 11 to 23 Nov | API desktop at 4x8, max_count 1; homepage "Coming soon", unpriced |
| 121 | Done | 18 Nov | Broker `/desktop` 403 live |
| 1046 Private desktop stream | To Do | 1 Dec | Stream tickets deployed (polariscomputer #2436 merge d906e97c), off |
| 425, 426, 669 | To Do | 24 to 30 Nov | Broker and front stream passthrough not built; off-Cloudflare streaming not scheduled |
| 535, 894, 1090, 525 | Done / Deferred / To Do | 6 Nov to 2 Dec | Pool and claim numbers above; broker pool off "until that call" |
| 1088, 1089, 1092 to 1095 | To Do | 30 Nov | Direct caps, login block, dropped `snapshot_id`, no agent templates, unpriced usage |
| 307, 315, 771, 831 | Done | 3 to 25 Nov | room-1x4 naming; API size prices; disk 10/20/50 GiB |
| 871, 948, 1140 | Done / To Do | 23 Nov to 2 Dec | Direct meter live; meter bug |
| 672, 604, 1097 | To Do / Done | 13 to 30 Nov | Memory restore unmeasured on sealed; fork 2.13 s via API |
| 1115, 580 | To Do | 24 Nov to 1 Dec | No kit rebuild (Toby 29 Nov); image import flag off |
| 1033, 1103, 1003, 1041 | Doing / To Do | 30 Nov to 1 Dec | VMs testers only; VM prices Fred's call |

Not read: 1091, 1096, 1137, 119, 757; 709 and 573 only in part.

## Searches run

1. Code: four fresh clones (commits above) plus #898's `ready_rooms.go`. Synonyms: desktop, vnc, novnc, wayvnc, x11, xvfb, wayland, hyprland, omarchy, arch, pacman, kasm, selkies, display, screen, computer-use, computerd, viewer, ports/ws, guest_port, size, sealed-NxM, room-NxM, catalog, template, pinned, ready, pool, warm, prewarm, standby, snapshot, restore, fork, checkpoint, criu, expose, preview. Siblings: VM lane, TEE box, API pool.
2. Live settings: not read, by instruction (list above).
3. Board: title search, all states, on the same words plus instant, self-serve, direct, price, go-live; description search for omarchy, hyprland, wayland, arch linux, desktop, 1.6x, 0.004, computerd, go-live. Hits: hyprland 1, omarchy 1 (titles); omarchy 5, hyprland 2, wayland 2 (descriptions); "1.6x" 0, "0.004" 0.
4. PRs: every PR title in the four repos (806, 1991, 59, 169) grepped; `gh pr list --search` per word per repo; `gh search prs` across cathedralai and bigailabs for omarchy, hyprland, wayland, arch linux, selkies, criu, wayvnc, computerd. Today's merges (to 06:00Z): cathedral-sandbox #905 to #907, #896 (after the clone), polariscomputer #2442; none touches desktop, sizes, pool or port WS.
5. Local notes (leads): `fast-desktop-20261201/` (steps, specs, prior-work 1 Dec, computerd r6, Toby note, baseline results, chip result), `handoffs/2026-12-01-fast-sealed-desktop-p0.md`, `hotel-batch-roll-20261202/PLAN.md`, `port-ws-all-hotels-plan-20261130.md`, memory notes.
