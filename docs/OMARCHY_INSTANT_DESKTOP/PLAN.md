# Plan r4.1: a desktop in every size (Sway first, Omarchy in the background), under 1 s, every customer (3 Dec 2026)

**Rule, from Fred (2 Dec), verbatim:** "sell to every single customer sandboxes of 3 different sizes, or whatever size we have defined now, that open in under a second, that run on omarchy with full desktop use ... omarchy should be our base image". Done "in concert with spock and toby for reviews". "research rea dand plan first".

**Sources (read 2 Dec):**
- `prior-work.md`: code at cathedral-sandbox fcff4c9f, polariscomputer f32a1c3c, cathedral-desktop db83e8e7 and cathedral-pool 334dd8f6, plus the board and PRs.
- `outside-research.md`: links.
- `../fast-desktop-20261201/spec-one-room-image-r2.md`: Omarchy research.
- r4 (3 Dec): cathedral-sandbox main 1b3f2c03, `REVIEW-self-r3.1.md`, the M1 runs in `fast-desktop-20261201/roll2/`.

Tags: [V] verified with file:line or a card; [M] measured; [E] estimate; [U] unverified; [D] decision needed, and from whom.

## 1. Verdict on the desktop

**Fred, 2 Dec, verbatim:** "we should focus her first and keep omarchy in background" (on the Sway result below). Sway is the lead option. Omarchy (Hyprland) continues as a background check.

- **Correction (2 Dec):** Omarchy does not need a GPU. Hyprland needs a display device (a DRM node), and gVisor has no DRM support, so it still cannot run in a gVisor room. Full report: `omarchy-no-gpu-check.md`; evidence: `omarchy-no-gpu-evidence/` [M, n=1 each, a colima ARM64 VM on the Mac, not our x86 hotels; Arch amd64 runs were Rosetta-emulated, so their CPU numbers are inflated]:
  - No DRM node, Hyprland 0.55.2 and 0.57.2, runc and runsc: `Cannot open backend: no allocator available`, then `CBackend::create() failed!`, exit 134. That is the AB#758 crash. Hyprland's headless backend does not remove the need for the node.
  - A vkms node (a software display device from a stock kernel module) under runc: Hyprland with Omarchy's own config draws on llvmpipe, VNC frame, keyboard and pointer pass. Native ARM64: idle 0.1% CPU, about 194 MB for Hyprland, about 330 MB with Xwayland and wayvnc; moving a window 139% CPU default, 79% with Omarchy's CPU-rendering settings.
  - The same node passed into runsc: visible, but opening it fails with ENXIO.
  - The only gVisor route found: a Hyprland fork from the Android ports, nested in another compositor, about 4,400 lines of patches pinned to 0.56.1. Not built.
  - Sway 1.10.1, headless backend, pixman software renderer, under runsc, with no devices: works (option S below).
- **Four ways forward:**

| Option | What | Status | Cost |
|---|---|---|---|
| **S (lead)** | Sway (wlroots headless backend, pixman renderer) plus wayvnc, styled with Omarchy's look and keys where they port | Works under gVisor with no device [M, n=1, ARM64 test VM]: socket 0.52 s, first VNC frame 1.25 s cold; keyboard and pointer over VNC pass; reconnect pass. Idle: sway 47 MB, wayvnc 202 MB RSS, foot 21 MB, 0% CPU. Window drag: sway 6.7% + wayvnc 6.9% CPU, 24 fps to the client | Not Hyprland: no Hyprland animations or blur. Untested on x86, in a sealed room, with Chromium, at n of at least 5. |
| O (background) | Arch with Omarchy's packages and configs, plus Hyprland. Needs a DRM node in the room | Blocked under gVisor: no DRM support, a passed-in node fails with ENXIO [M]. Works in a VM with vkms [M, runc stand-in; Omarchy's own CI boots it in a no-GPU VM] | Only on the VM lane (V), or by carrying the 4,400-line Android fork. Moving a window costs about 6x Sway's CPU (79% vs 13.6%) [M, n=1 each, different runs]. Arch blocks system-wide pip. A multi-GB image. |
| V | Omarchy as it ships, in a sealed VM with a virtual GPU | The VM lane and a pre-made VM pool exist, but only on the operator key and the API path [V prior-work] | Not the direct path today. Needs the separate approval from AB#758. Under 1 s needs a pre-booted VM per size: today's pool is 1 VM at 2x4, and a VM create took 44.8 s on 2 Dec [M, Spock]. |
| F | Today's proven desktop (Debian, X11, TigerVNC, Chromium), restyled to look like Omarchy | Works in rooms. On the direct path: room up in 1.3 s, first frame 70 s, because of the quick tunnel (AB#956, chi-ur) [M, n=1] | Not Omarchy underneath. computerd and the desktop helpers stay X11 and keep working. |

- **Recommendation (r3, per Fred):** measure S first (M-S, section 4).
  - If Sway runs in a sealed room on x86 with Chromium usable: build S.
  - S cold does not meet "under 1 s" on its own: first frame 1.25 s [M, n=1, ARM64]. Under 1 s depends on the desktop already running in a pre-booted pool room (step 5, NOT BUILT), so the click only connects the viewer.
  - O stays a background check. F is the fallback if S fails in a sealed room. V is a later premium tier.
  - **[D Fred] after M-S.**
- The Android builds are ARM64 proot ports: lighter to download, not to run. They don't apply to our x86 hotels [V spec r2 links].

## 2. What is built (summary; full table in prior-work.md; r4 rows re-read 3 Dec on main 1b3f2c03)

| Item | State | Evidence |
|---|---|---|
| Direct sizes | BUILT ON | Exactly `room-1x4`, `room-2x8` and `room-4x16`, `alpine:3.20` by tag (`broker/catalog.go:79-96`) [V]. There is no 8x16. The API's 1x2/2x4/4x8 names 404 on the direct path. |
| Self-serve cap | BUILT ON | 4 GiB, 3600 s (`cathedral_direct_keys.py:67-68`, AB#1088) [V]. Only `room-1x4` can be created self-serve. It is a per-account row, so no code change [U live]. |
| Instant hand-out (ready rooms) | BUILT ON | Claim stack merged (#667, #897 to #900, #902; then #938, #941). Switched on in broker roll 2 on 2 Dec for guest fred-agents-sealed, template node-22, pool target 2 [V]. Measured on nc-sealed-2 and nc-sealed-3: n=23 one at a time, p50 0.496 s, 23 of 23 under 1 s; n=25 at once, p50 0.490 s, max 0.503 s, 25 of 25 under 1 s; cold control n=10, p50 1.209 s [M, AB#894 comment 33027101]. |
| Who can claim | PARTLY | Three gates, all needed: the guest's ready_rooms flag (`claim_record.go:158`), a body that exactly matches a pool key (`ready_rooms.go:87-124`), and a compat caller. Only compat callers: `readyKeyOf` has one caller (`broker/compat.go:706`), and compat means the agent prefixes `cathedral-harbor/`, `ctcli/` and `computesdk-cathedral/` (`compat.go:40`) [V]. A native `/v1` create always goes cold. The console's user agent is unverified [U]. |
| Pool keys for the sizes we sell | NOT POSSIBLE TODAY | A pool key must be a live, sealed-ready template pinned by digest (`pool_settings.go:173`); room-1x4, 2x8 and 4x16 are `alpine:3.20` by tag (`catalog.go:79-96`) [V]. So no size we sell can be a pool key. A new template changes catalog.digest, which needs a broker swap. |
| Ready-room network | BUILT ON | `deny_all` for life [V]: egress creates go cold (`ready_rooms.go:99-111`), and claimed rooms refuse network and expose changes with 409 (`ready_rooms.go:347-358`). A desktop browser can't browse, and agents can't reach their model APIs. |
| Desktop at boot in a pool room | NOT BUILT | The hotel takes only 5 fields for a pool create (`room_receipts.py:4013`). The start command must be on the per-digest `start_commands.json` [V spec r2]. Both need a hotel PR and a roll. |
| Desktop routes on the direct path | BUILT OFF | 403 `desktop_disabled` (`broker/main.go:2297-2304`). `ctcli desktop` is a stub [V]. |
| Viewer with no tunnel | PARTLY | Port WebSocket merged (#872 to #878). The hotel half is only on chi-ur, which is reserved for UR [V]. Browsers can't send the key, and browser tickets exist only on the API path, switched off [V]. |
| Desktop image | BUILT | cathedral-desktop, published 24 Nov. The 1 Dec fixes are in no published image [V]. |
| computerd | SPEC ONLY | AB#1131 (spec passed 1 Dec). X11 only. Gives no desktop [V]. |
| Selling | PARTLY | Direct billing on (AB#871). No CLI login can mint a direct key (AB#1089) [U site code]. Direct usage shows as unpriced (AB#1095) [V]. The 1.6x dedicated price is not in code [V]. |
| Hotel rolls | OPEN | The 29 Nov kit freeze (Toby's comment on AB#1115) was lifted by Fred on 3 Dec (Core 20815). |

**Best method (outside research):**
- **Speed:** nothing beats a pre-booted pool inside SNP.
  - Nested microVMs are out ("KVM doesn't support nested virtualization within an SEV VM").
  - SNP VM cloning is out.
  - CRIU restore of a desktop takes hundreds of ms at best [V outside-research].
  - tryomarchy.dev (Omarchy at Cloudflare's edge) uses the same shape: a regional pool of 300 containers, ready about 0.5 s after the click by its own code comment. Whether its machines are pre-started is unverified (the source is closed) [U].
- **Viewer:** wayvnc (Wayland) or TigerVNC (X11) with a WebSocket, plus the noVNC client from our front end. That gives one WebSocket, no GPU and no UDP, with the full screen on connect [V links].
  - The alternative tryomarchy.dev uses: H.264 encoded in the room, sent over a WebSocket, decoded in the browser with WebCodecs. Less bandwidth, smoother. Not measured by us [U].

## 3. Work in order

**Gate:** Fred, 3 Dec, "review yourself, progress both items". My review (`REVIEW-self-r3.1.md`, PASS-WITH-FIXES, F1 to F8 folded here) replaces the Reviewbot wait. Spock and Toby see r4. Phase 2 starts with specs and the bench only: no production change, no image build.

**Direction, 3 Dec 05:13Z (Toby, Core 20846, about this mission):** "build on top of the existing as simple as that". So the desktop in the ready rooms is the EXISTING cathedral-desktop image (the API's live desktop, 20f01a75, now on chi-ur and nc-sealed-4). The only image change is a CMD-only `pool` variant, `desktop-up --foreground --vnc-auth none`: same layers; the live image is untouched. It is needed because pool starts run the image's own CMD (exact digest plus argv allowlist, ab709 spec), and the live CMD opens a public tunnel and asks for a VNC password. Steps 3 and 4 (the Sway/Omarchy bench and Fred's S pick) become optional background. Step 6 becomes "publish the pool variant" (Toby's or Fred's yes). Instant comes from 2a, 2b and 2c as built (#943 to #947, cathedral-pool #180).

| # | Step | Owner | Gate |
|---|---|---|---|
| 1 | Done: claim stack merged, ready rooms on (broker roll 2, 2 Dec), M1 measured (25 of 25 under 1 s at 25 at once). #903 and #904 stay unbuilt (M1: the claim marker is on tmpfs; the first-command delta is not claim-specific) | me, Toby | done |
| 2 | **Now, in parallel (the critical path; the same for S and F):** | | |
| 2a | Spec: a pool room boots the desktop (a start command on the hotel pool create, the per-digest allowlist, a pool key per size) and the network after claim (the browser and agents need egress). Egress after claim reverses two code rules (egress creates go cold; claimed rooms 409 network changes): the spec says what the claim receipt proves once egress opens | me, Spock review | 2 to 3 review rounds |
| 2b | Spec: the browser viewer on the direct path (a short-lived viewer ticket on the broker, VNC over the port WebSocket; noVNC first, H.264 plus WebCodecs compared). ctcli local proxy first | me, Spock review | review |
| 2c | Spec: every customer can claim, all three gates: native `/v1` creates claim like compat ones, or the console goes through a path that claims (F1); the ready_rooms flag for every guest that buys; and digest-pinned size templates so the sold sizes can be pool keys | me, Spock review | review |
| 2d | **Spec: the console and API order desktops.** Switching room-* alone reaches almost no customer: in 7 days room-2x8 and 4x16 had 0 creates and room-1x4 at most 1 (ours). The console and API send image bodies, never a template (`cathedral_broker_sealed.py:1503-1566`, `cathedral_rooms.py:296-315`; chi-ur receipts agree) [M, Spock Appendix C, 3 Dec]. So the console moves to the direct path (decided) and orders room-* (or the pinned desktop image) in a body that matches a pool key, and claims. Without this step no API or console customer gets the desktop | me, Spock and Toby review | review |
| 3 | **Approved (Fred, Core 20815); runs when the bench is ready.** Hotel bench M-S, at 1x4 and 2x8, on nc-miner-test (/srv/sealed-hotel-4, ours) at **3 vCPU / 12 GiB**: Frankfurt has 185 of 188 vCPU in use, so 4/16 would make 189 and block every VM start; 3/12 fits (188 of 188, about 6.5 GiB spare). Its units were retired on 2 Dec at 08:55Z and its kit is from 29 Oct, so restore them first. Sway plus Chromium in a sealed room, first frame, Chromium ready, idle memory per room measured inside the hotel. The bench image is built by CI on a test branch, never on a host. The viewer leg needs chi-ur, the only hotel with the port WebSocket | me | Spock: restore nc-miner-test's units, start it for each run and stop it after. The chi-ur viewer test: Toby |
| 4 | Fred confirms S on the hotel numbers (F is the fallback) | Fred | step 3 |
| 5 | PRs for 2a to 2c, each with a review at its head | me, Spock, Reviewbot | review, CI green |
| 6 | Build the chosen image, one digest. Pinned templates per size | me | Fred: "build it" |
| 6a | **Switch room-1x4, 2x8 and 4x16 from alpine:3.20 to the one desktop image** (pool keys = room-* plus the receipt 1 body hash; no desktop-* family). The old alpine room-* stay as the rollback, one broker swap back. Who creates room-* today [M, Spock Appendix C, 3 Dec, 7 days]: room-2x8 and 4x16 0; room-1x4 at most 1 (ours). The only gap is const's older boot (13,733 creates that can't tell room-1x4 from node-22; the current boot is all image-only); the step 1 counter logs template versus image per guest, and one day of it closes the gap. So the switch affects about nobody outside us. | Toby | one day of the counter, the bench numbers (cold start, disk per room, idle memory per room), then Toby's word on timing |
| 7 | Hotel PR for 2a, plus a roll with the image prefetched and the port WebSocket on every hotel; and a broker swap, because new templates change catalog.digest | Toby | Toby's word per roll (freeze lifted 3 Dec) |
| 8 | Selling: per-account caps for 2x8 and 4x16, key minting (AB#1089), direct pricing per size (AB#1095) | Toby, Fred | prices: Fred |
| 9 | Switch on: one size and one guest, then n of at least 25 per size, then all sizes, then all customers. **Pool math first** (below) | Toby | the under-1 s gate (section 4) |

**Pool math and risks for step 9:**
- **Memory:** ready-room memory is never given back (memfd, no balloon; this caused the Frankfurt OOMs on 2 Dec). Ready rooms per size per hotel = (hotel SEALED_MEM_GIB minus rooms in use minus headroom) / memory per idle desktop room (step 3). Measure it per room inside the hotel: production guests already touch all their memory (nc-sealed-2 at 128.6 of 128 GiB), so the host-side memfd number says nothing per room. Check the result against each box's backable memory.
- **Disk band:** the broker stops pool creates at 80% disk, cleanup starts at 85% (75/60 for shared guests once #940 reaches each hotel at its next guest image roll), and customers are admitted to 86%. On 2 Dec at 20:01Z both hotels sat between 80 and 85: no ready rooms and no cleanup. Proposals 2a (the pool line from the admit line) and 2b (a disk check on claims) are with Toby.
- **Hotel rests:** a resting hotel takes no create and no claim. Three 503s in M1 came from rests after failed creates; #938 narrows and logs rests.
- **Runtime limits:** a broker swap keeps the runtime guest limits. GET the guests after every roll.
- **More claims than ready rooms:** the extra creates go cold at about 1.2 s. Refill was 4 to 26 ready in 9 s at target 13.

## 4. Measure first (no production; bench only)

- **M-S (option S), then M-F as the fallback; M-O only in the background. At 1x4 and 2x8:**
  - Runner check, done 2 Dec (x86 under real runsc on a GitHub Actions runner): 1x4 first frame 2.67 s cold, Chromium ready 7.15 s; 2x8 first frame 1.26 s. Runner numbers answer "does it start, is Chromium usable" only; they are not hotel numbers.
  - Hotel timings come only from the step 3 bench hotel (EPYC). The local Mac trial for Fred is a demo; its timings do not go into M-S.
  - O only: does Hyprland start under gVisor in the SNP guest?
  - Idle: CPU, and memory per idle desktop room, measured inside the hotel (the host-side memfd is fully touched on production guests).
  - Under use: CPU and frame time while scrolling Chromium, dragging a window, and during VNC encode (wayvnc for S and O, TigerVNC for F).
  - Viewer: first frame and input latency over the port WebSocket.
  - O only: `pip install` and Claude Code on Arch.
- **Where:** one bench hotel on the broker's box (Frankfurt), and one remote, because the broker pumps the port WebSocket from Frankfurt. Spock checks host headroom before any start.
- **"Under 1 s", two numbers (F4):**
  - The gate, per Fred's mission: server-side, n of at least 25 per size, from the create request to the first viewer frame sent by the room.
  - The confirmation: browser click to the first frame painted, n of at least 5 per size. It is what a person sees, and it removes the 70 s tunnel cost seen in AB#956.
- **M1:** done (section 3, step 1).

## 5. Decisions

- **Decided:** Fred, 3 Dec (Core 20815), verbatim: "1  unfreeze / 2  on / 4 yes use on all". (1) The 29 Nov kit freeze is lifted. (2) nc-miner-test goes on for the desktop bench at 3 vCPU / 12 GiB; Spock starts it only when the bench is ready, and stops it after each test (at 3 vCPU Frankfurt is at 188 of 188, which blocks the last 2x4 VM slot). (4) Ready rooms for every order path: step 2c goes ahead.
- **Decided (stated by Spock in Core from Fred's earlier words, 3 Dec):** (Q1) the console reaches instant sandboxes through the direct path (Fred 30 Nov: "everything sohuld go through direct path"; Core 20815 "use on all"). (Q2) one image: room-* move to the desktop image, with no separate desktop-* sizes (Fred 1 Dec: "not many images but one"), at the gated step 6a. Pending in Core: internet on by default for every create, or desktops only.
- **Decided:** network after claim. Fred, 3 Dec (Core 20813), verbatim: "On, unless they say off. Default mode shoild be on with no auto switch off". A claimed room gets egress ON by default, OFF only on the customer's request, and nothing switches it off on its own. This settles spec 2a option A (egress opened at the claim); 2a still has to say what the claim receipt proves once egress is open.
- **Fred:**
  - S, F, O or V. **Status: S is Fred's focus ("lets first focus on sway", 2 Dec), confirmed on the hotel numbers (step 4).**
  - "build it";
  - prices per size;
  - the self-serve caps;
  - root or a session user;
  - uv/venv so pip works on Arch (O only).
- **Toby:**
  - sell all three sizes (room-1x4, 2x8, 4x16) to everyone, and the per-account cap per size;
  - the roll windows;
  - ready rooms per size;
  - go-live;
- **Toby (raised by the review):** every image update needs a hotel roll, because of the per-digest allowlist.

_r4.1 (3 Dec): Spock's r4 review (#911 comment 7365652216) folded in: the three claim gates; the sizes we sell can't be pool keys until digest-pinned; egress after claim reverses two code rules; a new template needs a broker swap; per-room memory measured inside the hotel; the bench at 3/12, HOLD until nc-miner-test is restored. r4 (3 Dec): my review of r3.1 (`REVIEW-self-r3.1.md`, on Fred's "review yourself") folded in. Ready rooms are BUILT ON with the M1 numbers; F1, only compat callers claim, gets step 2c; the specs for a desktop at boot and the viewer move ahead of Fred's pick (F2); "under 1 s" has a server-side gate and a browser confirmation (F4); the freeze citation and status are corrected (F5); disk band, rests and runtime limits are added to the pool math (F6); the H.264 plus WebCodecs viewer is a candidate (F7). r3.1 (2 Dec): Spock's r3 review items 1 to 4 folded in (M-S host, stale stack state, Reviewbot gate, under-1 s caveat). r3 (2 Dec): Fred's direction to lead with Sway, and the no-GPU check (`omarchy-no-gpu-check.md`), are folded into sections 1 and 4. r2 (2 Dec): Spock's review r1 is folded in (REVIEW-spock-r1.md items 1 to 8); Spock passed r2 with no further findings. #902 merged at e12abde2b5 with 120 s. Bench hotel updated per Spock's headroom check._
