# Plan r3: a desktop in every size (Sway first, Omarchy in the background), under 1 s, every customer (2 Dec 2026)

**Rule, from Fred (2 Dec), verbatim:** "sell to every single customer sandboxes of 3 different sizes, or whatever size we have defined now, that open in under a second, that run on omarchy with full desktop use ... omarchy should be our base image". Done "in concert with spock and toby for reviews". "research rea dand plan first".

**Sources (read 2 Dec):**
- `prior-work.md`: code at cathedral-sandbox fcff4c9f, polariscomputer f32a1c3c, cathedral-desktop db83e8e7 and cathedral-pool 334dd8f6, plus the board and PRs.
- `outside-research.md`: links.
- `../fast-desktop-20261201/spec-one-room-image-r2.md`: Omarchy research.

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

## 2. What is built (summary; full table in prior-work.md)

| Item | State | Evidence |
|---|---|---|
| Direct sizes | BUILT ON | Exactly `room-1x4`, `room-2x8` and `room-4x16`, `alpine:3.20` by tag (`broker/catalog.go:79-96` on main) [V]. There is no 8x16. The API's 1x2/2x4/4x8 names 404 on the direct path. |
| Self-serve cap | BUILT ON | 4 GiB, 3600 s (`cathedral_direct_keys.py:67-68`, AB#1088) [V]. Only `room-1x4` can be created self-serve. It is a per-account row, so no code change [U live]. |
| Instant hand-out (ready rooms) | PARTLY | #667 and #897 to #900 all have Reviewbot PASS at their heads, CI green, marked ready for Toby's merge (2 Dec, 14:24Z; Spock: merge-ready). Switch-on is PR 14 (Toby). Fake-pool hand-out 234 ms [M, 11 Nov]. |
| Ready-room network | BUILT (in PR) | `deny_all` for life (#898 `ready_rooms.go:41-42`) [V]. A desktop browser can't browse, and agents can't reach their model APIs. |
| Desktop at boot in a pool room | NOT BUILT | The hotel takes only 5 fields for a pool create (`room_receipts.py:4013`). The start command must be on the per-digest `start_commands.json` [V spec r2]. Both need a hotel PR and a roll. |
| Desktop routes on the direct path | BUILT OFF | 403 `desktop_disabled` (`broker/main.go:2297-2304`). `ctcli desktop` is a stub [V]. |
| Viewer with no tunnel | PARTLY | Port WebSocket merged (#872 to #878). The hotel half is only on chi-ur, which is reserved for UR [V]. Browsers can't send the key, and browser tickets exist only on the API path, switched off [V]. |
| Desktop image | BUILT | cathedral-desktop, published 24 Nov. The 1 Dec fixes are in no published image [V]. |
| computerd | SPEC ONLY | AB#1131 (spec passed 1 Dec). X11 only. Gives no desktop [V]. |
| Selling | PARTLY | Direct billing on (AB#871). No CLI login can mint a direct key (AB#1089) [U site code]. Direct usage shows as unpriced (AB#1095) [V]. The 1.6x dedicated price is not in code [V]. |
| Hotel rolls | GATED | Toby froze kit rebuilds on 29 Nov (AB#1115) [V]. |

**Best method (outside research):**
- **Speed:** nothing beats a pre-booted pool inside SNP.
  - Nested microVMs are out ("KVM doesn't support nested virtualization within an SEV VM").
  - SNP VM cloning is out.
  - CRIU restore of a desktop takes hundreds of ms at best [V outside-research].
- **Viewer:** wayvnc (Wayland) or TigerVNC (X11) with a WebSocket, plus the noVNC client from our front end. That gives one WebSocket, no GPU and no UDP, with the full screen on connect [V links].

## 3. Work in order (phase 2 begins after this plan passes Spock, Reviewbot and Toby; Reviewbot is down on 2 Dec, so either wait for it or Toby waives it for this plan in Core)

| # | Step | Owner | Gate |
|---|---|---|---|
| 1 | Claim stack: done on my side (all five PASS, CI green, ready). Toby merges in order, retargeting each to main; then the #900 amendment line as a separate docs PR | Toby, me | Toby's merge |
| 2 | Merge and roll the broker with ready rooms off | Toby | Toby's word |
| 3 | M1 bench (claim to first command), M-O and M-F, on nc-miner-test (/srv/sealed-hotel-4, ours, 4 vCPU / 16 GiB, stopped), after nc-sealed-4 has drained and stopped. Spock cleared the headroom for that (2 Dec). nc-sealed-4 itself is not available: it is draining on Toby's word for his 8 vCPU / 12 GiB VM. The viewer leg needs chi-ur, the only hotel with the port WebSocket. The bench image is built by CI on a test branch, never on a host. | me | Toby: restart nc-miner-test, and the chi-ur viewer test |
| 4 | Fred picks S, F, O or V | Fred | M-S result |
| 5 | Spec: a pool room boots the desktop (hotel pool create with a start command, the allowlist) and the network after claim (the browser and agents need egress) | me, Spock review | 2 to 3 Reviewbot rounds |
| 6 | Spec and PRs: the browser viewer on the direct path (a short-lived viewer ticket on the broker, a noVNC page, VNC over the port WebSocket). ctcli local proxy first | me, Reviewbot | review |
| 7 | Build the chosen image, one digest. Pinned templates per size | me | Fred: "build it" |
| 8 | Hotel PR for step 5, plus a roll with the image prefetched and the port WebSocket on every hotel | Toby | Kit freeze lifted (AB#1115) |
| 9 | Selling: per-account caps for 2x8 and 4x16, key minting (AB#1089), direct pricing per size (AB#1095) | Toby, Fred | prices: Fred |
| 10 | Switch on: one size and one guest, then measure n of at least 25 per size, then all sizes, then all customers. **Pool math first.** Ready-room memory is never given back (memfd, no balloon; this caused the Frankfurt OOMs on 2 Dec). Ready rooms per size per hotel = (hotel SEALED_MEM_GIB minus rooms in use minus headroom) / touched GiB per idle desktop room (from M-O). Check it against each box's backable memory. | Toby | under 1 s measured in the browser |

## 4. Measure first (no production; bench only)

- **M-S first (option S), then M-F as the fallback; M-O only in the background. The same list, at 1x4 and 2x8:**
  - S first, before any hotel: x86 under real runsc on a GitHub Actions x86 runner (the job in `omarchy-no-gpu-check.md`, appendix), n of at least 5 cold starts, Chromium (Wayland, software) opens and scrolls a page. Runner numbers answer "does it start, is Chromium usable" only; they are not hotel numbers. Hotel timings come only from the step 3 bench hotel (EPYC). The local Mac trial for Fred is a demo; its timings do not go into M-S.
  - O only: does Hyprland start under gVisor in the SNP guest?
  - Idle: CPU, and touched GiB per idle desktop room measured from the host side (memfd, not inside the guest).
  - Under use: CPU and frame time while scrolling Chromium, dragging a window, and during VNC encode (wayvnc for O, TigerVNC for F).
  - Viewer: first frame and input latency over the port WebSocket.
  - O only: `pip install` and Claude Code on Arch.
- **Where:** one bench hotel on the broker's box (Frankfurt), and one remote, because the broker pumps the port WebSocket from Frankfurt. Spock checks host headroom before any start.
- **How "under 1 s" is measured:** from the browser, click to the first noVNC frame painted. Server-side numbers are only the breakdown. This also removes the 70 s tunnel cost seen in AB#956.
- **M1:** 25 claim-then-first-command pairs (this also decides #903 and #904).

## 5. Decisions

- **Fred:**
  - S, F, O or V after M-S. **Status (2 Dec, 15:10Z): S is Fred's focus ("lets first focus on sway", said before M-S); the pick is confirmed on his reply to the M-S numbers (runner, not hotel: 1x4 first frame 2.67 s cold, Chromium ready 7.15 s; 2x8 1.26 s).**
  - "build it";
  - prices per size;
  - the self-serve caps;
  - root or a session user;
  - uv/venv so pip works on Arch (O only).
- **Toby:**
  - sell all three sizes (room-1x4, 2x8, 4x16) to everyone, and the per-account cap per size;
  - the bench hotel;
  - roll windows (AB#1115 freeze);
  - ready rooms per size;
  - go-live;
  - network after claim (deny_all for life versus a desktop that browses and agents that call APIs).
- **Toby (raised by the review):** every image update needs a hotel roll, because of the per-digest allowlist.

_r3.1 (2 Dec): Spock's r3 review items 1 to 4 folded in (M-S host, stale stack state, Reviewbot gate, under-1 s caveat). r3 (2 Dec): Fred's direction to lead with Sway, and the no-GPU check (`omarchy-no-gpu-check.md`), are folded into sections 1 and 4. r2 (2 Dec): Spock's review r1 is folded in (REVIEW-spock-r1.md items 1 to 8); Spock passed r2 with no further findings. #902 merged at e12abde2b5 with 120 s. Bench hotel updated per Spock's headroom check._
