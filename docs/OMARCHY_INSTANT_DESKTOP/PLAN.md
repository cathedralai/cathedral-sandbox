# Plan r2: Omarchy desktop, every size, under 1 s, every customer (2 Dec 2026)

**Rule, from Fred (2 Dec), verbatim:** "sell to every single customer sandboxes of 3 different sizes, or whatever size we have defined now, that open in under a second, that run on omarchy with full desktop use ... omarchy should be our base image". Done "in concert with spock and toby for reviews". "research rea dand plan first".

**Sources (read 2 Dec):**
- `prior-work.md`: code at cathedral-sandbox fcff4c9f, polariscomputer f32a1c3c, cathedral-desktop db83e8e7 and cathedral-pool 334dd8f6, plus the board and PRs.
- `outside-research.md`: links.
- `../fast-desktop-20261201/spec-one-room-image-r2.md`: Omarchy research.

Tags: [V] verified with file:line or a card; [M] measured; [E] estimate; [U] unverified; [D] decision needed, and from whom.

## 1. Verdict on Omarchy as the base image

- **Already tried: a measured no-go.** AB#758, closed 18 Nov: Hyprland 0.55.2 crashed at start (`CBackend::create() failed!`) in 3 of 3 sealed rooms on nc-sealed-3, because rooms have no graphics device [M, n=3]. The decision then was to keep Omarchy out of the catalog, and that a GPU or VM route needs separate approval. Nothing has changed: shared hotels run rooms under gVisor with emulated devices only (`sandbox_guest.py:3093-3098`) [V].
- **Three ways forward:**

| Option | What | Status | Cost |
|---|---|---|---|
| O | Arch with Omarchy's packages and configs, plus Hyprland with an unofficial software-render patch (timsonner/aquamarine-swrender) | Never tested in a container or under gVisor [U] | We carry the patch. The screen is drawn on the customer's vCPU. Idle RAM about 2.3 GB on a bare-metal PC [M, n=1, not ours] against a 4 GiB room. Arch blocks system-wide pip. A multi-GB image to prefetch. |
| V | Omarchy as it ships, in a sealed VM with a virtual GPU | The VM lane and a pre-made VM pool exist, but only on the operator key and the API path [V prior-work] | Not the direct path today. Needs the separate approval from AB#758. Under 1 s needs a pre-booted VM per size: today's pool is 1 VM at 2x4, and a VM create took 44.8 s on 2 Dec [M, Spock]. |
| F | Today's proven desktop (Debian, X11, TigerVNC, Chromium), restyled to look like Omarchy | Works in rooms. On the direct path: room up in 1.3 s, first frame 70 s, because of the quick tunnel (AB#956, chi-ur) [M, n=1] | Not Omarchy underneath. computerd and the desktop helpers stay X11 and keep working. |

- **Recommendation:** measure O first (M-O, section 4), one bench day.
  - If patched Hyprland starts under gVisor and idles under about 1.5 GB: build O.
  - If not: sell F now and treat V as a later premium tier.
  - **[D Fred] after M-O.**
- The Android builds are ARM64 proot ports: lighter to download, not to run. They don't apply to our x86 hotels [V spec r2 links].

## 2. What is built (summary; full table in prior-work.md)

| Item | State | Evidence |
|---|---|---|
| Direct sizes | BUILT ON | Exactly `room-1x4`, `room-2x8` and `room-4x16`, `alpine:3.20` by tag (`broker/catalog.go:79-96` on main) [V]. There is no 8x16. The API's 1x2/2x4/4x8 names 404 on the direct path. |
| Self-serve cap | BUILT ON | 4 GiB, 3600 s (`cathedral_direct_keys.py:67-68`, AB#1088) [V]. Only `room-1x4` can be created self-serve. It is a per-account row, so no code change [U live]. |
| Instant hand-out (ready rooms) | PARTLY | #667 PASS at 6147920f. #897 to #900 are on HOLD, with fixes in progress (#899 fixed at c8371e39). Switch-on is PR 14 (Toby). Fake-pool hand-out 234 ms [M, 11 Nov]. |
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

## 3. Work in order (phase 2 begins after this plan passes Spock, Reviewbot and Toby)

| # | Step | Owner | Gate |
|---|---|---|---|
| 1 | Finish the claim stack: fix the HOLDs on #897 to #900, merge down, Reviewbot PASS | me, Reviewbot | none |
| 2 | Merge and roll the broker with ready rooms off | Toby | Toby's word |
| 3 | M1 bench (claim to first command), M-O and M-F, on nc-miner-test (/srv/sealed-hotel-4, ours, 4 vCPU / 16 GiB, stopped), after nc-sealed-4 has drained and stopped. Spock cleared the headroom for that (2 Dec). nc-sealed-4 itself is not available: it is draining on Toby's word for his 8 vCPU / 12 GiB VM. The viewer leg needs chi-ur, the only hotel with the port WebSocket. The bench image is built by CI on a test branch, never on a host. | me | Toby: restart nc-miner-test, and the chi-ur viewer test |
| 4 | Fred picks O, F or V | Fred | M-O result |
| 5 | Spec: a pool room boots the desktop (hotel pool create with a start command, the allowlist) and the network after claim (the browser and agents need egress) | me, Spock review | 2 to 3 Reviewbot rounds |
| 6 | Spec and PRs: the browser viewer on the direct path (a short-lived viewer ticket on the broker, a noVNC page, VNC over the port WebSocket). ctcli local proxy first | me, Reviewbot | review |
| 7 | Build the chosen image, one digest. Pinned templates per size | me | Fred: "build it" |
| 8 | Hotel PR for step 5, plus a roll with the image prefetched and the port WebSocket on every hotel | Toby | Kit freeze lifted (AB#1115) |
| 9 | Selling: per-account caps for 2x8 and 4x16, key minting (AB#1089), direct pricing per size (AB#1095) | Toby, Fred | prices: Fred |
| 10 | Switch on: one size and one guest, then measure n of at least 25 per size, then all sizes, then all customers. **Pool math first.** Ready-room memory is never given back (memfd, no balloon; this caused the Frankfurt OOMs on 2 Dec). Ready rooms per size per hotel = (hotel SEALED_MEM_GIB minus rooms in use minus headroom) / touched GiB per idle desktop room (from M-O). Check it against each box's backable memory. | Toby | under 1 s measured in the browser |

## 4. Measure first (no production; bench only)

- **M-O (option O) and M-F (option F), the same list for both, at 1x4 and 2x8:**
  - O only: does patched Hyprland start under gVisor in the SNP guest?
  - Idle: CPU, and touched GiB per idle desktop room measured from the host side (memfd, not inside the guest).
  - Under use: CPU and frame time while scrolling Chromium, dragging a window, and during VNC encode (wayvnc for O, TigerVNC for F).
  - Viewer: first frame and input latency over the port WebSocket.
  - O only: `pip install` and Claude Code on Arch.
- **Where:** one bench hotel on the broker's box (Frankfurt), and one remote, because the broker pumps the port WebSocket from Frankfurt. Spock checks host headroom before any start.
- **How "under 1 s" is measured:** from the browser, click to the first noVNC frame painted. Server-side numbers are only the breakdown. This also removes the 70 s tunnel cost seen in AB#956.
- **M1:** 25 claim-then-first-command pairs (this also decides #903 and #904).

## 5. Decisions

- **Fred:**
  - O, F or V after M-O;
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

_r2 (2 Dec): Spock's review r1 is folded in (REVIEW-spock-r1.md items 1 to 8); Spock passed r2 with no further findings. #902 merged at e12abde2b5 with 120 s. Bench hotel updated per Spock's headroom check._
