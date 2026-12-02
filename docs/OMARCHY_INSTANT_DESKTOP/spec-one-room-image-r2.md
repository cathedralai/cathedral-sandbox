# Spec r2: One room image on Omarchy, direct path only (2 Dec 2026)

**Rule changed.**
- Fred, 2 Dec: "sandboxes of 3 different sizes, or whatever size we have defined now, that open in under a second, that run on omarchy with full desktop use. i think there is a versison of omarchy that is super light weight even people been installing on android ... omarchy should be our base image".
- Fred, 1 Dec: "every sandbox should have desktop and agent capability already there", "not many images but one".
- Fred, 30 Nov: "everything sohuld go through direct path, older path should be retired, there should be no regression."
- r1 targeted the retired API path and a python:3.12-slim base. Both are replaced: direct path only, Omarchy as the base.

**Pinned code.** cathedral-sandbox main `a50e532`; ready-room claim at #898 head `cc845905` (branch feature/ab894-claim-path); polariscomputer main `8ea33f3`; cathedral-desktop main `db83e8e`. Web sources were read 2 Dec 2026 through search results only. Every link marked [V] was seen in a result snippet, not read in full.

Tags: [V] file:line at the pinned commit or a link; [E] estimate; [U] unverified; [D who] decision needed.

## Answer first

- **Omarchy as-is cannot be the base image of a sealed room.**
  - There is no official container image.
  - Stock Hyprland will not start with no DRM device. Our rooms run under gVisor, and shared hotels emulate devices only, so no DRM device can be handed in.
- **The closest faithful option:** Arch Linux, plus Omarchy's packages and configs, plus Hyprland with an unofficial software-render patch for aquamarine, plus wayvnc over the port WebSocket.
- **Cost:**
  - a patch we would carry ourselves;
  - CPU rendering;
  - about 2 GB of idle RAM measured once on bare metal, against a 4 GiB smallest room;
  - Arch's pip rules;
  - an image of a few GB to prefetch.
- It needs a measurement before anyone commits [D Fred].

## Omarchy today (research)

- **What it is.**
  - DHH's Arch Linux plus Hyprland setup; MIT; repo basecamp/omarchy [V https://github.com/basecamp/omarchy].
  - Installed by script on Arch (`wget -qO- https://omarchy.org/install | bash`) or from its ISO, which wipes and encrypts a disk [V https://itsfoss.com/news/omarchy/].
  - The 4.x line is current; DigitalOcean ships 4.0.4 [V https://docs.digitalocean.com/products/marketplace/catalog/omarchy/].
  - Omarchy pins its own Hyprland build, 0.56 series [U, from a secondary summary].
- **What it pulls in.**
  - The package lists are `install/omarchy-base.packages` and `omarchy-other.packages` in the repo [U, auto-generated summary site].
  - One fresh install: 146 packages and about 2 GB installed [V https://www.starryhope.com/linux/omarchy-remove-preinstalled-apps/].
  - Another: 12 GB of disk used including the OS [V https://computingforgeeks.com/install-omarchy-arch-hyprland-linux/].
- **No official container image.**
  - The nearest is remominor/omarchy-docker: "Headless Omarchy desktop container, streamed with Sunshine and Moonlight". Its setup selects a GPU (NVIDIA UUID, a "GPU / DRM selection" section) [V https://github.com/remominor/omarchy-docker]. It is GPU-bound, so it does not fit.
  - DigitalOcean's 1-Click is a VM image that serves the desktop over RDP on 3389 through hypr-rdp [V https://docs.digitalocean.com/products/marketplace/catalog/omarchy/].
- **The "super light weight" Android version.** These are community ports, not official.
  - BlackFireAlex/omarchy-android, a rootless ARM64 proot port: about 1.1 GB download and about 4 GB installed, with Mesa, Hyprland and Weston prebuilt [V https://github.com/BlackFireAlex/omarchy-android].
  - zweck/omdroid wraps it in an app: about 1.2 GB download, about 6 GB free needed [V https://github.com/zweck/omdroid].
  - omarchy-pixel prefers sway under proot, and uses Hyprland only where it works [V https://github.com/fresh3nough/omarchy-pixel].
  - Omalauncher: about 830 MB download [V https://github.com/SimonSchubert/omalauncher].
  - What they drop: under proot, no microphone and no PipeWire [V same search; repo not named, U which].
  - They are lighter to install (prebuilt), not lighter to run. They are ARM64 and draw through Android's GPU or a slower "compatibility renderer". Our hosts are x86_64 SEV-SNP. Nothing transfers except the idea of a prebuilt bundle [E].

## Can Hyprland run headless in a sealed room (research plus code)

- **Our rooms:**
  - gVisor (runsc), and "Keep runsc, do not switch the customer runtime to runc". Shared hotels use `emulated-only` device policy [V cathedral-sandbox a50e532 cathedral/sandbox_guest.py:3093-3098].
  - The only device a room gets is `/dev/net/tun` when asked [V sandbox_guest.py:3089].
  - So no `/dev/dri` and no vkms node, on any shared hotel.
- **Stock Hyprland fails with no DRM device.**
  - Hyprland always opens aquamarine's headless backend. With no DRM fd it has no allocator: "Cannot open backend: no allocator available" [V https://github.com/timsonner/aquamarine-swrender, and the search summary of related reports].
  - In 2023 a maintainer said the headless backend was unsupported [V https://github.com/hyprwm/Hyprland/issues/1917].
  - `AQ_NO_KMS_REQUIREMENT` helps only a GPU with no outputs [V https://wiki.hypr.land/configuring/extra/virtual-gpu/].
- **The one known no-GPU route.**
  - timsonner/aquamarine-swrender: unofficial patches. Hyprland 0.56.2 plus aquamarine 0.15.1 start with an shm allocator and surfaceless EGL on llvmpipe, make output HEADLESS-1, and grim captures it. Tested on a KVM guest with no `/dev/dri` [V https://github.com/timsonner/aquamarine-swrender].
  - Not tested in a container, nor under gVisor [U].
  - A second patch, about 30 lines, does the same for aquamarine 0.15.0 [V search summary; repo unnamed, U].
- **CPU cost.** One report of Hyprland in a VM at about 85% CPU [V https://bbs.archlinux.org/viewtopic.php?id=297596; U which thread]. Animations and blur must be off for a 1 vCPU room [E].
- **Remote viewing over the port WebSocket.**
  - wayvnc has a built-in WebSocket listener (`--websocket`, `ws` address) [V https://man.archlinux.org/man/wayvnc.1]. So noVNC can talk to it directly, with no websockify.
  - The broker's `ports/<n>/ws` dials `127.0.0.1:<n>` in the room [V broker/guest_port_ws.go:1-5]. So wayvnc on a port rides it with no tunnel and no room egress.
  - hypr-rdp speaks RDP over TCP, H.264 through VA-API or OpenH264 software, and binds 127.0.0.1:3389 by default [V https://aur.archlinux.org/packages/hypr-rdp]. It would need a WebSocket-to-TCP bridge in ctcli, and its software H.264 on 1 vCPU is unmeasured [U].
  - Latency of wayvnc on llvmpipe: no figures found [U]. Measure it.

## Today on the direct path (code)

- **Defined sizes:** room-1x4, room-2x8 and room-4x16 (1/4, 2/8 and 4/16 vCPU/GiB), image `alpine:3.20`, a tag [V broker/catalog.go:78-96]. These are Fred's "3 different sizes".
- **Templates.** `applyCatalogTemplate` maps `template` to image plus size [V catalog.go:248-275]. A catalog change updates `catalog.digest`, and swaps refuse a binary whose catalog differs [V catalog.go:73-74].
- **Ready-room key** [V cc845905 pool_settings.go:168-180, ready_rooms.go:85-122].
  - A key is a live, sealed-ready catalog template pinned by digest; one key is one size.
  - A create is served from the pool only if all of these hold: its fields are in `readyCreateFields`; it is sealed, count 1, `deny_all`; its image and resources equal a key's exactly.
- **Pool rooms boot `sleep infinity`.**
  - The pool body is five keys, and the front accepts only those [V cc845905 pool.go:1141-1151; room_receipts.py:4013, :5571-5573].
  - The hotel runs `sleep infinity` unless the create sends `entrypoint` or `start: "image"` [V sandbox_server.py:148-153].
  - `start: "image"` needs the image digest and argv in the hotel's `start_commands.json` [V sandbox_guest.py:2612-2627]. That file ships with the hotel code, so a change needs a roll.
- **An unclaimed pool room is untouchable.** Only record reads, and a claim needs the create to be the room's only receipt [V room_receipts.py:4092-4096, :3124-3125]. So the desktop must start from the image's own command.
- **Claimed rooms keep `deny_all`.** Ports are not refused [V cc845905 ready_rooms.go:335-346].
- **Desktop routes.** The hotel's desktop routes are closed on every hotel [V broker/main.go:2291-2298]. They stay closed; the viewer uses ports.
- **Guest port WS hotel half:** only chi-ur (built 30 Nov 20:03Z), which is UR's dedicated hotel [V hotel-batch-roll-20261202/PLAN.md:16,32].
- **Self-serve caps:** 3600 s and 4 GiB per room [V polariscomputer polaris/api/routers/cathedral_direct_keys.py:67-68]. Only room-1x4 fits.

## Change per component (option O: Arch plus Omarchy configs, software Hyprland) [D Fred]

**A. Image** (Fred's "build it").
- `FROM archlinux` (official image) [V https://github.com/archlinux/archlinux-docker], plus Omarchy's package list minus hardware, boot, disk and login pieces, plus Omarchy's configs and theme.
- Hyprland and aquamarine pinned to the patched pair (0.56.2 and 0.15.1, the swrender patches), plus Mesa llvmpipe, wayvnc, Claude Code and Codex.
- Animations and blur off.
- CMD: start Hyprland headless (`LIBGL_ALWAYS_SOFTWARE=1`, `GALLIUM_DRIVER=llvmpipe`, the headless config), then wayvnc with `--websocket` on 127.0.0.1:5900, then wait.
- [D Toby] which repo builds it. [U] Root: Omarchy assumes a user with sudo. Run the session as a user `omarchy` with passwordless sudo [D Fred].
- Python: Arch marks system Python as externally managed, so `pip install` outside a venv is refused [U, check in the build]. That differs from python:3.12-slim. Ship `uv` and a default venv on PATH [D Fred].

**B. Hotel roll** (Toby; batch with PLAN.md items 6, 10, 11).
1. `start_commands.json`: the new digest and its argv. Every later digest needs another roll [D Toby: Q4].
2. Front: `POOL_CREATE_KEYS` accepts `start` (only `"image"`), and receipt 1 records it. This is a new room-kit PR.
3. The port WS hotel half on every pool hotel (#872 to #878; merged, needs the roll).

**C. Broker only** (off until `ready_rooms` is set).
1. Three new pinned templates on the one digest: `omarchy-1x4`, `omarchy-2x8` and `omarchy-4x16`, each with `start: image`; plus `catalog.digest`. room-* stay `alpine:3.20` [D Fred: switch later or not].
2. `poolKey` carries `start`, and `poolCreateBody` sends it. `readyKeyOf` accepts `start` only when it equals the key's.
3. The `ready_rooms.keys` config gets the three templates. Targets at PR 14 (Toby).

**D. Viewer** (ctcli). `ctcli desktop <id>` serves noVNC on localhost and forwards to `ports/5900/ws` with the guest key and `X-Guest-Target`. A browser console needs a ticket like `cathedral.ticket.*` [U; V terminal_ws.go:74-85].

**E. Caps** (P2 config) [D Fred/Toby]. Raise self-serve `MAX_MEMORY_GIB` from 4 to 16, so self-serve keys get all three sizes.

**Fallback option F** [D Fred]: if option O fails the measurement, use r1's Debian base plus the current cathedral-desktop (TigerVNC on X), restyled with Omarchy's theme. It is proven in rooms today (12.0 s start with tunnel [V ops/roll/PREFETCH_DESKTOP.md:65-66]), but it is not Hyprland.

## Out of scope and gates

- The API path, the Cloudflare tunnel and the hotel desktop routes are out of scope. So are a GPU and vkms: they are not possible under gVisor emulated-only on shared hotels.
- **Agents' model API egress from a claimed `deny_all` room:** open (Q3). Until it is decided, agents work in cold creates with an allow list.
- **Gates:** A, Fred's "build it" after the measurement; B, Toby's roll window; C, PRs 4 to 8 merged, then PR 14.

## Money and customer-visible effect

- **Price:** per GiB-hour, unchanged. The desktop's idle RAM comes out of the customer's own room.
  - Omarchy 4 idled at 2.3 GB on a 24 GB bare-metal PC, a single test [V https://www.starryhope.com/minipcs/omarchy-hardware-2026/].
  - Ours runs without a GPU and with services trimmed [E, maybe 0.6 to 1.2 GB; U until measured].
  - On room-1x4 that may leave under 3 GiB for work.
- **CPU:** software rendering spends the customer's vCPU while the screen changes [E].
- **Pool rooms:** not billable until claimed [V a50e532 broker/usage_meter.go:193-195]. They hold capacity, and Toby sets the targets.
- **Image size:** a few GB [E], against `alpine:3.20` at about 8 MB [E]. Prefetch on every pool hotel.
- **New template names change nothing for room-* users.** Switching room-* to Arch would break apk, musl and pip habits, against Fred's "no regression" [D Fred].

## Rollout and rollback

1. **Measure first:** a cold create with the named image and `entrypoint` set to the CMD, our key, no allowlist. The viewer test needs chi-ur [D Toby, UR's hotel].
2. **If it passes:** the broker PR (C), dark; the hotel PR (B.2) and the batch roll (B).
3. **Switch on:** a pool target for `omarchy-1x4` on one hotel (Toby), then 2x8 and 4x16.
- **Rollback:** set the targets to 0. The manager deletes only the rooms it proved unclaimed [V pool_settings.go:24-26]. The templates are removed by a broker release. No new stored state.

## Measure first

1. Does patched Hyprland start under gVisor, as a container in an SNP guest, with no `/dev/dri`? Pass or fail decides O against F.
2. Boot to wayvnc answering on 5900. It must finish before the pool room counts as ready.
3. Idle RAM and CPU at 1x4, and CPU while dragging a window and scrolling Chromium.
4. Click to first frame over `ports/5900/ws` on a claimed room: under 1 s together with the claim (about 0.25 s [E]).
5. Image size and cold pull; prefetch time.
6. `python`, `pip` (in a venv), Claude Code and Codex as the session user.

## Tests

- **Broker:**
  - a template with `start` gives a pool body with `start`;
  - `readyKeyOf` matches only an equal `start`;
  - `catalog.digest` matches.
- **Front:**
  - pool `start: "image"` is accepted, and any other value is refused;
  - receipt 1 records it;
  - a claim still refuses `pool_room_used`.
- **Image smoke** (in the build): Hyprland up headless with no `/dev/dri`; wayvnc answers a WebSocket RFB handshake; Claude Code and Codex print versions.
- **Bench:** claim, then the ctcli proxy, then the first frame; time each step.

## Questions for the reviewer

- **Q1.** Is adding `start` to the pool create and to receipt 1 safe for the pool proof (receipt 1 proves a pristine room)?
- **Q2.** wayvnc with no auth behind the guest key and the port WS: is the guest key gate enough?
- **Q3.** Agents need model API egress, and claimed rooms keep `deny_all`. Which is it?
  - a second key per size with a fixed allow list;
  - a broker-side model relay;
  - agents only in cold creates.
- **Q4.** A digest allowlist means every image update rides a hotel roll. Accept that, or allowlist by a signed repository?

## Decisions

- [D Fred] Option O (Arch plus Omarchy configs plus software Hyprland, carrying an unofficial aquamarine patch) or F (Debian plus the X desktop with Omarchy's look). Also:
  - "build it" after the measurement;
  - a session user rather than root;
  - uv and a venv for pip;
  - new template names, not a switch of room-*;
  - the self-serve memory cap.
- [D Toby] Which repo builds the image; the roll window; pool targets per size; the chi-ur viewer test.
- [D Spock/Toby] Q3, the agent network.
