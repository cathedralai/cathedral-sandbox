# Instant desktop: outside research (2 Dec 2026)

Question: how do others get a full Linux desktop sandbox from click to usable pixels in under 1 s, and what does that rule in or out for sealed rooms (containers inside SEV-SNP hotels, Go broker, deny_all, one WebSocket)?

Labels: **C** = vendor claim. **M** = measured (who measured is named). **D** = documented fact or design. **I** = my inference, no direct source.

## Headline

- No product publishes a **measured** click-to-usable-pixels number for a full Linux desktop. Every sub-second desktop claim rests on one of two tricks: snapshot the VM **after** the desktop is up, or hand out an already-running member of a pool.
- Inside an SEV-SNP guest, the VM snapshot trick is not available (no nested KVM, no SNP snapshot or migration upstream). In-guest checkpoint (CRIU, gVisor) works in principle but is not faster than handing out a running room.
- Viewer that fits "one WebSocket, no egress, no GPU, Wayland": **wayvnc with its built-in WebSocket listener + noVNC client**. Runner-up: **Selkies in WebSocket mode**, but its Wayland mode makes its own compositor the host and nests the desktop.

## 1. Products

| Product | Desktop stack and viewer | Start number | Mechanism | Links |
|---|---|---|---|---|
| E2B Desktop | Xvfb + XFCE + x11vnc + noVNC (port 6080). Example template builds at 8 vCPU / 8 GiB | ~150 ms p50, ~300 ms p99 (**M**, competitor Zeroboot's table). 1112 ms median TTI (**M**, ComputeSDK, generic sandbox, not desktop) | Firecracker. Start command "runs once during template build and is captured in a snapshot"; at create "the snapshotted process is already running" (**D**) | [template](https://docs.e2b.dev/template/examples/desktop), [start cmd](https://docs.e2b.dev/template/start-ready-command), [Zeroboot table](https://raw.githubusercontent.com/zerobootdev/zeroboot/main/README.md), [ComputeSDK](https://www.computesdk.com/benchmarks/sandboxes/burst-tti) |
| Daytona | Xvfb + xfce4 + x11vnc + noVNC, started by `computer_use.start()` **after** sandbox create | "<90ms" (**C**, undefined). 562 ms median (**M**, ComputeSDK) | Containers by default, VM class with memory snapshots. The 90 ms excludes desktop start (**I** from the API shape) | [sandboxes](https://www.daytona.io/docs/en/sandboxes.md), [computer use](https://www.daytona.io/docs/en/computer-use), [ComputeSDK](https://www.computesdk.com/benchmarks/sandboxes/burst-tti) |
| Modal | Example: Xvfb + x11vnc + websockify/noVNC, 2 min session start timeout | Memory-snapshot restore ~2.5x faster than container start (**C**). gVisor sandbox boot ~25 ms, ~12 MB overhead (**C**). 643 ms median (**M**, ComputeSDK) | gVisor checkpoint/restore, lazy load; 670k restores/day (**C**) | [mem snapshots](https://modal.com/blog/mem-snapshots), [gVisor post](https://modal.com/blog/modal-gvisor-maintainer), [computer use](https://modal.com/docs/examples/anthropic_computer_use) |
| Fly Machines | n/a (generic VM) | Resume "a few hundred ms" vs cold "~2+ seconds" (**C**, docs). Users: 100 to 250 ms, outliers to 50 s (**M**, community) | Firecracker snapshot on suspend; RAM 2 GB or less; resume "not guaranteed" | [docs](https://docs.fly.io/reference/suspend-resume), [API](https://docs.machines.dev/machines/Machines_suspend), [outlier](https://community.fly.io/t/ridiculously-long-times-for-starting-suspended-machines/26039) |
| Cloudflare Containers | n/a | Docs: cold "1-3 second range" (**C**). New path: median 648 ms, p95 910 ms, p99 1129 ms (**M**, ComputeSDK burst of 100, reported by Cloudflare) | "restores a prepared VM that isn't yet assigned", image pre-cached on host = **pre-booted pool** (**D**) | [architecture](https://developers.cloudflare.com/containers/architecture), [blog](https://blog.cloudflare.com/faster-agent-sandboxes/) |
| Scrapybara | Ubuntu 22.04 desktop + stream | "under 1 second" (**C**); docs 503 on fetch today | "Pre-warmed container pool" (**C**) | [YC launch](https://www.ycombinator.com/launches/MHN-scrapybara-a-computer-for-your-ai), [docs](https://docs.scrapybara.com/ubuntu) |
| Kernel (browsers) | Chromium + openbox/tint; live view noVNC by default, WebRTC (from Neko) opt-in | Cold start "<20 milliseconds" (**C**); openbox/tint "take a few seconds to start-up" | Moved from warm Docker pools to snapshotted Unikraft VMs; standby restore "in milliseconds" (**C**) | [unikernels](https://www.kernel.sh/docs/info/unikernels), [kernel-images](https://github.com/kernel/kernel-images) |
| Browserbase | Browser only | No official number. ~12 s avg (**M**, Browserless); 612 ms median (**M**, Spider) | Not published | [Browserless](https://www.browserless.io/blog/how-fast-is-your-hosted-browser-a-practical-benchmark-for-automation-workloads), [Spider](https://spider.cloud/blog/spider-browser-vs-kernel-browserbase-benchmark/) |
| Orgo | Linux/Windows desktops | "boot in under 500 ms" (**C**), unclear if desktop-ready | Not published | [docs](https://docs.orgo.ai/introduction.md) |
| Morph Cloud | XFCE + noVNC example | Snapshot/branch/restore "<250ms" (**C**); desktop example "within seconds" | VM snapshot | [docs](https://cloud.morph.so/docs/developers) |
| CodeSandbox | Dev VMs | Resume ~200 to 300 ms with lazy memory; clone running VM ~2 s; snapshot resume "within 1 second" (**C**, eng blog) | Firecracker + userfaultfd | [clone](https://codesandbox.io/blog/cloning-microvms-using-userfaultfd), [scale](https://codesandbox.io/blog/how-we-scale-our-microvm-infrastructure-using-low-latency-memory-decompression) |
| Blaxel | Generic sandbox | Resume from standby "<25 ms" (**C**) | Full memory snapshot on idle | [docs](https://docs.blaxel.ai/Sandboxes/Overview) |
| Cua | Linux cloud sandboxes | Boot <60 s; snapshot resume ~1 s (**C**) | Snapshot | [sandboxes](https://cua.ai/sandboxes) |
| Kasm Workspaces | KasmVNC desktops | No start number published | **Session staging** = pre-provisioned pool "to reduce the time it takes for a user to connect" (**D**) | [staging](https://kasmweb.com/docs/1.16.0/guide/staging.html) |
| Anthropic computer-use demo | Ubuntu 22.04, Xvfb, mutter, tint2, x11vnc, noVNC v1.5.0, firefox-esr | No start claim | Plain container | [Dockerfile](https://github.com/anthropics/anthropic-quickstarts/blob/main/computer-use-demo/Dockerfile) |

ComputeSDK independent medians (generic sandbox TTI, undated "latest", read 2 Dec 2026): 72 ms best, Daytona 562, Modal 643, Cloudflare 889, E2B 1112, CodeSandbox 10793. Vendor claims run 5x to 10x below these. [source](https://www.computesdk.com/benchmarks/sandboxes/burst-tti)

## 2. Fast-start methods

| Method | Best published number | Inside SEV-SNP/TDX guest? | Inside a container? | GUI/desktop notes | Links |
|---|---|---|---|---|---|
| Pre-booted pool | Our 234 ms hand-out; Cloudflare 648 ms median incl. network | Yes, it is just running rooms | Yes | Kasm staging, Cloudflare, Scrapybara, Kernel (before snapshots) all use it | [Cloudflare](https://blog.cloudflare.com/faster-agent-sandboxes/), [Kasm](https://kasmweb.com/docs/1.16.0/guide/staging.html) |
| Firecracker snapshot restore | Docs give no latency; Fly "few hundred ms", CodeSandbox 200 to 300 ms; NSDI'20 cold boot to app code <125 ms | **No.** Needs KVM in the guest: "KVM doesn't support nested virtualization within an SEV VM" (Apr 2026 patch). No mainline SEV support; SEVeriFast added SEV boot to a research fork | n/a | Same snapshot restored many times duplicates entropy/IDs; vsock connections closed; network "not guaranteed" | [snapshot docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md), [KVM patch](https://patchew.org/linux/20260409191341.1932853-1-seanjc@google.com/), [NSDI'20](https://css.csail.mit.edu/6.566/2023/readings/firecracker.pdf) |
| Host-side snapshot/clone of the CVM itself | None | **No.** KVM rejects intra-host migration of SNP VMs "until proper SNP state transfer is implemented" (Jun 2026 series); SNP live migration still design work; SNP/TDX reset only landed in QEMU 11.0 because launch CPU state is locked | n/a | n/a | [SNP migration patch](https://lkml.iu.edu/2606.0/04674.html), [KVM Forum 2024](https://kvm-forum.qemu.org/2024/SNP_Live_Migration_KVM_forum_2024_svDwxa3.pdf), [Red Hat reset](https://www.redhat.com/en/blog/confidential-guest-reset-qemu-hypervisor-design-choices-and-approach) |
| Cloud Hypervisor snapshot | Not verified | Not verified for SNP/TDX; same nested-KVM wall applies inside our guest | n/a | n/a | (no source found) |
| Kata VM templating | Boot 0.82 s to 0.50 s (**M**, gist); ~72% memory saved | **No** inside our guest (needs KVM). Shares kernel/agent memory read-only across VMs; docs tell untrusting tenants to avoid it | n/a | n/a | [docs](https://github.com/superfly/kata-containers/blob/main/docs/how-to/what-is-vm-templating-and-how-do-I-use-it.md), [gist](https://gist.github.com/bergwolf/06974a3c5981494a40e2c408681c085d) |
| CRIU (runc/podman) | Wildfly: ~8 s start vs ~4 s restore (**M**, Red Hat) | Yes in principle: guest-kernel feature, no hardware dependency (**I**, no SNP test found) | Yes: `podman container checkpoint/restore` | **Works** for a whole Xvnc + WM + apps tree in PID+IPC namespaces; standalone X apps "not currently supported"; DRM render node and dmabuf C/R still unfinished (AMD, Jan 2025); no documented Wayland compositor C/R found | [CRIU VNC](https://www.criu.org/VNC), [X apps](https://criu.org/X_applications), [DRM proposal](https://lists.freedesktop.org/archives/amd-gfx/2025-January/119440.html), [Red Hat](https://www.redhat.com/fr/blog/checkpointrestore-container-migration), [RHEL docs](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/building_running_and_managing_containers/assembly_creating-and-restoring-container-checkpoints) |
| gVisor checkpoint/restore | Modal: restore ~2.5x faster than cold start; Catalyzer (gVisor-based) <1 ms best case | Yes in principle: systrap platform needs no KVM and is recommended inside VMs (**D**); not tested on SNP (**I**) | Yes, it is a container runtime | Lazy background restore, faulting pages prioritised; connected sockets return ECONNRESET; CPU-feature check on restore. No source for X/Wayland under gVisor C/R | [C/R docs](https://gvisor.dev/docs/user_guide/checkpoint_restore/), [platforms](https://gvisor.dev/docs/architecture_guide/platforms), [Modal](https://modal.com/blog/mem-snapshots) |

Papers:

| Paper | Result | Relevance | Link |
|---|---|---|---|
| DejaView, SOSP'07 | Whole **desktop** session revive: "well under a second and commonly around half a second" cached, "several seconds" uncached; checkpoint downtime ~20 ms for real desktop use | Only paper found with GUI-state restore numbers. OS-level (not VM) C/R of a virtual-display desktop | [PDF](https://www.cs.columbia.edu/~nieh/pubs/sosp2007_dejaview.pdf) |
| Catalyzer, ASPLOS'20 | <1 ms best-case start from checkpoint; `sfork` of a running gVisor sandbox | Fork-from-running beats restore-from-disk | [abstract](https://asplos.hosting2.acm.org/wp/wp-content/uploads/2020/abstracts/paper_5_0.html) |
| REAP, ASPLOS'21 | Snapshot cold start 3.7x faster by prefetching recorded working set | Lazy restore is page-fault bound | [arXiv](https://arxiv.org/abs/2101.09355) |
| FaaSnap, EuroSys'22 | Concurrent paging lets guest run before working set loads | Same | [PDF](https://www.sysnet.ucsd.edu/~voelker/pubs/faasnap-eurosys22.pdf) |
| SEVeriFast, ASPLOS'24 | SEV microVM cold boot 86 to 93% faster | Boot path, not restore; host side | [PDF](https://people.cs.vt.edu/djwillia/papers/asplos24-severifast.pdf) |
| CoFunc, USENIX Sec'25 | Sandboxes inside a shared CVM: up to 60x (SEV) / 215x (TDX) vs Kata-CVM | Validates our "rooms inside a hotel" shape over one-CVM-per-sandbox | [abstract](https://www.usenix.org/conference/usenixsecurity25/presentation/shi-jiacheng) |
| Wallet, NSDI'26 | Nested confidential execution in CVMs; 15 to 93% lower end-to-end latency vs CVM deployments | Same direction | [arXiv](https://arxiv.org/abs/2504.21518) |
| Hecate CCS'22; Nested SEV OSDI'26 | Nested VMs inside SNP guests via VMPLs | Research only; not upstream | [Hecate](https://www.cs.wm.edu/~smherwig/readings/papers/22-ccs-hecate.pdf), [OSDI'26](https://www.usenix.org/system/files/osdi26-takiguchi.pdf) |

## 3. Browser viewers

| Viewer | Wayland | GPU needed | One WebSocket via broker, no UDP | Latency / bandwidth published | First frame on connect | Links |
|---|---|---|---|---|---|---|
| noVNC (client) + x11vnc or websockify | Via any Wayland VNC server (wayvnc) | No | **Yes.** RFB over WebSocket; x11vnc/libvncserver speak WS natively | None. Encodings: tight, ZRLE, JPEG, H.264 | RFB non-incremental request: server sends "the entire contents ... as soon as possible"; no keyframe wait | [noVNC](https://github.com/novnc/noVNC), [RFC 6143](https://www.rfc-editor.org/rfc/rfc6143.html) |
| wayvnc | **Yes**, wlroots screencopy (Sway, Wayfire); ext-image-copy-capture since 0.9; GNOME, KDE, Weston "not supported"; headless sessions supported. Hyprland: community reports only | No (`--gpu` optional) | **Yes.** Built-in WebSocket since 0.7 (`ws` address prefix), so noVNC connects without websockify | None | Same RFB full frame | [README](https://github.com/any1/wayvnc), [man](https://www.mankier.com/1/wayvnc), [releases](https://github.com/any1/wayvnc/releases), [0.9](https://phoronix.com/news/WayVNC-0.9-Wayland-VNC), [Hyprland forum](https://forum.hypr.land/t/remote-desktop-with-hyprland/270) |
| KasmVNC | **No** (X server based; no Wayland mention) | No (DRI3 optional, hw3d off by default) | **Yes**, built-in web server + WebSocket | **M** by Kasm, 1080p video: SW H.264 74% CPU, 14.35 Mbit/s; JPEG/WebP 64% CPU, 33.48 Mbit/s; low quality H.264 1.01 Mbit/s | Image modes immediate; video modes need a keyframe | [README](https://github.com/kasmtech/KasmVNC), [perf](https://docs.kasm.com/docs/reference/kasm-performance) |
| Selkies (current, merged with linuxserver) | **Yes, but** pixelflux "is the compositor" (Smithay, headless); the desktop nests on `wayland-1`. x86 Wayland mode needs AVX2 | No (software x264 / libjpeg-turbo) | **Yes.** "Everything rides one WebSocket"; WebRTC opt-in | No numbers; "60fps" claim (**C**); encoder idles to zero with no motion (**C**) | Keyframe flagged in headers; no first-frame guarantee documented | [protocol](https://docs.linuxserver.io/selkies/developer-guide/protocol/), [pixelflux](https://docs.linuxserver.io/selkies/components/pixelflux/), [repo](https://github.com/selkies-project/selkies-gstreamer), [blog](https://www.linuxserver.io/blog/webtop-4-1-x11-is-dead-and-what-is-selkies-anyway) |
| Guacamole | Only via a VNC/RDP server | No | Yes (WebSocket or HTTP tunnel), but adds guacd + Java tier | guacd ~10 ms per one user capture (anecdote) | Depends on backend | [proxying](https://guacamole.apache.org/doc/gug/reverse-proxy.html), [thread](https://www.mail-archive.com/user@guacamole.apache.org/msg13886.html) |
| Neko | No (X server) | No | **No.** WebRTC media over a separate UDP/TCP mux port (e.g. 59000) that must be exposed; fallback is JPEG over HTTP | None | WebRTC negotiation first | [README](https://github.com/m1k1o/neko), [WebRTC config](https://neko.m1k1o.net/docs/v3/configuration/webrtc) |
| TigerVNC w0vncserver | Yes, via RemoteDesktop/ScreenCast portals + PipeWire (GNOME, KDE, wlroots) | No | Needs websockify | None | RFB full frame | [man](https://tigervnc.org/doc/w0vncserver.html) |

Field report: Helix dropped WebRTC because "Outbound UDP blocked. TURN server unreachable" on enterprise networks; moved to H.264 over WebSocket plus HTTP JPEG fallback. At 1080p a JPEG is 100 to 150 KB vs an H.264 keyframe 200 to 500 KB (**M**, Helix). [blog](https://blog.helix.ml/p/we-mass-deployed-15-year-old-screen)

## 4. Idle RAM and CPU

| Component | Number | Method | Link |
|---|---|---|---|
| OS, no desktop (control) | 427 MiB used | Ubuntu 26.04 VM, MemTotal minus MemAvailable, median of 9 | [computingforgeeks](https://computingforgeeks.com/desktop-environment-ram-usage/) |
| labwc (Wayland compositor) process | 88 MiB; Budgie-on-labwc session PSS 414 MiB, total 806 MiB | Same | same |
| Other compositors / X | kwin_wayland 108 MiB; gnome-shell 268 MiB; xfwm4 36 MiB; Xorg (MATE) 90 MiB | Same | same |
| Lightest full desktop (LXQt, X11) | 745 MiB total, 353 MiB session PSS | Same | same |
| Browsers idle 5 s after launch | Chromium headful 1094 MB, headless 706 MB; Firefox 874 MB; WebKit 590 MB | memory_profiler RSS incl. Python driver; likely overcounts shared pages | [datawookie](https://datawookie.dev/blog/2025-06-06-playwright-browser-footprint/) |
| Kasm per-session presets | Minimum 0.5 core / 768 MB (Firefox only, 1024x768); standard 1.5 core / 2 GB; default 2 cores / 2768 MB | Vendor sizing | [perf](https://docs.kasm.com/docs/reference/kasm-performance), [reqs](https://kasm.com/docs/latest/install/system_requirements.html) |
| E2B | Base sandbox 2 vCPU / 512 MiB; desktop example built at 8 vCPU / 8 GiB | Vendor config | [compute](https://e2b.dev/docs/sandbox/compute), [desktop](https://docs.e2b.dev/template/examples/desktop) |
| Xvfb | No published RSS. Framebuffer is malloc'd and scales with size; 1920x1080x4 B = 8.3 MB (arithmetic) | n/a | [man](https://www.mankier.com/1/Xvfb) |
| Idle CPU | No published idle numbers found. x11vnc polls the framebuffer (XDAMAGE as hint); RFB servers send nothing unless asked; Selkies encoder idles to zero (**C**) | n/a | [x11vnc](https://en.wikipedia.org/wiki/X11vnc), [RFC 6143](https://www.rfc-editor.org/rfc/rfc6143.html) |

Rough room budget for "compositor + VNC + one browser": ~0.5 to 1.3 GB RSS at idle (**I**, sum of rows above, not measured together).

## What this changes for us

- **Nothing beats the pre-booted pool for the click path inside a CVM.** Every sub-second desktop product uses either a VM snapshot taken after the desktop is up (E2B, Fly, Kernel, CodeSandbox) or a pool (Cloudflare, Kasm, Scrapybara). The VM snapshot option is closed to us inside SNP. In-guest C/R (CRIU, gVisor) restores in hundreds of ms at best; DejaView's desktop revive was ~0.5 s warm. That is slower than handing out a room that is already running (234 ms measured).
- **Where C/R could still pay**: refilling the pool faster than a cold create (0.8 to 1.3 s), or parking idle rooms the way Fly, Blaxel and Kernel do. Not on the click path. Any restore-many-times scheme must reseed entropy and unique IDs ([Firecracker](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md), [Modal](https://modal.com/blog/mem-snapshots)).
- **Bake the viewer into the pooled room** (E2B pattern: desktop and VNC "already running"). The click then pays only: hand-out + broker WebSocket open + first frame.
- **Viewer for "one WebSocket, no egress, no GPU"**: wayvnc listening on a `ws` address inside the room, noVNC client served from our front end, broker carries the one WebSocket. No websockify, no GPU, no UDP, and RFB sends the full frame on the first request with no keyframe wait.
- **Runner-up**: Selkies WebSocket mode (one socket for video, audio, input and clipboard; better for video). Cost: in Wayland mode pixelflux is the compositor, so the desktop compositor would run nested inside it, not natively.
- **X11 fallback** if the Wayland path stalls: KasmVNC (one WebSocket, Kasm publishes CPU and bandwidth) or x11vnc + noVNC (what E2B, Daytona, Modal and Anthropic ship).
- **Open check for the Omarchy helper**: wayvnc needs screencopy or ext-image-copy-capture plus a headless output from the compositor; Hyprland support is community-reported only ([forum](https://forum.hypr.land/t/remote-desktop-with-hyprland/270)).

## What this rules out

- **Firecracker, Cloud Hypervisor or Kata microVMs nested inside a hotel**: no nested KVM in SEV guests ([patch](https://patchew.org/linux/20260409191341.1932853-1-seanjc@google.com/)). Nested SNP is research only ([Hecate](https://www.cs.wm.edu/~smherwig/readings/papers/22-ccs-hecate.pdf), [OSDI'26](https://www.usenix.org/system/files/osdi26-takiguchi.pdf)).
- **Snapshotting or cloning the hotel CVM from the host**: SNP intra-host migration is rejected and live migration is not upstream ([patch](https://lkml.iu.edu/2606.0/04674.html), [KVM Forum](https://kvm-forum.qemu.org/2024/SNP_Live_Migration_KVM_forum_2024_svDwxa3.pdf)).
- **Kata VM templating for tenants**: shares memory across VMs, and the docs say untrusting tenants should avoid it ([docs](https://github.com/superfly/kata-containers/blob/main/docs/how-to/what-is-vm-templating-and-how-do-I-use-it.md)).
- **Neko and any WebRTC-only viewer**: needs a UDP/TCP media port or TURN outside the broker WebSocket ([Neko](https://neko.m1k1o.net/docs/v3/configuration/webrtc), [Helix](https://blog.helix.ml/p/we-mass-deployed-15-year-old-screen)).
- **KasmVNC for a Wayland desktop**: X server based ([README](https://github.com/kasmtech/KasmVNC)).
- **Guacamole**: adds a guacd + Java tier and still reaches Wayland only through VNC ([docs](https://guacamole.apache.org/doc/gug/reverse-proxy.html)).
- **CRIU of a GPU-backed Wayland compositor, or of single X apps**: DRM/dmabuf C/R unfinished, standalone X-app C/R unsupported. Only whole Xvnc-session C/R is documented ([CRIU VNC](https://www.criu.org/VNC), [X apps](https://criu.org/X_applications), [amd-gfx](https://lists.freedesktop.org/archives/amd-gfx/2025-January/119440.html)).
- **Quoting vendor sub-100 ms numbers as desktop numbers**: Daytona's "<90ms" excludes `computer_use.start()`, and independent medians are 562 ms (Daytona) and 1112 ms (E2B) for bare sandboxes ([ComputeSDK](https://www.computesdk.com/benchmarks/sandboxes/burst-tti)).
