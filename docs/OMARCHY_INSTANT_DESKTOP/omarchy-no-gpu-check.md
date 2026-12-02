# Omarchy without a GPU: check of Fred's claim (2 Dec 2026)

Artifact: AB#758's NO-GO ("Hyprland cannot start in a sealed room because rooms have no graphics device").
Question: does Omarchy (Hyprland plus Omarchy's configs) need graphics hardware, and can it run in a container with no GPU?
Out of scope: Cathedral hosts, hotels, broker, API (none touched), Quickshell bar, pricing.

## Verdict

- **Fred is right: no GPU is needed.** Hyprland 0.57.2 with Omarchy's own configs ran in an `archlinux:latest` container with no GPU, rendered on the CPU (`llvmpipe`), served a frame over wayvnc and took keyboard and pointer. Omarchy itself detected CPU rendering and turned off animations and blur.
- **But upstream Hyprland needs one DRM device node.** Not a GPU and not a render node: a software KMS node (`vkms`, a stock kernel module) was enough. With no DRM node at all it aborts exactly as AB#758 did, headless backend or not.
- **The current sealed room (gVisor) still cannot run it.** gVisor exposes no DRM, and a passed-through node fails `open()` with ENXIO. AB#758's NO-GO stands for gVisor rooms; its stated reason ("needs a GPU / render node") was wrong. A VM guest can provide the node for free.

## Settings that worked (no GPU)

Container: `archlinux:latest` (amd64), runc, default capabilities, **one device: `--device /dev/dri/card0` from `modprobe vkms` on the VM kernel**. No GPU, no render node, no `--privileged`.

```sh
# host (VM) kernel, once
modprobe vkms                                   # gives /dev/dri/card0, connector Virtual-1, no renderD*
docker run -d --device /dev/dri/card0 archlinux:latest sleep infinity
# in the container
pacman -Syu --disable-sandbox hyprland wayvnc seatd foot python
usermod -aG "$(stat -c %G /dev/dri/card0)" omx  # Hyprland's renderer opens the node itself, not via seatd
SEATD_VTBOUND=0 seatd -u omx -g omx &           # no tty in a container: seat must not be VT-bound
runuser -u omx -- env XDG_RUNTIME_DIR=/tmp/rt LIBSEAT_BACKEND=seatd HYPRLAND_NO_RT=1 \
  OMARCHY_PATH=/opt/omarchy Hyprland -c ~/.config/hypr/hyprland.lua &   # Omarchy's config/hypr
runuser -u omx -- env XDG_RUNTIME_DIR=/tmp/rt WAYLAND_DISPLAY=wayland-1 wayvnc 127.0.0.1 5900 &
```

- Log path it takes: `eglDeviceFromDRMFD: No drm devices found` then `EGL: ... using gbm` then `openRenderNode got drm device /dev/dri/card0`. aquamarine logs `CDRMRenderer(drm): Can't create renderer` (its multi-GPU blitter); non-fatal.
- Renderer, read with Omarchy's own `omarchy-hw-software-rendering --print`: `llvmpipe (LLVM 23.1.5, 256 bits)`. Omarchy's autostart wrote the marker `omarchy-software-rendering` and `hyprctl getoption animations:enabled` / `decoration:blur:enabled` returned `false`.
- Omarchy config (HEAD f0dc841, v4.6.0-rc2) under Hyprland 0.57.2: `hyprctl configerrors` empty.
- Traps hit: Arch `sway` and Debian `Hyprland` carry `cap_sys_nice=ep`, so exec fails EPERM under Docker's default caps (fixed with `setcap -r`); pacman needs `--disable-sandbox` in a Rosetta container; Hyprland's start-up notifications redraw every frame for about 30 s, so idle CPU must be read after they expire (or start via `start-hyprland` and install `hyprland-guiutils`).

## Exact error without a DRM node

Same in every no-node run (Arch 0.57.2 runc, Debian 0.55.2 runc, Debian 0.55.2 runsc), exit 134:

```text
ERR  from aquamarine ]: DRM Backend failed            (runsc: "drm: No gpus in scanGPUs.")
ERR  from aquamarine ]: Wayland backend cannot start: wl_display_connect failed
CRIT from aquamarine ]: Cannot open backend: no allocator available
terminate called after throwing an instance of 'std::runtime_error'
  what():  CBackend::create() failed!
```

- Nested inside a no-GPU parent (sway, `WLR_RENDERER=pixman`): `Wayland backend cannot start: Missing protocols` then the same allocator CRIT (parent has no linux-dmabuf).
- gVisor with `--device /dev/dri/card0`: node is listed, `open()` returns `[Errno 6] No such device or address`, Hyprland logs `drm: No gpus in scanGPUs.` and aborts the same way.

## Measurements

Host: Apple M4 Mac, colima VZ VM, 3 vCPU, 6 GiB, Ubuntu 24.04 kernel 6.8.0-151, Docker 28.4.0, runsc release-20261123.2. n=1 per row. amd64 rows run under Rosetta (CPU inflated); arm64 rows are native.

| Run | Runtime | Result | Socket / first VNC frame | Idle CPU, RSS | Window moving + VNC pulling |
|---|---|---|---|---|---|
| Hyprland 0.57.2, no device | runc, amd64 | abort, exit 134 | none | | |
| Hyprland 0.55.2 (AB#758 package), no device | runc, arm64 | abort, exit 134 | none | | |
| Hyprland 0.55.2, no device | **runsc**, arm64 | abort, exit 134 | none | | |
| Hyprland nested in sway-pixman | runc amd64, runsc arm64 | abort, exit 134 | none | | |
| Hyprland 0.55.2 on vkms | runsc + `--device` | abort (ENXIO) | none | | |
| **Hyprland 0.57.2 + Omarchy configs, vkms** | runc, amd64 (Rosetta) | **PASS**: frame, keys, pointer, reconnect | 1.77 s / 8.35 s | Hyprland 3.0%, 280 MB | Hyprland 56%, wayvnc 1.5%, 6.3 updates/s, 293 MB |
| Hyprland 0.57.2 default config, vkms | runc, amd64 (Rosetta) | PASS | 1.15 s / 5.38 s | 32.7% (notifications still drawing) | 225%, 3.9 updates/s |
| **Hyprland 0.55.2, vkms, default look** | runc, arm64 native | PASS | 0.51 s / 4.12 s | 0.1%, 194 MB; 0.8% with a VNC client | **139%**, wayvnc 2.7%, 12.4 updates/s, 200 MB |
| **Hyprland 0.55.2, vkms, Omarchy software look** (animations, blur, shadows off) | runc, arm64 native | PASS | 0.51 s / 4.15 s | 0.1%, 193 MB | **79%**, 9.9 updates/s, 200 MB |
| sway 1.12 pixman + wayvnc (control) | runc, amd64 | PASS | 0.61 s / 2.04 s | 0.0%, sway 49 MB, wayvnc 59 MB | sway 1.0%, 9.8 updates/s |
| **sway 1.10.1 pixman + wayvnc (control)** | **runsc**, arm64 | **PASS** | 0.52 s / 1.25 s | 0.0%, sway 47 MB | sway 6.7%, wayvnc 6.9%, 24.3 updates/s |

- Other resident processes on the vkms runs: Xwayland 82 MB, wayvnc about 50 MB, foot 11 MB per terminal. Hyprland plus Xwayland plus wayvnc: about 330 MB before apps.
- Output was vkms's preferred 1024x768 at scale 2. A 1920x1080 output costs proportionally more llvmpipe time per frame.
- "First VNC frame" includes my 1 s wayvnc start wait and 0.3 s polling: an upper bound.
- Visual check: `hypr-omarchy/frame-2-reconnect.png` shows Omarchy's gradient border and gaps and the terminal echoing `cathedral-probe` typed over VNC.

## AB#758 as tried (card, PR #585, PR #586)

- Image (#586, merged 6026dba): `debian:trixie-slim` plus `hyprland=0.55.2+ds-1~bpo13+1 wayvnc vncdotool foot`, uid 10001, digest `ghcr.io/cathedralai/hyprland-trial@sha256:41ebe94d...`.
- Env: `XDG_RUNTIME_DIR=/tmp/hyprland-runtime HYPRLAND_NO_RT=1 LIBGL_ALWAYS_SOFTWARE=1`; run 3 added `AQ_TRACE=1`.
- Start: `Hyprland > "$evidence_dir/compositor.log" 2>&1 &` (probe.sh:29). No config, no `start-hyprland`.
- Not set: `AQ_DRM_DEVICES`, `AQ_NO_KMS_REQUIREMENT`, any `WLR_*`. `AQ_BACKENDS` does not exist in aquamarine (its only env reads: `AQ_TRACE`, `AQ_DRM_DEVICES`, `AQ_NO_KMS_REQUIREMENT`, `AQ_NO_MODIFIERS`, `AQ_NO_ATOMIC`, `AQ_MGPU_NO_EXPLICIT`, `AQ_FORCE_LINEAR_BLIT`, `AQ_LIBINPUT_NO_PLUGINS`). `WLR_*` is wlroots only.
- Error: `CBackend::create() failed!`, exit 134, about 32 MB RSS, before any Wayland socket, 3 of 3 rooms on nc-sealed-3.
- **Was headless tried? Yes, implicitly.** Hyprland always requests the headless backend as mandatory (v0.55.2 `src/Compositor.cpp:316-317`); it started. The abort comes later: aquamarine finds no backend with a DRM fd and refuses to continue (`Cannot open backend: no allocator available`). Hyprland reports that start failure with the misleading text `CBackend::create() failed!` (v0.55.2 `Compositor.cpp:340-345`). The probe's `hyprctl output create headless` step was never reached.
- The card's "no DRM render node" cause was marked inferred; it is now reproduced with the log line. The card's "needs a GPU" framing is wrong: a KMS node with no GPU works.

## Primary sources

- **Hyprland** v0.57.2 (11cbc6c): headless mandatory, DRM if available, Wayland fallback (`src/Compositor.cpp:318-345`). Renderer needs a DRM fd: EGL device from it, else GBM on the render node, else the primary node (`src/render/OpenGL.cpp:123-154, 342-366`). 4bb6844b (27 Sep 2026) "render: detect software rendering from the GL renderer": "KMS can be display-only; classify the active GL renderer".
- **aquamarine** v0.16.0 (b77d676): allocator only from a backend with `drmFD() >= 0`, else `Cannot open backend: no allocator available` (`src/backend/Backend.cpp:164-177`). Headless `drmFD()` returns -1 (`src/backend/Headless.cpp:133-134`). Allocators: GBM and DRM dumb only, both need a DRM fd. `AQ_NO_KMS_REQUIREMENT` (added May 2026, ab2b0af) only skips the KMS-capable check for render-only GPUs (`Session.cpp:289`). Same logic in v0.11.0 (`Backend.cpp:174`), the version AB#758 shipped.
- **Hyprland wiki** (eb35ced, 1 Dec 2026): "In a VM, make sure you have 3D acceleration enabled ... otherwise Hyprland will not work" (`getting-started/master-tutorial.md`, last edit 29 Aug 2026). Contradicted by Hyprland's own CI and by this test. `virtual-gpu.md`: with no outputs Hyprland creates `HEADLESS-0`; wayvnc listed as a supported remote server.
- **Hyprland CI**: `nix/tests/default.nix` (f52070e, 27 Jun 2026) runs Hyprland in a QEMU VM with `-vga none -device virtio-gpu-pci` (no virgl flag), and hyprtester drives headless outputs.
- **Omarchy** HEAD f0dc841 (2 Dec 2026, v4.6.0-rc2): Hyprland is mandatory. Session: `Exec=uwsm start -g -1 -e -D Hyprland hyprland.desktop` (`default/wayland-sessions/omarchy.desktop`, `default/splash/login-session`). Configs are Hyprland Lua (`config/hypr/*.lua`, `default/hypr/*.lua`); sway appears only as the boot splash and greeter (`default/splash/session`, `sway.conf`). CPU rendering is supported: `default/hypr/software-rendering.lua` (cfd8106, 4 Nov 2026, "Turn off animations when Hyprland renders on the CPU"), `bin/omarchy-hw-software-rendering`. Omarchy's CI boots a full install with `-device virtio-vga -display none` (`test/ci-vm`, 26 Nov 2026) and comments "CI VMs on software llvmpipe" (`test/shell`).
- **remominor/omarchy-docker** (d502394): Hyprland with a named headless output streamed by Sunshine and NVENC; `runtime: nvidia`, `privileged: true`, and the template says "GPU DRM devices required by Hyprland and Sunshine rendering". Its README treats an llvmpipe renderer as a reachable failure mode, so it starts without NVIDIA EGL but still with `/dev/dri`.
- **BlackFireAlex/omarchy-android** (0f4cee8): `Termux:X11 <- Weston <- Hyprland <- Omarchy Shell/apps` in PRoot. Ships a 3,891-line aquamarine patch that adds SHM, DMA-heap and Vulkan allocators ("Android application sandboxes do not expose a DRM render node ... keeping SHM as the reliable fallback") and a 478-line Hyprland patch adding `HYPRLAND_EGL_SURFACELESS` (`EGL_PLATFORM_SURFACELESS_MESA`). Start script: `weston -B x11 --renderer="$weston_renderer" --shell=kiosk ...` then `Hyprland --config .../hyprland.lua` with `-e AQ_NO_KMS_REQUIREMENT=1 ... -e HYPRLAND_EGL_SURFACELESS=1`; non-Adreno fallback uses `GALLIUM_DRIVER=virpipe` and Weston `pixman`. Patches apply only at their pins, Hyprland 5c9377c (v0.56.1) and aquamarine a79fb21 (v0.14.0); `git apply --check` fails on v0.57.2 and v0.16.0.
- **zweck/omdroid** (904be6b): "An X server embedded in the app hosts cage, cage hosts Hyprland as a nested Wayland compositor". Software mode is "Mesa's llvmpipe rasteriser on the CPU: it needs no GPU node" (`GpuMode.kt`), with `AQ_NO_KMS_REQUIREMENT=1`, `HYPRLAND_SHM_DAMAGE=1`, `HYPRLAND_EGL_SURFACELESS=1`, `GALLIUM_DRIVER=llvmpipe`, `LIBGL_ALWAYS_SOFTWARE=1`, `MESA_LOADER_DRIVER_OVERRIDE=swrast` (`ProotCommandBuilder.kt`). It ships omarchy-android's patched Hyprland, aquamarine and Mesa. Claims about 12% of a core idle (their measurement, one tablet).
- **SimonSchubert/omalauncher** (a01c89c): no Hyprland. The app is its own Kotlin Wayland compositor (`wl_shm`); guest apps render with llvmpipe in software mode. Omarchy look only.
- **fresh3nough/omarchy-pixel**: not found (clone 404, no `gh search` hit).
- Pattern across all ports: none runs stock Hyprland without a DRM node. The two that run Hyprland without one carry the same fork and nest it inside another compositor.

## What this means

- **VM lane:** Omarchy should run with no GPU if the guest has a KMS node: `modprobe vkms` in the guest kernel (Ubuntu ships it in `linux-modules-extra`), or a virtio-vga / virtio-gpu 2D device on the VM. That is Omarchy's own CI recipe. Untested on an SEV-SNP guest; that is the next proof.
- **Sealed gVisor rooms:** stock Hyprland is out. The only route is the omarchy-android fork (SHM allocator plus surfaceless EGL) nested inside a pixman compositor; sway-pixman plus wayvnc works under gVisor (measured above). Not built here: 4,400 patch lines pinned to v0.56.1 while Omarchy HEAD targets 0.57 Lua, so it means owning a Hyprland fork.
- **runc rooms with a host vkms node:** works (measured), but it is a new device grant and not the sealed tier's isolation.
- **Cost:** idle is free; a moving window costs 0.8 to 1.4 cores of llvmpipe at 1024x768 (native arm64). Budget at least 2 vCPU for an interactive Omarchy desktop and more at 1080p. RAM about 330 MB before apps.

## Limits of this check

- Not run on commandcenter: Tailscale showed `cathedral-wsl` offline (last seen 17 days ago). Ran instead in a throwaway colima VM on the Mac (3 vCPU, 6 GiB), since deleted.
- amd64 numbers are under Rosetta; native numbers are arm64 Apple M4, not EPYC.
- Omarchy's Lua configs need Hyprland 0.56 or later, so the Omarchy-config run is amd64/Rosetta only; the native run used Hyprland 0.55.2 with Omarchy's software-look settings.
- Quickshell (Omarchy's bar and launcher), uwsm, systemd user services and `start-hyprland` were not run. Autostart entries for them failed silently.
- n=1 per configuration. The VNC update rate was bounded by my window-move loop, not tuned.

## Cleanup and side effects

- Containers `omx-*`, images, and the colima VM `omarchy-nogpu` deleted. Docker context restored to `default`.
- Inside that VM only: `sudo apt-get install linux-image-6.8.0-151-generic linux-modules-extra-6.8.0-151-generic`, `runsc install`, `systemctl restart docker`. No sudo on the Mac.
- Tailscale was stopped on the Mac; started it to reach commandcenter, stopped it again.
- No Cathedral host, hotel, broker or API touched. No keys used.

## Evidence

`omarchy-no-gpu-evidence/` (kept in the work folder, not in the repo)

- `arch-runc/`: `hypr-plain` (abort, crash report), `hypr-nested`, `sway-control` (frames, input, resources).
- `arch-runc-vkms/`: `hypr-drm` (Hyprland default config), `hypr-omarchy` (Omarchy configs: frames, `gl-renderer.txt`, `configerrors.txt`, `resources.txt`).
- `deb-runc/`, `deb-runsc/`: `hypr-plain` abort under runc and runsc; `deb-runsc/sway-control` (gVisor control PASS), `deb-runsc/hypr-nested`.
- `deb-runc-vkms/`: `hypr-drm`, `hypr-drm-lite` (native numbers). `deb-runsc-vkms/hypr-drm-runsc` (ENXIO abort).
- `omarchy-no-gpu-evidence/scripts/exp.sh` (cases `inv`, `hypr-plain`, `sway-control`, `hypr-nested`, `hypr-drm`) and `omarchy-no-gpu-evidence/scripts/rfb.py` (stdlib RFB client: frame to PNG, pointer and keys, update counter).

## Appendix: GitHub Actions fallback (written, not pushed)

For an x86_64 rerun with real runsc. Not created anywhere.

```yaml
name: omarchy-no-gpu
on: workflow_dispatch
jobs:
  probe:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4          # a bench branch holds bench/no-gpu/exp.sh and bench/no-gpu/rfb.py (copies of the evidence scripts)
      - name: vkms and runsc on the runner VM
        run: |
          sudo apt-get update && sudo apt-get install -y "linux-modules-extra-$(uname -r)" zstd
          sudo modprobe vkms && ls -l /dev/dri
          U=https://storage.googleapis.com/gvisor/releases/release/20261123/x86_64
          curl -fsSLO $U/gvisor.tar.zstd && curl -fsSLO $U/gvisor.tar.zstd.sha512
          sha512sum -c gvisor.tar.zstd.sha512 && zstd -dc gvisor.tar.zstd | tar x
          sudo install -m 755 runsc /usr/local/bin/runsc && sudo runsc install && sudo systemctl restart docker
      - name: build test image
        run: |
          cat > Dockerfile <<'EOF'
          FROM archlinux:latest
          RUN pacman -Syu --noconfirm hyprland wayvnc sway foot seatd python procps-ng grim \
           && setcap -r /usr/bin/sway || true
          COPY bench/no-gpu/exp.sh bench/no-gpu/rfb.py /usr/local/bin/
          RUN chmod 755 /usr/local/bin/exp.sh /usr/local/bin/rfb.py
          EOF
          docker build -t omx .
      - name: runs
        run: |
          mkdir -p ev
          run() { docker run --rm $1 omx bash -c "exp.sh $2; tar cf - -C /ev ." | tar xf - -C ev; }
          run "" hypr-plain                                  # expect abort
          run "--runtime=runsc" hypr-plain                   # expect abort
          run "--runtime=runsc" sway-control                 # expect PASS
          run "--device /dev/dri/card0" hypr-drm             # expect PASS (llvmpipe)
          run "--runtime=runsc --device /dev/dri/card0" hypr-drm   # expect ENXIO abort
      - uses: actions/upload-artifact@v4
        with: { name: evidence, path: ev }
```
