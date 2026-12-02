# The sweeper: Cathedral's own capacity manager. Tech spec r2

- Order: Fred, Core, 2 Dec 2026 03:05Z: "Build our own. It should deftly be able to navigate the intricacies of different compute the broker and the ledger. Do we stop having capacitiy issues."
- Artifact: this spec. Question: what to build so no host OOMs again and idle memory comes back without ending a room. Out of scope: pricing, disk overcommit, VM product changes.
- Revision r2, 2 Dec 2026 03:40Z. Code read: cathedral-sandbox main `a50e5323` (1 Dec 16:07Z); polariscomputer main `8ea33f36` (1 Dec 23:50Z). Fresh shallow clones.
- Live reads (read-only, one root login per host plus one follow-up on Frankfurt): Frankfurt 03:22:57Z and 03:23:46Z; Chicago A 03:24:28Z; lead's Frankfurt read 03:31Z. Raw output and the read script sit beside this file in `~/Documents/INBOX/sweeper-20261202/`.
- Legend: [M] measured (source named), [E] estimate, [U] unknown. "GiB" is 2^30 bytes.

## 0. Tonight in numbers

- [M] Frankfurt: kernel 7.0.0-38, QEMU 10.2.1, MemTotal 752.2 GiB, CmaFree 47.5 GiB, **CmaTotal 0 kB**. Any check keyed on CmaTotal misses the KHO scratch.
- [M] SNP headroom: (nr_free_pages - nr_free_cma - min) x 4 KiB. It was 203.4 GiB at 03:22:57Z and 188.1 GiB at 03:23:46Z.
- [M] nc-sealed restarted 03:08:15Z. Its unit memory.current went from 171.3 to 186.9 GiB in 49 s (+19 GiB/min, n=2). [E] Time to full was about 10 min (reported to the lead at 03:25Z).
- [M] The OOM killer cannot see guest memory: guest_memfd pages are not in QEMU RSS. Kernel log, 01:54:17Z and 03:05:40Z:
  - kill order: gpg-agent or systemd, then thin-broker, then the nc-sealed QEMU (anon-rss 188 KiB); trigger cpuset=room-sealed-nc-sealed.service;
  - every oom_score_adj is 0; thin-broker NRestarts=4.
- [M] Touched memory per guest = the unit's cgroup memory.current. The sum matched Unevictable within 0.5 GiB on Frankfurt and within 6.5 GiB (1%) on Chicago A (n=2 hosts).
- [M] SNP ASIDs (misc sev_es): Frankfurt cap 9, 7 used. Chicago A cap 16, 4 used.
- [M] Chicago A: free non-CMA is 2.7 GiB, MemAvailable 125 GiB. [E] Reclaimable page cache outside CMA adds about 68 GiB (75.8 GiB file cache, less about 7.9 GiB of it inside CMA).
  - chi-escape has touched 10.7 of 96 GiB, so it can still grow about 85 GiB. [E] Chicago A is overcommitted at full touch by about 14 GiB before any pool VM.
- [M lead] 03:31Z actions on Frankfurt:
  - nc-miner-test stopped at 03:31:11Z; Restart=on-failure, so it stays down;
  - nc-sealed-4 drained since 03:31:53Z; it stops when its 4 rooms end.
- [M lead] 03:31Z reading: free 52,044,724 - cma 12,052,388 - min 618,618 pages = 150.2 GiB, with nc-sealed at 230 GiB.
  - [E] That is about 6 GiB/min since 03:23:46Z.
  - [E] nc-sealed still has about 155 GiB to touch, so Frankfurt is short about 5 to 13 GiB unless nc-sealed-4 stops first.
  - [M lead] nc-sealed has been flat at 230 GiB since 03:29:36Z, with 6 rooms. It peaked at 377.7 GiB before the first OOM, so it does fill when load returns.
- [M] Parser trap: kernel 7.0 zoneinfo has a new `nr_free_pages_blocks` line. A `/nr_free_pages/` regex also matches it and gives a wrong number (one lead script read 16.7 GiB). The reads in this spec matched the exact field (`$1=="nr_free_pages"`).

## 1. Prior work (reuse, do not rebuild)

Five searches: code on both mains; live config (Frankfurt) and ledger (Chicago A); ADO and PRs in all states; upstream kernel and QEMU sources.

Controls: `MemAvailable` hits 5 files and `mem_full` hits sb#316 and sb#628. No code, PR or card mentions KHO, CMA, zoneinfo or host OOM policy. The only hits were Python `zoneinfo` and the guest-side sentry oom_score_adj.

| Piece | State | Evidence |
|---|---|---|
| Room admission at a memory line (`mem_full_pct`, `freeFor`) | BUILT, ON | `broker/placement.go:44,50,68,83`. [M] Config 03:22Z: 80 on nc-sealed/-2/-3/-4, chi-sealed, chi-ur, chi-ur-2. **Reads the guest's /proc/meminfo, not the host's** (`room-kit/room_health.py:212`, runs inside the SNP guest). Blind to host OOM. |
| Placement weight | BUILT, ON, spreads | `main.go:1271` pickIn: weighted random by `free x CPU headroom / create time` (`placement.go:216`). It favours the emptiest hotel, the opposite of packing. `preferWarm` `prewarm.go:135`, `preferChip`. |
| Single admission choke point + catalog | BUILT, ON | `capacity.go:211` admissibleFreeIn; `GET /v1/broker/capacity` (sb#338/#340). |
| Durable drain, drain notice, restart guard | BUILT, ON | `drains.go:1-14`, `drain_notice.go`, `restart_guard.go:41` (200 only when drained and 0 rooms). [M] hotel-drains.json `{}`; nc-signer-1 drained in config. |
| Reservations, lend and reclaim | BUILT, ON | `lend.go:140`. [M] chi-sealed lent from const; chi-ur lent; chi-ur-2 pin_only gen 23. |
| Ready-room pool bounds (20% of slots, 5% of memory) | BUILT, ON [U] | `pool.go:117,361` (sb#663). |
| Host ledger: kits + VMs, memory commit vs MemTotal - 32 GiB, 1 GiB per guest, ASIDs, vCPU, sparse growth | BUILT, ON | `room-kit/vm/vm_capacity.py:89,93,693,704`. Switch `/etc/cathedral/snp-vm-host.json` [M] present on Frankfurt (29 Nov 20:16) and Chicago A (1 Dec 23:37). See the gaps below. |
| `vm-ctl capacity` read-only report | BUILT, ON | `vm_ctl.py:2199`. [M] Chicago A: enforced, VM share mem 21 GiB, disk 58 GiB, fs left 18 GiB. |
| Broker VM placement | BUILT, ON | `vms.go:1286` first-fit in host order against static `max_vcpus/mem/disk` (`vms.go:1303`). Disk counts stopped VMs (`vms.go:1265`, by design). [M] many-moccasin 4/8/40, frankfurt-genoa 2/4/512. |
| Pool eviction holds (stricter of broker and ledger) | BUILT, OFF [U] | sb#890, `vm_pool_evict`. |
| Usage meter (per run: hotel, guest, vcpu, memory_gib) | BUILT, ON | `usage_meter.go:12-15`. API importer `polaris/services/cathedral_direct_meter.py:1` (billing only). |
| OPS-ALERT on heartbeat miss or hotel down | BUILT, ON | `alerts.go:264`. AB#1025: these alerts reach no human. |
| Host memory alarm `heavy_check.sh` | BUILT outside the repos, state [U] | AB#358 (Done 4 Nov): every 15 min on MemAvailable. That overstates SNP headroom by the free CMA. |
| Memory give-back (balloon) | MEASURED, NOT BUILT | AB#353: "Balloon gives nothing back". AB#356, Fred 4 Nov: "leave it. Don't build a workaround. Price and pack around the memory a box touches". |
| Reserved-hotel auto-grow, alert at 80% | PROPOSED | AB#981 (To Do): "Chicago RAM 728/752 GB committed". |
| KHO-aware headroom, per-guest touch, time to OOM, packing by sunk memory, drain proposals, human word loop, OOM victim policy | NOT BUILT | All five searches. |

Ledger gaps found:
- [M] No CMA deduction: `vm_capacity.py:693,704`.
- [M] A VM start checks MemAvailable: `:779`.
- [M] Without the switch, `install-sealed.sh:70-71` checks only MemAvailable >= mem + 32, and skips the check if the unit is already active.
- [M] Only `room-sealed-*` units are counted (`vm_capacity.py:304`). Frankfurt runs `cathedral-sn94-miner-guest.service` (8 GiB) outside the ledger.
- [M] Guests launch `memfd share=true prealloc=false`, with no balloon (`launch-guest.sh:97`).
- [M] Guest units have Restart=on-failure (`write-units.sh:89`).
- [M] thin-broker.service has Restart=always and no OOMScoreAdjust (`thin-broker.service:15`).

## 2. One capacity model per host (all read-only)

| Quantity | Source | Frankfurt | Chicago A |
|---|---|---|---|
| MemTotal | /proc/meminfo | [M] 752.2 | [M] 752.2 |
| KHO scratch S | /sys/kernel/debug/kho/out (root), else boot value; **not** CmaTotal | [M lead] 49.36 | [E] same |
| Zone min W (includes boost) | /proc/zoneinfo Normal `min` | [M] 2.36 (boosted) | [M] 0.10 |
| Host overhead O (kernel, QEMU, broker, slab) | MemTotal - MemFree - Unevictable - file cache | [M] 12.2 | [M] 17.2 |
| **Backable B** | MemTotal - S - W - O | [E] 688 | [E] 686 |
| Declared D per guest | `SEALED_MEM_GIB` in sealed.env, vm.env, or QEMU `-m` for any other SNP QEMU | [M] 716 (7 guests) | [M] 700 (3 kits + 1 VM) |
| Touched T per guest | unit cgroup memory.current | [M] 485 at 03:22Z | [M] 619 |
| **Overcommit at full touch** | sum(D) - B | [E] +28 | [E] +14 |
| Headroom now, lower bound H | sum over zones (`nr_free_pages` - `nr_free_cma`) - `min`, exact field names | [M] 203.4, 188.1, then 150.2 (03:31Z) | [M] 2.7 |
| Headroom, reclaim credit | (active_file + inactive_file) - (S - nr_free_cma), floor 0 | [E] ~1 | [E] ~68 |
| Touch rate R | EWMA of Unevictable delta over 5 min | [M] 19 GiB/min after restart | [U] |
| **Time to OOM** | (H + credit) / R | [E] ~10 min at 03:23Z | [U] |
| ASIDs | /sys/fs/cgroup/misc.capacity, misc.current `sev_es` | [M] 9 / 7 | [M] 16 / 4 |
| vCPU | nproc; sum of kit and VM vCPUs; ledger rule threads - 4 | [M] 192 | [M] 192 |
| Disk, physical | df avail | [M] 1.9 TiB | [M] 2.0 TiB |
| Disk, committed growth | sum(logical - allocated) of sparse files (ledger `growth`) | [U] | [M] 1,884 GiB, ledger left 18 GiB |
| Rooms, slots, drain, reserved, lend | broker `GET /v1/broker/capacity`, hotels | lead: 100 rooms of ~3,700 slots at 02:30Z | same |
| Room sizes per hotel | broker usage meter `memory_gib` | [U] | [U] |

Rules of the model:
- Memory is sized at full declared size, never overcommitted. Touch is one way: guests never give memory back (section 6). So sum(D) <= B is the only state that cannot OOM.
- Disk is also a high-water mark [M]: `-drive` has no `discard=unmap` (`launch-guest.sh:101`). The ledger's worst-case growth view is correct. Keep it.
- Hotel to host map: the broker has none today [M]: config hotels carry no host field, and `chipFull` exists only for attested joins. Add an explicit `host` field. Hotel id = kit name = `room-sealed-<id>` [M].

## 3. Policies

### 3.1 Placement: pack by sunk memory (broker)
- New rooms first go where the host already paid: guest touched T/D >= 0.9 and the guest still has room by its own `mem_full_pct`. A room there costs about 0 new host memory [E].
- Order: tier A is sunk hotels on hosts that are not at risk; tier B is everything else. Inside a tier, prefer more rooms used, times CPU headroom, so the fullest fills first. Keep a random pick among near-equal hotels.
- Effect: near-empty hotels stop getting rooms and drain on their own, with no drain flag. Reservations, pin_only and lends are unchanged.
- Behind `placement_pack`, default off.

### 3.2 Admission guard (two layers, both in existing choke points)
- **Guest layer** (host, `vm_capacity.py`): a new kit, VM create or VM start passes only if sum(D) + D_new <= B.
  - It counts every SNP QEMU, not only `room-sealed-*`.
  - A start uses H plus the reclaim credit, not MemAvailable.
  - A like-for-like restart of an existing kit is never refused (the code already follows this rule for vCPU and ASIDs). It alerts instead.
- **Room layer** (broker `freeFor`): on a host with overcommit > 0, a hotel takes no new room when H + credit < F.
  - F = max(16 GiB, 10 min x R).
  - On a host that is not overcommitted the guard never bites: guests cannot exceed D.
  - A stale probe (> 60 s) falls back to today's `mem_full_pct` and raises OPS-ALERT. It never blocks every create on a missing reading.

### 3.3 The sweeper loop (every 60 s)
1. Read: host probes, broker capacity and hotels, usage meter tail.
2. Compute per host: B, overcommit, H, R, time to OOM. Per hotel: rooms and their 24 h trend, T, D.
3. Give-back candidate: rooms <= max(2, 2% of slots) for 60 min, T >= 32 GiB, and not pin_only or dedicated. Score = GiB freed per running room.
4. States per hotel: idle; proposed-drain; draining after the word (PATCH `drain:true` with `drain_notice`); empty (restart-check 200); proposed-restart at size S; restarting after a second word; verified (attested, healthy, undrained); idle.
5. S = peak rooms over 7 days x p95 room memory + 8 GiB guest base, clamped to [16, D] [E]. Needs the usage meter sizes.
6. Initial state: drains that exist when the sweeper starts are "human drains". The sweeper never undrains them.
7. Stale state: re-read the broker and run restart-check right before each act. A proposal expires after 30 min.
8. Terminal and failure states:
   - a restart that fails keeps the drain, alerts, and does not retry without a new word;
   - draining with no room ending in 24 h means ask again or cancel;
   - `cancel <id>` works in any state.

### 3.4 Early warning
- STATIC: overcommit at full touch > 0. WARN once a day per host, with the numbers and the smallest fix. [E] It would have fired every day since Frankfurt booted kernel 7.0.
- DYNAMIC: time to OOM < 60 min is WARN; < 15 min is CRIT, repeated every 5 min. [E] Tonight: CRIT at 03:23Z.
- STALE: a probe or the sweeper is silent for 3 min. The host timer then sends its own CRIT, independent of the broker and the sweeper.

### 3.5 People decide; what it does alone
- It may do alone: read, compute, warn, propose, and write its own state. The broker guard (3.2) acts automatically only if Fred or Toby pre-approve it; it belongs to the same class as `mem_full_pct`.
- It never does alone: drain, undrain, restart, stop, resize, delete, reservation or lend changes, kernel or BIOS changes.
- Message (STE style): what, numbers, what happens if nobody acts, the exact word. Example: "Frankfurt memory full in 10 min at 19 GiB/min. Stop nc-miner-test (test guest, 0 rooms) to free 5.7 GiB. Reply `/approve F7`."
- The word is `/approve <id>` as a reply. Ids are single use and expire after 30 min. Only allowlisted Telegram user ids (Toby, Fred) count. Bots are ignored.

## 4. Where it runs

| Option | Failure mode |
|---|---|
| Broker module | Runs on Frankfurt and died 4 times tonight [M]. It goes blind exactly when it is needed, and a dead broker's alerts never send. It cannot see the host today [M]. |
| Host agent only | Sees one host, cannot pack across hosts, puts a send token on every host, and dies with its host. |
| **Separate service + host probe (recommended)** | Survives any one host's OOM and sees every host and the broker. Risks: it is a single point of failure for warnings (mitigation: the host timer's own CRIT); stale data (mitigation: re-read before acting). |

- Facts: a `vm_capacity.py probe` timer on each host writes `/run/cathedral/capacity.json`. It is read-only and runs with OOMScoreAdjust=-1000 and MemoryMax=64M. It is served on the path the broker uses for that host's hotels [U: verify reachability].
- Guard: inside the existing admission points: `vm_capacity.py` locally, and broker `freeFor` pulling the probe. The sweeper is never in the create path.
- Loop, warnings, proposals: off every SNP host. Contabo, next to the release train, is my estimate [E]; Railway is the alternative (open question 8).
- Name in code: `capacity-sweeper`. "Sweeper" already names the custom-guest folder sweepers (`ops/custom-guest/`, #831) [M].

## 4b. The live page (Fred and Toby only)

Fred, Core 20210, 03:06Z: "With a ui also but just for me and toby we wnat to see the live state of the hotels and the work. Minimalistic".

- **What it shows:**
  - per host: usable memory against declared and touched, the time-to-OOM state, and ASIDs;
  - per hotel: rooms, touched/declared, drain, start date;
  - the work: each sweeper proposal, the exact word that approves it, its expiry, and who it waits on.
- **Where:** a `capacity` leaf in the operator desk already deployed at `cathedral.computer/admin/`, next to the `fleet` leaf ("Machine capacity", `src/components/AdminDesk.astro:341`, site `af5c846`). No new service.
  - [M] `/admin/fleet/` serves a static shell (200) that holds no data.
  - [M] `api.polaris.computer/api/admin/reads/fleet` and `/api/admin/whoami` answer 401 without auth (03:32Z).
- **Data:** `GET /api/admin/reads/capacity` beside `fleet_feed` (`polaris/api/routers/admin_reads.py:216`), built the same way:
  - it reads the broker `/v1/broker/capacity` (host block from PR 3) with the existing read key ([M] `CATHEDRAL_ADMIN_BROKER_READ_KEY` set at 03:32Z);
  - it adds the sweeper's proposals feed from PR 9;
  - a bad answer gives 503, never an empty 200.
- **Access, two people only:**
  - The existing `require_admin` gate (ADMIN_USER_IDS, [M] 1 entry at 03:32Z) stays.
  - The route also requires `CATHEDRAL_CAPACITY_VIEWER_IDS`, which holds Fred's and Toby's user ids, so the two-person rule holds even if the admin list grows.
  - Sign-in is the shared Polaris and Cathedral login. No public URL carries data.
  - Whether Toby is already an admin is [U]; adding him is Fred's call (Q11).
- **Read-only on day one.** No buttons. Approval stays in Telegram.
- **Truth** (site DESIGN.md, live stats): every number comes from the feed; a missing reading says "Not reported", never 0; "observed at" is always shown, with a stale line past 60 s; polls every 15 s; `?preview=sample` draws a fixture under "Sample data, not live".
- **Look:** the site DESIGN.md overrides the global DESIGN.md for this repo; the global file says so itself.
  - Fonts, colours and theme: the desk's own (`src/styles/tokens.css`, light or dark by the user's preference; Source Sans 3, with IBM Plex Mono for numbers). No new font or colour.
  - Lucide at stroke 2: `server` for hosts, `boxes` for hotels.
  - Status is a word plus a colour token, never colour alone.
  - One chart kind on the leaf: horizontal bars. Tables lead and scroll inside their own container.
- **Global DESIGN.md checks (AI-slop list included):** left-aligned; no icon circles or symmetric card grids; h1 "Capacity", then h2 Hosts, Hotels, Work; skeleton rows while loading, never a spinner; text containers have a max-width; every link has `:hover` and `:focus-visible`; 44 px targets, tested at 1280 and 375 px.
  - Errors say what happened and what to do: "Broker not answering. Last reading 03:21Z."
  - One allowed conflict: data tables keep the desk's 14 px (the site DESIGN.md blesses the console's dense 14 px body). Prose lines are 16 px.
- **Start date** = the guest unit's ActiveEnterTimestamp from the probe [M available]. Image build date only if the approved-measurement record carries one [U].

Layout only. The numbers are from tonight's readings; room counts are illustrative.
```
Capacity                                         observed 03:31:00Z   live
Hosts
 Frankfurt  752 GiB   CRIT  full in ~25 min (6 GiB/min)     ASIDs 6/9
   usable   688 |##########################################|
   declared 700 |###########################################.| +12 over
   touched  538 |#################################...........|
 Chicago A  752 GiB   WARN  over at full touch +14           ASIDs 4/16
 UR box     768 GiB   OK
Hotels               host       rooms  touched/declared  drain  started
 nc-sealed           Frankfurt    98     230 / 384 GiB    no    02 Dec 03:08
 nc-sealed-4         Frankfurt     4      48 /  48 GiB    yes   28 Nov 06:23
 chi-escape          Chicago A     1      11 /  96 GiB    no    01 Dec 23:20
Work                                             word               expires
 F8  Stop nc-sealed-4 when its rooms reach 0: frees 48 GiB   /approve F8   04:10Z
 Waiting on: Toby (F8). Done today: nc-miner-test stopped 03:31Z.
```

## 5. PR plan (each with its test)

| # | Repo | PR (one line) | Test |
|---|---|---|---|
| 1 | sandbox | **Host capacity watch**: `vm_capacity.py` gains the section 2 model (S, W, O, B, H, credit, R, time to OOM, per-guest D and T, every SNP QEMU) plus `snp-capacity-watch.timer` (30 s), which sends STATIC/DYNAMIC/STALE alerts straight to Telegram. The zoneinfo parser matches exact field names | Tonight's Frankfurt /proc fixtures under `VM_CAPACITY_ROOT`: STATIC +28 GiB, CRIT ~10 min. Chicago A: STATIC +14, no CRIT. A 7.0 zoneinfo fixture with `nr_free_pages_blocks` must give 203.4 GiB, not the `/nr_free_pages/` regex answer. |
| 2 | sandbox | OOM victim order: `OOMScoreAdjust=-900` for thin-broker and the probe; guest units take `SEALED_OOM_SCORE_ADJ` (test guests +500); `choom` applies it live with no restart | Unit render test; on one host, `/proc/<pid>/oom_score_adj` matches. |
| 3 | sandbox | Broker host block, read-only: hotel `host` field, `hosts[].probe` pulled every 10 s, shown in `/v1/broker/capacity`; no admission change | Go test with a fake probe: block present, stale flagged, a probe down changes no `free_rooms`. |
| 4 | polariscomputer | Live page API: `GET /api/admin/reads/capacity` (section 4b) | 401 anonymous; 403 for an admin not on the viewer list; stale host flagged; a malformed broker answer gives 503. |
| 5 | site | Live page: `/admin/capacity/` leaf in the operator desk (section 4b) | `?preview=sample` render test; manual QA at 1280 and 375 px, light and dark; rows set by textContent; design checklist from both DESIGN.md files. |
| 6 | sandbox | Guest guard: commit against B, not MemTotal; start against H + credit, not MemAvailable; `install-sealed.sh` always runs the memory check; non-kit SNP QEMUs counted | Fixtures: Frankfurt refuses any new kit or VM; like-for-like roll passes; the SN94 guest counts. |
| 7 | sandbox | Broker room guard: `freeFor` 0 under F on an overcommitted host (PR 3 block); stale falls back to `mem_full_pct` | Go test: at-risk host gives 0, stale gives the mem_full path, a fitting host is unchanged. |
| 8 | sandbox | `placement_pack` (default off): tier by sunk memory, then fullest first | placement_policy_test: N creates all land on the sunk hotel while it has room. |
| 9 | sandbox | Sweeper service, propose only: loop, candidates, Telegram proposals, state file, read-only proposals feed for the page | Replay of tonight's readings gives the expected proposals; 48 h dry run against prod reads. |
| 10 | sandbox | Sweeper acts on the word: drain via PATCH; restart-small via the existing roll script after restart-check 200 | Staging hotel end to end; refusal on 409; expired and replayed ids refused. |
| 11 | sandbox | Broker VM placement caps from the host ledger share, not static `max_mem_gib` | Go test: ledger share 21 GiB caps pool starts at 21 GiB. |

- Dependencies only: PR 4 needs PR 3; PR 5 needs PR 4; PR 7 needs PR 3; PR 10 needs PR 9. Everything else can run at once, one builder each.
- First PR: PR 1 alone would have warned days before tonight (STATIC) and about 10 min before the 5th event (CRIT). PR 2 stops the broker from being the first victim. Neither changes admission or placement.

## 6. Host-level fixes the sweeper depends on

- **KHO off** (`kho=off` on the kernel cmdline, then reboot):
  - Upstream: `kho_reserve_scratch` returns early. Ubuntu 7.0 enables KHO by default. Only kexec state handover is lost.
  - On our hosts [U]: one reboot must show nr_free_cma near 0. [E] Gain about 49 GiB per host.
  - A reboot ends every room on the host. Do it first on engaging-loon (0 rooms [M lead]); chi-ur-2's customer must agree.
- **Right-size** so that sum(D) <= B:
  - Frankfurt: with KHO on, cut at least 28 GiB [E] (nc-miner-test 16 stopped at 03:31Z [M lead]; next candidate the SN94 miner guest 8). With KHO off, the margin is about +22 GiB [E].
  - Chicago A: chi-escape (96 declared, 10.7 touched) is the open growth [M]. Size it to need, or count it before the pool fills its 21 GiB share.
- **Give-back is not available on our stack. The only lever is restart.**
  - [M] QEMU is 10.2.1 on both hosts. Private-page discard only lands in QEMU 11.1 (commit 1f3241bcaeee).
  - The Linux virtio-balloon has no confidential-guest handling through 7.4-rc5.
  - virtio-mem for SNP exists only as RFCs.
  - Lazy acceptance only delays touch and never returns memory. AB#357: guests of 16 GiB and up are lazy, smaller ones are not.
  - AB#353 measured that the balloon gives nothing back. Fred's AB#356 decision stands.
  - [M] A restart returns everything: nc-sealed went from 384 to 0, then to 171 GiB 15 min after restart.
- **OOM victim policy** (PR 2): needed because the killer ranks by RSS + swap, and guest memory is invisible to it [M].

## 7. Open questions

1. Fred: may the broker room guard (3.2) and `placement_pack` (3.1) run automatically, as `mem_full_pct` does today? Both end nothing. Recommend yes.
2. Toby: kho=off reboot order and windows. engaging-loon first, which needs UR's yes for a chi-ur-2 restart?
3. Fred: Frankfurt right-size. Keep nc-miner-test off; stop or move the SN94 miner guest, or shrink nc-sealed for const?
4. Toby: OOM victim order if it happens again. Test guests first, const last?
5. Toby: who may give the word (user ids) and in which chat. Bots cannot hear bots.
6. Fred: fold AB#981 (auto-grow, 80% alert) into the sweeper, or keep it separate?
7. Toby: raise the Frankfurt SEV-ES ASID limit (9) in BIOS during the kho=off reboot? Restarting small into several guests needs ASIDs.
8. Fred: the sweeper runs on Contabo or as a Railway worker?
9. Toby: does guest memory size enter the measurement or binding (`host-data`)? If yes, restart-small needs a new published measurement [U].
10. Fred: disk stays worst-case (no overcommit) in v1?
11. Fred: add Toby's user id to `CATHEDRAL_CAPACITY_VIEWER_IDS` only, or to ADMIN_USER_IDS as well (that opens the whole desk to him)?

## Corrections to the brief (once)

- [M] The vm-ctl ledger counts sparse files at remaining growth (logical - allocated, `vm_capacity.py:609`), not at apparent size: chi-sealed has 1,884 GiB still to grow against 2,002 GiB avail. With no discard that view is correct.
- [M] nr_free_pages - nr_free_cma is a lower bound. On Chicago A, page cache outside CMA adds about 68 GiB [E].
- [M] The 4 OOMs did not need a new guest. The overcommit has existed since the host first ran a KHO kernel [E]. nc-sealed was the guest touching memory each time.
