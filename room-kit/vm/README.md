# Customer VM host runtime (AB#991, AB#999)

Long-lived sealed customer Linux VMs on an AMD SEV-SNP host: a persistent disk,
the customer's SSH key, explicit start, stop, reboot and delete. Same pattern as
the sealed hotel unit (`../sealed/launch-guest.sh`, `write-units.sh`, `host-net.sh`).

**VMs are SEV-SNP only.** There is no plain KVM mode and no flag for one.
`launch-vm.py` builds every argv through `snp_qemu.snp_argv`, which always has
the `sev-snp-guest` object (policy `0x30000`, `kernel-hashes=on`), and checks it
again before QEMU runs. Off by default, on three switches: the broker refuses a
VM create (409 `vm_runtime_not_sealed`) unless the host is sealed and declares
`snp_vm_runtime`; `create` refuses (`snp_vm_host_disabled`) and every launch
refuses (exit 78) unless the host file `/etc/cathedral/snp-vm-host.json` exists
and lists the VM's bundle.

## Files

| File | Role |
|------|------|
| `vm-ctl.sh` (`vm_ctl.py`) | The control command. One JSON line on stdout per call. |
| `vm_capacity.py` | The host admission ledger across VMs and sealed hotel kits (AB#999). |
| `launch-vm.py` | `ExecStart` of `cathedral-vm-<name>.service`, as the VM's user: QEMU in the foreground, exit 75 on a guest reset, 0 on a poweroff. `--print` shows the argv. |
| `snp_qemu.py` | The SEV-SNP argv lines and their property check, shared with `ops/custom-guest/launch-custom-guest.py`. |
| `vm-gates.sh` (`vm_gates.py`) | Pre-launch gates and the host change gate (spec 8.3): `check <name>` before every start and launch, `enforce` on the enforce tick. Exit codes in `vm_gates.py`. |
| `vm-net.sh up\|down\|check vm.env` | Tap /30 owned by the VM user, NAT out, SSH port forward, isolation. |
| `vm.env.example` | What `create` writes per VM. |
| `vm_mailbox.py` | The mailbox disk: slots, records, the body pre-scan and strict parsers (re-wrap). |
| `vm_measure.py` | Sealed VM launch values: identity document, measured cmdline, HOST_DATA, expected measurement; bundle manifest. |
| `build-bundle.sh`, `bundle.env.example` | Recipe for one sealed VM bundle: base root, kernel and modules, manifest. |
| `verify_vm.py` | The customer's verifier, run on their own machine: one SSH connection, a fresh challenge, the SNP report checked against their bundle and identity. `pin` also keeps the recovery key, chip and host key locally. |

## Use

```
# once per host: the bundle at $VM_ROOT/bundles/<id>/ and /etc/cathedral/snp-vm-host.json (mode 0644):
# {"version": 1, "cpu_family": "genoa", "bundles": ["<id>"], "default_bundle": "<id>",
#  "sev_snp_measure": "/opt/vm-measure/bin/sev-snp-measure"}
sudo ./vm-ctl.sh create vm1 --vcpus 2 --mem-gib 4 --disk-gib 40 --ssh-key-file key.pub --ssh-port 22001
sudo ./vm-ctl.sh authorize vm1 <paid_through_unix> <generation>
sudo ./vm-ctl.sh start vm1                  # ssh -p 22001 cathedral@<host>
sudo ./vm-ctl.sh reboot|stop|status vm1
sudo ./vm-ctl.sh list | enforce
sudo ./vm-ctl.sh cancel vm1 <generation>    # close a run in any state (see Execution history)
./vm-ctl.sh history vm1 <generation>         # read only, works after delete
sudo ./vm-ctl.sh rebundle vm1 --generation G --expect-revision N --op-id <32 hex> --to <B2>
sudo ./vm-ctl.sh rewrap vm1 --generation G < answer.json   # the answer on stdin only
sudo ./vm-ctl.sh create pool1 --vcpus 2 --mem-gib 4 --disk-gib 20 --ssh-port 22002 --pool --assignment-key <64 hex>
sudo ./vm-ctl.sh assign pool1 --generation 1 < assign.json  # running pool VM: slot 4, then the ack
sudo ./vm-ctl.sh delete vm1 --confirm vm1   # the only command that removes the disk
sudo ./vm-ctl.sh capacity [--broker-max-vcpus N --broker-max-mem-gib N --broker-max-disk-gib N]
```

`VM_ROOT` (default `/srv/cathedral-vms`) and `SYSTEMD_UNIT_DIR` (default
`/etc/systemd/system`) can be set in the environment. Exit codes: 0 ok,
2 invalid request, 3 authorization refused, 4 unpaid, 5 no such VM or conflict, or no room on
the host (`{"error": "host_capacity", "resource": ...}`, see Host admission), 10 to 18 a
pre-launch gate (`start`, `vm_gates.EXIT`), 19 stale bundle selection, 20 bundle
incompatible and 21 selection committed but not synced (`rebundle`), 1 other. A refusal may carry a `reason` token. Callers map a
refusal by its exit code and `error` token together, per command.

## What a VM is

- `$VM_ROOT/<name>/` (root, 0700): `vm.env`, `vm-identity.json` (immutable: VM id, salt,
  first-boot key, base root hash), `launch.json` (bundle, identity sha256, expected
  measurement, HOST_DATA; `status` returns them), `root.raw` (sparse, `--disk-gib`, all
  zero until the guest formats it), `mailbox.raw` (1 MiB), `authorization.json`,
  `stop.json`, `run/` (the two QMP sockets). `root.raw`, `mailbox.raw` and `run/` belong
  to the VM's user; everything else stays root's.
- One system user `cvm-<slot>` per VM, made at create and removed at delete. QEMU runs
  as it (no `-runas`), with groups `kvm` and `cvm-sev` (a udev rule gives `cvm-sev` rw on
  `/dev/sev`).
- `cathedral-vm-<name>.service` (spec r2 8.2, the dedicated unit's confinement): root
  steps (`+`) load KVM, wait for `/dev/kvm`, check `paid_through` and the start line,
  run the pre-launch gates (`vm-gates.sh check`), bring the link up with a tap the VM
  user owns. Each runs through `nsenter --mount=/proc/1/ns/mnt`: a `+` step keeps the
  unit's mount namespace, so without it `check-paid` sees no `authorization.json` and
  refuses every start as `generation_closed`. `TemporaryFileSystem=/srv:ro` (and
  `$VM_ROOT` when it is elsewhere) hides every other VM and kit; `BindReadOnlyPaths`
  gives back the kit code, the bundle, `vm.env` and `vm-identity.json`, `BindPaths` the
  two disks and `run/`. `Restart=on-failure`, at most 5 starts in 15 min,
  `RestartForceExitStatus=75`, `RestartPreventExitStatus=78`. Enabled while it should
  run, so it returns after a host reboot.
- Reboot is a relaunch (`-no-reboot`): a guest reset ends QEMU, the launcher exits 75
  and systemd starts it again in the same generation; `vm-ctl reboot` asks the guest to
  power off, waits up to 60 s, then restarts the unit. Neither adds a history line. A
  `vm-ctl reboot` cut after the powerdown leaves `reboot-pending.json`, and its retry
  relaunches the same paid, open generation.
- QEMU starts paused (`-S`); the launcher lets the guest run (`cont`) only after it
  listens for QMP events, so no poweroff or reset goes unseen.
- Root's QMP commands (`stop`, `reboot`, the unit's `ExecStop`) connect as the VM's
  user from inside `run/`, so a link put there reaches nothing that user cannot.
- Pre-launch gates (`vm-gates.sh check`): `start` runs them after the paid check and
  before the start line, so a refused start bills nothing; the unit runs them again, so
  a host boot, a crash restart and a guest reboot pass them too; `reboot` runs them
  before the powerdown, so a host that would refuse the relaunch leaves the VM running.
  A gate refusal is the gate's own error and exit code (10 to 18; 17
  `sev_platform_changed`, 18 `sev_state_unavailable`), which the broker answers with 502
  `vm_host_refused`, the VM kept stopped. Any other gate answer refuses as
  `gates_failed`, exit 1. The enforce service runs `vm-gates.sh enforce` after the
  credit cutoff: a SEV change refuses new starts and leaves running VMs alone.
- Network: guest `.2` on its own /30 in 10.216.0.0/16, NAT to the internet,
  no access to private ranges or to this host, and one way in: the host's
  `--ssh-port` forwarded to guest port 22.

## Credit cutoff (polariscomputer#2290 rules 3, 5, 6)

- `authorize` is idempotent and monotonic: an older generation is refused, the
  same generation may only keep or raise `paid_through`, a newer one replaces.
  The file is written atomically.
- `start` and the unit's `ExecStartPre` refuse when `now >= paid_through`.
- `stop` disables the unit, asks the guest to power off (QMP, up to 60 s),
  stops the unit, prints `stopped_at`, and closes the generation: that run can
  never start again, so a resume needs a fresh generation.
- `start`, `stop` and `reboot` take `--generation N` (the broker always sends it):
  a call for any other run than the current one is refused (exit 3,
  `stale_generation`) and changes nothing, so a delayed Stop of an old run
  cannot stop the new one.
- `cathedral-vm-enforce.timer` runs `enforce` every 30 s: any running VM past
  `paid_through` is stopped (reason `paid_through`) and keeps its disk. It
  also restores a running VM's link rules after a firewall reload. None of
  this needs the API or the broker.

## Execution history (AB#992)

One durable fact per run for billing settlement: when it started, or proof it never did.
Spec: `docs/VM_EXECUTION_HISTORY.md` (H1 to H9).

- `$VM_ROOT/.history/<name>.jsonl`, mode 0600, outside the VM directory (the leading dot cannot match
  a VM name), append-only, one flock per append. Every
  line is fsynced (file and `history/`) before anything that depends on it. `delete` keeps it,
  and `create` refuses a name that has one.
- Lines: `tracked_from` (first line, written under the VM lock by the first command after the
  upgrade: 1 for a new VM, else `generation + 1`), `start`, `close`. Each start and close line
  carries `wall_us`, `boot_id`, `mono_ns` and `synced` (kernel NTP state from `adjtimex`).
- `start` writes the `start` line before `systemctl enable` or `start`. The unit's
  `check-paid` refuses a launch when the current generation has no `start` line, or has a
  `close` line, or when the journal is corrupt (`history_corrupt`), so a reboot relaunch cannot skip
  any of them. A VM with no journal at all (from before the upgrade) is not gated. Every path that
  decides from the journal (`start`, `stop`, `cancel`, `check-paid`, `history`) fsyncs the file and
  directory first, so it never acts on a line a power loss could drop.
- A durable `close` line is authoritative. Every command that decides something first
  raises `closed_generation` to the highest close line.
- `authorize G'` over an open G: exit 3 `generation_open` if the unit is active (tracked or
  not) or G was started, else G is closed as never started (reason `superseded`).
- `stop` first runs `disable` and `stop` on the unit whatever it looks like (a queued start job is
  cancelled), verifies it inactive (`stop_failed` otherwise), and only then touches history, so
  the credit cutoff never depends on history I/O. It appends the `close` line first (reusing one if present), then writes
  `authorization.json` and `stop.json` from it, so every retry returns the same `stopped_at`.
- `cancel <name> <G>` is idempotent and closes G in any state: above the authorized
  generation it is fenced, the authorized one is stopped (reason `cancelled`). It returns
  `{name, generation, closed, stopped_at, close_reason}`; a repeat returns the same record.
  Cancelling above a started generation is refused (`generation_open`).
- `history <name> <G>` (no lock): closed G at or above `tracked_from` answers
  `{generation, closed, started_at, stopped_at, tracked_from, close_reason, history: "v2"}`.
  `started_at` is ISO 8601 with microseconds and `Z`, or null when the run never started, and is a
  conservative lower bound: never later than real execution. Same boot: the lesser of
  `close.wall_us - close.maxerror_us - ceil(elapsed_us / 0.9995)` and
  `start.wall_us - start.maxerror_us`, where `elapsed_us` comes from `boot_ns`
  (`CLOCK_BOOTTIME`, which counts suspend) and 0.9995 covers a clock 500 ppm slow.
  Different boots: `start.wall_us - start.maxerror_us`. `started_at_error_us` is the
  total subtracted. `maxerror_us` is `adjtimex` `.maxerror`; a line used must be `synced` with
  `maxerror_us` present and at most 1 s, else `history_unknown`. Exit 3 `history_open` while G is
  open; exit 3 `history_unknown` for G below `tracked_from`, a corrupt file, a missing first line,
  an untrusted clock or an unbounded start.
- A final line with no newline is a torn write: readers ignore it and the next writer cuts it.

## Host admission (AB#999, VM spec r2 section 9)

One SNP host shares memory, disks, SNP ASIDs and threads between the sealed hotel kits and the
VMs. `vm_capacity.py` counts both. It runs only while the VM host switch
`/etc/cathedral/snp-vm-host.json` exists (also the VM3 host config: without it no VM is created,
and `install-sealed.sh` behaves as before).

- **Rollout:** turn the switch on only while no kit install is running on the host. An install
  that started before it has no record and no install lock, so the ledger would count that kit
  by its unit alone until its next install.

- **Kits:** every `room-sealed-<name>.service` unit file, enabled or not, and the env file on its
  `ExecStart` line, wherever `SEALED_DIR` is. A `-net` unit is skipped only when it is exactly the
  check unit `write-units.sh` writes (`Type=oneshot`, `ExecStart=<dir>/host-net.sh check <env>`),
  and a `-escape` unit only when it is exactly the fresh slot supervisor
  `scripts/escape_slots/write-escape-units.sh` writes (`Type=simple`, `ExecStart=/usr/bin/python3 -I
  <SEALED_DIR>/escape-slot/supervise_escape_slot.py --sealed-env <SEALED_DIR>/sealed.env`): it runs
  no guest, only stops and starts its kit's own unit, which is counted. Any other unit, whatever
  its name, is a kit and must parse. Plus the kits being installed:
  each install of a kit records `/var/lib/cathedral-snp/kits/<name>.<install id>.json` before
  its build. Counted by name, each size the larger of the unit and every open record. A kit that
  is removed must have its records removed too. A unit, env file or record that cannot be read (missing, a line that is not
  `KEY=value`, a size only a shell could read) refuses every create and start: resource
  `kit_unaccounted`.
- **One install of a kit at a time:** with the switch on, `install-sealed.sh` holds
  `/run/lock/cathedral-kit-<name>.install.lock` from its assess step to its exit (unlocked by its
  EXIT trap). A second install of the same kit stops at once; it does not wait.
- **Rolls:** `assess-kit` prints the install id; the install's record holds the larger of the
  running build and the replacement. When the new guest's measurement matched (after
  `systemctl enable`), `commit-kit --install-id <id>` drops every open record of the kit: the
  guest now runs from the current `sealed.env`. An id with no open record is refused (exit 1).
  Any other exit (refused for live rooms, a failed build, a crash) keeps the record, because the
  env may already be copied while the old guest runs; the exit step logs its id, and `capacity`
  lists each kit's `open_installs`.
- **A stale record** may be removed only after the kit's guest has restarted from the current
  `sealed.env`, or by the next confirmed install. Right after a failed install the running build
  is still the old one.
- **Data-volume reset:** reserved before `data.raw` moves (`assess-kit --install-id <id>
  --data-reset`). The fresh `data.raw` is charged its own new size. `data.raw.prev` is detached
  and cannot grow, so it counts only the blocks it holds (already out of `df` avail) until it is
  removed. A roll that is not confirmed puts the volume back; it is then charged the larger of
  its own growth and the replacement's size while that install's record stays.
- **VMs:** every `vm.env`, in any state.
- **Extra SNP guests:** an SNP guest that is neither a kit nor a VM (the SN94 miner guest)
  counts only when the host file declares it:
  `"extra_snp_guests": [{"unit": "cathedral-sn94-miner-guest.service", "mem_gib": 8, "vcpus": 4}]`.
  `unit` is a plain `.service` name (lowercase letters, digits, `.`, `_`, `-`), listed once, and
  not a `room-sealed-` or `cathedral-vm-` unit; `mem_gib` and `vcpus` are positive integers, the
  guest's QEMU `-m` and `-smp`; an entry holds exactly these three keys. A declared guest counts
  its memory (plus the overhead), its vCPUs and one ASID in the commit while systemd says its
  unit is enabled or active (an enabled guest stopped for maintenance keeps its room, as a stopped
  kit does); only a unit proven disabled and inactive counts nothing; an unknown unit state keeps
  its room. It owns an ASID in the live check only while its unit is active. An entry that does not parse, or a host file that is not JSON, refuses every create,
  start and kit install (`kit_unaccounted`). A guest the file does not declare is never guessed:
  its ASID still refuses every start (`asid_unaccounted`). The other VM tools ignore the key.
- **create** (commit), exit 5 on the first resource that does not fit:
  - `memory`: kits + VMs + declared extra guests + this VM, each plus `VM_GUEST_OVERHEAD_MIB`
    (default 1024), plus a 32 GiB reserve, at most `MemTotal` less the CMA pages of
    `/proc/zoneinfo` (the KHO scratch of Ubuntu 7.0 kernels, which SNP guest memory cannot use; the
    VM share is cut the same way);
  - `disk`: on this VM's file system, `df` avail less the remaining growth of every sparse file on
    it (VM disks, kit `scratch.raw` and `data.raw`: full size less allocated) less this VM's full
    size, at least the reserve (the largest `SEALED_MIN_HOST_FREE_GIB` of a kit on that file
    system, and `VM_MIN_HOST_FREE_GIB`, default 64);
  - `asid`: one per kit, running or not, one per VM, one per declared extra guest, and this one,
    at most `misc.capacity sev_es`;
  - `vcpu`: kits + VMs + declared extra guests + this VM at most threads less 4.
- **start** (live): `MemAvailable` at least the VM, its overhead and the reserve; the disk rule
  without adding the VM again; the commit rules above; and `misc.current sev_es` at most the
  running kits, the active declared extra guests and the VMs that hold compute (else
  `asid_unaccounted`: an ASID the ledger does not count). A start of a running VM is not checked again. The check runs before the history start
  line, so a refused start bills nothing.
- **Custom-guest hosts:** create always refuses (resource `custom_guest_host`) on a host with
  `/etc/cathedral/custom-guest.allow`, a `custom-guest.hold` marker in a kit's `SEALED_DIR` or in
  `/srv/sealed-hotel-*/`, or a launch folder `/srv/custom-guest/<hotel>/[inbox/|staging/]cg-*`.
- **Lock:** `/run/lock/cathedral-snp-capacity.lock`, held only from the check to the record:
  create until `vm.env` is written, start until the unit is enabled, the kit install until its
  record is written. `stop`, `enforce`, `cancel` and `delete` never take it.
- **`capacity`** (read only): kits, VMs, host figures, each file system's growth and reserve, and
  the VM share left after the kits. With the broker's `max_vcpus`, `max_mem_gib` and
  `max_disk_gib` for this host it checks they fit that share (exit 1 when not): the broker's
  static maxima must stay at or under it.
- The broker maps exit 5 `host_capacity` to 409 `no_vm_capacity`; other exit 5 answers stay 502.

## Broker access

For an `authorized_keys` forced command:

```
command="/opt/cathedral/room-kit/vm/vm-ctl.sh --from-broker",restrict ssh-ed25519 AAAA... broker
```

`SSH_ORIGINAL_COMMAND` must hold only letters, digits, spaces, `.`, `_`, `-`;
it is split on spaces, never passed to a shell, and only the public
subcommands are allowed. `create` takes the customer key on stdin (no
`--ssh-key-file`) and the host's default bundle unless `--bundle` names another
enabled one. `capacity` is allowed with no arguments (the broker's pool eviction reads the ledger with it); the broker's maxima flags are for operators.

## Sealed VM bundle and launch values (AB#999, PR VM1a)

`create` writes the identity and the launch values below; the launcher recomputes the
cmdline and HOST_DATA from the identity on every launch.

- **Bundle:** one directory addressed by `sha256(manifest.json)`: `OVMF.amdsev.fd`,
  `vmlinuz`, `initrd.cpio.zst` (the VM initrd, PR VM1b), `base-root.raw` (ext4 plus its
  dm-verity tree after the data), the two `packages.lock` files and `manifest.json`
  (schema `cathedral.vm.bundle/v1`, canonical JSON, every file's sha256 and size, the
  cmdline template, CPU family and model, policy `0x30000`, QEMU, kernel and initrd
  versions, snapshot, verity root hash). `build-bundle.sh` builds the base root and the
  kernel from one pinned snapshot (its release, `-updates` and `-security` pockets), then
  writes the manifest. The reference build is `.github/workflows/vm-bundle-build.yml`:
  two lanes on fresh hosted runners, with the pinned static `mke2fs` and `veritysetup`,
  and a summary that publishes only when every file is byte-identical across the lanes.
- **Base root pin (AB#1022):** `base_root_pin.json` fixes the base root, so a later bundle
  (a kernel or init fix) shares it and a VM can `rebundle` to it (`base_root_differs`
  otherwise). While it is `pinned`, both lanes build with its `source_date_epoch` instead of
  the commit time, and the summary publishes only a base root whose bytes, lock, verity root
  and data bytes are the pin's. The `bundle.env` step also fails when the snapshot, the base
  lock or the base-root recipe is not the pin's: `recipe_sha256` covers the functions of
  `build-bundle.sh` that build it, `BASE_PKGS`, the static tool inputs and mmdebstrap
  (`scripts/vm_bundle_build_summary.py recipe` prints each input). The byte check is the gate;
  the recipe check only fails earlier and names the input. The pin today is the base root of
  run 47076220990, the first with upstream rclone v1.76.0 (noble's 1.60.1 sent x-amz-acl, which Hippius refuses; AB#1142). A new base root (new snapshot, lock or recipe) means a
  new pin and a new first bundle: set `status` to `unpinned`, run the workflow, and commit
  the pin that its summary prints.
- **Identity:** `vm-identity.json` (schema `cathedral.vm.identity/v1`): `vm_id`, a random
  salt, the first-boot SSH key and the bundle's base root hash. Written once at create.
  `create`'s answer, `status` and `list` carry it as `identity_document`, the file's exact
  text (the customer's input to `verify_vm.py`; its sha256 is `identity_sha256`), or `null`
  when the file is not the one `launch.json` names. It is not secret: the salt and the key
  are the customer's own.
- **Cmdline:** the bundle template with `cathedral.vm=<sha256 of vm-identity.json>`, so
  every VM has its own launch measurement. It masks every getty, the emergency, rescue
  and debug shells, and the guest agent.
- **HOST_DATA:** `sha256(b"cathedral-vm-v1\0" || sha256(vm-identity.json))`: 64 hex in a
  report, base64 for QEMU `host-data=`.
- **Measurement:** `sev-snp-measure 0.0.12 --mode snp` (requirements/vm-measure.txt) over
  digest-checked private copies. Every VM runs QEMU `-cpu EPYC-v4`, on Genoa and Turin
  alike (Toby, 27 Nov 12:19Z: until the tool supports Turin); a manifest naming another
  model is refused. Only the model's CPUID signature (family, model, stepping) is
  measured, not its feature set: EPYC-v1 and EPYC-v4 give one digest. The guest checks
  its features itself (VM1b).

```
vm_measure.py identity --bundle B --vm-id vm-0123456789ab --ssh-key-file key.pub --out vm-identity.json
vm_measure.py launch --bundle B --identity vm-identity.json --vcpus 2 --cpu-family genoa
vm_measure.py check-bundle B
```

Shared vectors: `tests/fixtures/vm_measure_v1.json` (identity, cmdline, HOST_DATA, five
measurements) for the VM init (VM1b) and the verifier (VM2).

## Verify a VM (AB#999, PR VM2)

The customer runs `verify_vm.py` on a machine they trust, with their own bundle
directory, their `vm-identity.json` and the AMD root fingerprint they trust for the CPU
family (spec r3 6.4). It opens one SSH connection to the VM (no user config, agent, mux or
proxy; an empty known_hosts; ed25519 host keys only), runs
`sudo -n /run/cathedral/bin/cathedral-attest <challenge>` there, and checks the report:

| Check | Refusal code |
|---|---|
| the identity names the SSH key you gave at create (`--create-key`, default `<--ssh-key>.pub`), before any connection | `identity_key_mismatch`; no readable key: `create_key` (exit 2) |
| bundle and identity agree (CPU family, base root) | `bundle_cpu_family` (exit 2), `identity_bundle_mismatch` |
| report version 3, 4 or 5 (2 has no CPUID: refused) | `report_version` |
| CPU family, and the exact CPUID its floor is approved for | `cpu_family_mismatch`, `cpuid_unapproved` |
| ARK pin, ASK and VCEK from AMD KDS, validity, CRL, report signature | `amd_chain` |
| REPORT_DATA = `sha512(b"cathedral-vm-report/v1\0" \|\| challenge \|\| sha256(host key blob))` | `report_data_mismatch` |
| POLICY `0x30000`, VMPL 0, VCEK signer with the chip key not masked | `policy`, `vmpl`, `signer` |
| every component of the four TCBs at or above the floor | `tcb_floor` |
| MEASUREMENT and HOST_DATA equal `vm_measure.py launch` over their files | `measurement_mismatch`, `host_data_mismatch` |
| when this identity has a pin: the same SSH host key and CHIP_ID as pinned | `host_key_changed`, `chip_id_changed`; an unsafe pin store: `pin_store_invalid` (exit 2) |

Floors: Turin `1a:02:01` at `fmc=1,bl=3,tee=3,snp=8,ucode=118` (D 10.4); Genoa `19:11:01`
at `bl=12,tee=0,snp=30,ucode=88`, the current sealed floor, to confirm at the first Genoa
live proof. `--min-tcb` may only raise a floor.

```
verify_vm.py verify --bundle B --identity vm-identity.json --vcpus 2 --cpu-family genoa \
  --ark-sha256 "$AMD_ARK_SHA256" --host <host> --port <ssh port> --ssh-key ~/.ssh/id_ed25519
```

`AMD_ARK_SHA256` is the SHA-256 of the AMD root certificate (ARK) for the VM's product,
`Genoa` or `Turin`. Fetch AMD's chain yourself and compute it locally; never take it from
the VM, the report or the API. The chain is the ASK, then the ARK:

```
curl -fsS -o chain.pem https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain   # or .../Turin/cert_chain
awk '/BEGIN CERTIFICATE/{n++} n==2' chain.pem | openssl x509 -outform DER | openssl dgst -sha256 -r
```

It should equal the pin for that product in `broker/amd_chain.go` (Genoa `4c6598d1...`,
Turin `1f084161...`); a mismatch is a reason to stop, not to pick one.

One JSON line: `PASS` (exit 0), `FAIL` with a code (exit 1, the VM's evidence was refused)
or `ERROR` with a code (exit 2, the check could not run). The guest side of the command
(path, user, output) is PR VM1b's to confirm; the constants sit in one block at the top.

### Pin (spec r3 7.5)

Run `verify_vm.py pin` once, after first login, with the same flags. On the same SSH
connection it runs `cathedral-attest <challenge> && cathedral-vm recovery show`, so the
recovery key R is printed only after the guest's attest command succeeded. It keeps a pin
only when every verify check passed, ssh exited 0, and the guest's recovery record names
your identity's `vm_id` and `identity_sha256` and the CHIP_ID of the verified report
(`recovery_identity_mismatch`, `recovery_chip_mismatch`, `recovery_invalid` otherwise).
A host key comes only from a run that exited 0: OpenSSH writes an accept-new key before it
checks the key exchange signature.

The pin is `${XDG_DATA_HOME:-~/.local/share}/cathedral/vm-pins/<identity sha256>.json`
(`--pin-dir` to choose another): canonical JSON, schema `cathedral.vm.pin/v1`, with R,
`vm_id`, `identity_sha256`, CHIP_ID, the SSH host key and the time. The directory is 0700 and
the file 0600, created exclusively and never through a link; a pin that is a link, not
yours, or open to others refuses (`pin_store_invalid`). R is never printed. Pinning again
with the same values is a no-op (`unchanged`); other values refuse `pin_exists` and leave
the pin as it was. VM6 re-wrap reads R with `load_pin`.

### A premade VM: v2 identity (AB 1033, VM GA spec r6 2.4, r5 3.9)

The identity picks the path. A v1 identity takes the checks above, unchanged; a v1 identity
with any flag below is refused (`identity_version`, exit 2). A v2 identity names a slot key
and no SSH key, so `--create-key` and `pin` are refused for it (`identity_version`,
`pin_v2`). Flags for v2:

- `--slot-proof FILE`: the `cathedral.vm.slot-proof/v1` bytes you got at claim (required).
- `--ssh-keys FILE`: your public keys, one per line (default `<--ssh-key>.pub`).
- `--front-measurement HEX`: a front build you accept, from the published production list;
  repeat for several (required: no list, no check).
- `--front-ark-sha256 HEX` (default `--ark-sha256`), `--front-ark-crl FILE` (default
  `--ark-crl` when the front runs on the VM's family, otherwise fetched live).

| Check | Refusal code |
|---|---|
| the proof: canonical, exact fields, at most 32768 bytes and 6 objects deep | `slot_proof_invalid` |
| both statements signed by the receipt key the front's binding names | `slot_proof_signature` |
| the slot key statement names your identity's assignment key; the assignment and its statement name your VM and identity | `slot_proof_identity` |
| the assignment is signed by that key | `assignment_signature` |
| its `authorized_keys` equal your `--ssh-keys`, canonical, byte for byte | `assignment_keys_mismatch` |
| the front: `verify_receipts.verify_attestation` with the AMD chain (binding, REPORT_DATA, no debug, no migration agent, no `cathedral.debug=1`, MEASUREMENT on your list, TCB floor of its generation), then current certificates and the CRL | `front_attestation` |
| the guest names your assignment as installed in this launch | `assignment_not_installed` |
| the live report: every v1 report check, with REPORT_DATA v2 = `sha512(b"cathedral-vm-report/v2\0" \|\| challenge \|\| sha256(host key blob) \|\| assignment sha256)` and HOST_DATA v2 | the v1 codes |
| the ack: installed, your assignment, this SSH host key | `ack_invalid`, `ack_mismatch` |
| the ack's report: every v1 report check over the ack REPORT_DATA | `ack_` plus the v1 code |
| the ack's CHIP_ID and REPORT_ID equal the live report's (this launch) | `ack_chip_mismatch`, `ack_stale` |

The last five rows check the answer of the one SSH connection; the rest run before it. The output names what it
does not prove: a second instance of the same launch (keep the SSH host key it shows and
refuse any other), disk freshness, erasure of the slot key, and what ran before the claim.

## Rebundle (AB#999, PR VM6 host side; spec r3 7.5 step 1)

A VM moves to another bundle (a kernel fix) only with its customer: the new measurement
derives a new disk key, the guest finds its root `locked`, and the customer's tool wraps
their pinned recovery key to the guest's offer (`rewrap`, below). A restore is the
same command with `--to` the old bundle.

**`rebundle <name> --generation G --expect-revision N --op-id X --to B2`**, all four
required. `launch.json` holds `bundle_selection_revision` (0 when absent; `status` returns
it) and `selection_ops`, the last 64 applied requests with their results. Every accepted
rebundle adds exactly 1 to the revision, also one whose `--to` is the current bundle.

Under the VM lock, in this order:

1. **Retry:** `X` in `selection_ops` with the same G, N and B2 returns its stored result
   (the state right after it) and changes nothing in `launch.json`. The same `X` with any
   other field: `stale_selection`, exit 19, reason `op_id_reused`.
2. **Generation fence:** G is the current generation, closed (or 0 for a VM never
   authorized), and the unit is stopped; else `stale_generation`, exit 3, reason
   `not_current`, `generation_open` (an authorized run that never started is cancelled
   first) or `unit_active`.
3. **Revision fence:** N is `bundle_selection_revision`; else `stale_selection`, exit 19.
4. **B2 can start here:** the host file reads (as create and start's gate read it), B2 is
   enabled in it, its manifest is its id, it is built for this host's CPU family, it has a
   verified build for this host's QEMU and kernel and the VM's vCPUs (or the VM is a canary;
   the `vm_gates.py` helpers start uses), and it carries the identity's base root. Else
   `bundle_incompatible`, exit 20, reason `host_config_invalid`, `bundle_not_enabled`,
   `no_bundle`, `cpu_family_differs`, `no_verified_build` or `base_root_differs`. Start runs
   its gates again.
5. **Apply:** B2's launch values (the expected measurement; the identity and HOST_DATA do
   not change), the revision + 1 and the request are written in one rename of
   `launch.json`, the commit point. Then `vm.env` `VM_BUNDLE`, the unit's bundle bind and
   `daemon-reload` follow, and `selection-synced.json` records the revision.

Refused requests are not recorded. A retry whose `X` has left the last 64 is evaluated as
new and refused by the revision fence. A cut before the commit changes nothing; a cut after
it is finished by the retry or by the next `start`, which derives `vm.env` and the unit from
`launch.json` before its gates read `VM_BUNDLE`. A sync step that fails after the commit
(for example `daemon-reload`) exits 21, `selection_committed_sync_failed`, not 1: the change is
committed, and the same `X` again finishes it. Until then `check-paid` refuses every launch
(`selection_unsynced`, exit 3). The marker exists because a cut between the unit write and
`daemon-reload` leaves a right file and a stale systemd. **A caller retries any failure it
cannot read as a refusal (a lost answer, exit 21, any broker 5xx) with the same `X`.**

## Re-wrap: rewrap and the mailbox (AB#999, PR VM6 host side; spec r3 7.5)

**The mailbox** (`mailbox.raw`, 1 MiB, owned by the VM user; `vm_mailbox.py`, vectors in
`tests/fixtures/vm_mailbox_v1.json`): the status record at 0 and the offer at 64 KiB, written by
the guest; the answer at 128 KiB, written by the host. A record is `CVMMBX1\0`, a kind byte, a
4-byte big-endian body length, the body's sha256 and a canonical JSON body (at most 64 KiB minus
the 45-byte header; 4096 bytes for the answer).

- **Read:** magic, kind, length bound and sha256; a mismatch is a torn read. `status` and `list`
  read each slot once (a torn slot is empty there); only `rewrap`, under that VM's lock, reads
  the offer again, 5 times 200 ms apart. Then a bounded pre-scan refuses any nesting before the parser runs, and the keys
  must be exactly the schema's, each with its type and length. Any failure, of any exception
  type, is an empty slot: it never fails `status`, `list` or another VM.
- **Host access:** the VM directory (root's, 0700) opened with `O_DIRECTORY|O_NOFOLLOW`, then
  `openat(dirfd, "mailbox.raw", O_NOFOLLOW)` (`O_RDONLY` to read, `O_RDWR` to write, never
  `O_CREAT`), then `fstat` on the open file: a regular file of 1 MiB, one link, owned by the VM
  user, else `mailbox_invalid` (exit 3) and nothing is touched. The VM user owns the bytes, not
  the entry, and the checks run on the descriptor that is used.
- **`status`** (only for a sealed VM) shows `vm_state` and `guest_status` from the status
  record and, while the unit runs, `rewrap_offer` (the offer and its `offer_sha256`, the sha256 of
  its body). All of it is guest data: the broker and the API pass it on, the customer's tool
  verifies it.

**`rewrap <name> --generation G`**, the answer on stdin (step 4), never an argument: the
broker's argument check allows 64 characters. The envelope is canonical JSON of at most 4096
bytes with exactly `schema`, `offer_sha256`, `epk`, `nonce`, `ct` (`invalid_rewrap_answer`,
exit 2). It is written only while G is the current, open generation (`stale_generation`,
`generation_closed`) and the unit is active, and only for the offer now in the offer slot:
`no_rewrap_offer` or `rewrap_offer_changed`, exit 3. One `pwrite` of the answer slot, then
`fsync`; the same answer again is not written again (`"written": false`).

## Pool VMs: create --pool and assign (premade VMs, AB 1033; VM GA spec r6 2.1, 2.2)

**`create --pool --assignment-key K`** makes a VM whose identity is v2: it names the slot's
Ed25519 assignment key K (64 hex) and no SSH key (`--ssh-key-file` or a key on stdin:
`invalid_option`). `launch.json` carries HOST_DATA v2. The keeper authorizes and starts it as any
VM; its guest boots with no login key and waits (status `vm_state` `waiting`).

**`assign <name> [--generation G]`**, the assign record body on stdin only (at most 16384 bytes).
Under the VM's lock, so vm-ctl is the one host writer of the mailbox: the VM must be a pool VM
(`not_a_pool_vm`), running (`not_running`), its guest's live status `waiting`
(`guest_not_waiting`, with `guest_state`: spec r6 R3, nothing is written), the assignment must name
this VM and identity (`assignment_mismatch`, exit 2) and be the one it took, if any
(`already_assigned`). Then slot 4 is written body first, header last, and `assignment.json` (root,
0600) keeps its sha256. Without the lock, slot 5 is read every 10 ms for `VM_ASSIGN_ACK_WAIT`
(5 s, R9): `ack_timeout` (exit 1; the same body again writes nothing and waits again),
`assignment_refused` or `assigned_other` (exit 3), or the answer with `assignment_sha256`,
`written`, `host_key_sha256` and `ack_b64`. The host checks shape and binding; the guest checks the
signature.

Status of a pool VM adds `assignment` (spec r5 5.2): `state`, `assignment_sha256` and `matches`
(the ack names the stored assignment), read from slot 5 now. Advisory: verify_vm's REPORT_ID check
is the proof. The launcher zeroes slot 5 before every launch of a pool VM (start, reboot,
`Restart=`), so an ack the host reads is this launch's; a v1 VM's mailbox is never written.

## Not here yet

Admission across VMs and kits (VM4), the guest side of re-wrap (VM1b, VM2), the status
record's measurement check (`vm_measurement_differs`, spec 7.2), resize, snapshots.
