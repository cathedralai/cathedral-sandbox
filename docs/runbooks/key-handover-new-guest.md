# Key handover: the NEW guest's side (runbook for ops)

Status: written from `room-kit/sealed/sealed-handover-host.sh` on branch `feature/key-handover-successor`. Nothing here has run on a real hotel.
Every line says what the script does according to its code, not something anybody saw.

Words used: the OLD guest (O) holds the data disk today. H is the short-lived successor guest the script starts to
receive the key. The NEW guest is the guest the installer starts on the new build; it opens the disk with the key.
`$SDIR` is the hotel's data folder (`SEALED_DIR` in the installed `sealed.env`). The old guest's side is in
`key-handover-old-guest.md`.

## 1. What it is, and when to use it

One hotel moves to a new build and keeps its data key, so its data disk is not wiped. The command is
`sealed-handover-host.sh run`. In order, it:
1. checks everything it can, offline and on the host (the dry run, `check`);
2. starts H;
3. carries the key from the old guest to H (challenge, prepare, handover, receive) and writes a blob file;
4. stops the old guest and proves nothing holds `data.raw`;
5. copies the LUKS header, flips `images/current` to the new image, runs the installer;
6. confirms the new measurement and exactly one holder of `data.raw`, then cleans up.

Any failure after the old guest said 200 takes the way back: the old guest is started again on the old image.

Use it for ONE hotel at a time, one machine at a time.

What it does NOT do:
- It does not empty the hotel or close it to new orders. The operator does that first.
- It does not check the signed build list or the broker's approved list. It does not read either list.
- It does not move a disk between hosts. The disk stays on this host.
- It does not handle a locked hotel (`check` refuses it).
- It does not add or remove a key slot.
- It does not restart the old guest when `carry` is run alone. Only `run` does the way back.
- It does not retry. One try, one nonce.

The switch `SEALED_ROOM_KEY_HANDOVER` must be 1 in both the installed and the new `sealed.env`. It is off on every hotel today.

## 2. Before you start

Checked by the script (`check`, and again at the start of `run`). Every refusal is one line and exit 1:
- you are root; `curl`, `python3`, `cryptsetup`, `flock` exist; the five input files can be read;
- the new `sealed.env` is another file, with the same hotel name and the same `SEALED_DIR`;
- no restart-lock file for the hotel; the switch is 1 in both env files;
- the unit `room-sealed-<hotel>.service` is active; the old image is known; the staged image has an
  `expected-measurement` and is not the old image;
- the hotel has a data volume (`data.raw`);
- no leftovers: no `data-on-new-build`, no blob file, no H folder, no state folder `handover-run`
  (nothing is deleted; the operator decides);
- the approval verifies offline against the pinned key: this hotel, this old build (the old guest's live measurement
  must equal the booted image's `expected-measurement`), this launch (`from_report_id`), this chip, the new
  measurement, inside its window; both env files pin the same approval key;
- H's values: its own tap, IPs and MAC differ from the hotel's, the link does not exist yet, memory is enough.

NOT checked by the script. The operator checks, before the dry run:
- both builds are on the signed list, and in the broker's approved list. (The old guest checks the build at the
  handover call and refuses with `measurement_unapproved`; that is a refusal after H is up, not a check before.)
- the hotel is closed to new orders.
- the hotel has ZERO rooms. Back up and recreate every room first. The old guest answers 409
  `handover_rooms_running` if one runs; the script then ends with exit 1, nothing changed.
- the approval exists and is signed by Fred's key (ops never has the private half). A restart of the old guest is a
  new launch and needs a new approval, so after exit 3 you need a new one.
- who gives the go. Toby gives the go in Core before any production change; Fred owns the key and the approval.
  The first real run is on the test hotel only (section 8).
- the old guest's side (`key-handover-old-guest.md` sections 2 to 5) is understood: that is the guest restart you may
  need when something goes wrong.

## 3. The commands, in order

Copied from the script's usage text. All need root. Arguments: `<installed env>` is the installed `sealed.env`,
`<new env>` is the new build's `sealed.env`, `<staged image dir>` holds the new image, then the approval file and
the signature file.

1. Who holds `data.raw` now (read only):

       sealed-handover-host.sh attached <installed sealed.env>

2. The checks (the dry run). It starts nothing, stops nothing, writes nothing outside its own temp folder. It prints
   the plan of `run`. Exit 0 = all good:

       sealed-handover-host.sh check <installed env> <new env> <staged image dir> <approval file> <signature file>

3. Optional, H alone. These never call the old guest and never touch `data.raw`:

       sealed-handover-host.sh h-boot-test <installed env> <new env> <staged image dir>
       sealed-handover-host.sh h-test <installed env> <new env> <staged image dir> <approval file> <signature file>

4. The run:

       sealed-handover-host.sh run <installed env> <new env> <staged image dir> <approval file> <signature file>

5. The way back alone, from the state folder `$SDIR/handover-run` (also the step after exit 4):

       sealed-handover-host.sh restore <installed sealed.env>

`carry` (same five arguments as `check`) is the carry without the stop and the install. Do not use it for a real
handover: it leaves the old guest quiesced and does not restart it (exit 3 then means: restart the unit by hand,
`key-handover-old-guest.md` section 5).

Output: stage lines (`run: stage <word> at <N>s`) and progress go to stdout. Refusals and the way back (lines that
start `key handover:`) go to stderr. Keep both.

## 4. The stage words

`run` prints `run: stage <word> at <N>s` and writes the word to `$SDIR/handover-run/stage`. State folder: `old-image`,
`old-measurement`, `sealed.env` (copy of the installed one), `stage`.

| Stage word | What it means | What is on disk at that point |
|---|---|---|
| `checked` | The dry run passed again and the state folder was made. Old guest untouched. | State folder (700) with `old-image`, `old-measurement`, `sealed.env` (600), `stage`. |
| `h-up` | H is running with the new measurement. Old guest untouched. | As above, plus the H folder `$SDIR/handover-h` (its `images/current`, `run`, `sealed.env`, scratch) and H's own link. |
| `carried` | The old guest answered 200 and H received the key; H is stopped. The old guest is quiesced. | `$SDIR/handover-blob` (600). H folder and link gone. Old guest unit still active. |
| `o-stopped` | The old guest's unit is stopped and no process holds `data.raw`. | Same. The unit is inactive. |
| `proof` | The evidence line is in the system log (tag `cathedral-key-handover`). The LUKS header copy follows. | Plus `handover-run/luks-header` (600) once the copy is done. |
| `flipped` | The new image is in `$SDIR/images/` (copied there if it was missing), the choice file is written, `images/current` points to the new image. | Plus `$SDIR/data-on-new-build` (text `handover`). |
| `installing` | The installer runs as a child with the host lock. `confirm` follows when it exits 0. | Plus `handover-run/installer.log`. The installer replaces the installed `sealed.env` with the new one. |
| `confirm` | Written just before the script waits for the new guest's attestation to give the new measurement and exactly one holder. This is the last word written. | Same as `installing`. Printed line when it passes: `run: confirmed: ...` |
| `done` | Printed only (`key handover: done. ...`), never written: the state folder is removed at exit 0, so it cannot be read from disk. | Blob, header copy, choice file and state folder removed. |

`done` is named in the plan that `check` prints, but `run` does not write it as a stage word. If confirm fails, the run takes
the way back (exit 3 or 4); the last stage word printed is `confirm`. With exit 4 the state folder stays and its `stage` file says
`installing` or `confirm`, whichever was reached.

## 5. The exit codes

| Exit | What it means | What the script left behind | What the operator does next |
|---|---|---|---|
| 0 | Done. The new guest gives the new measurement; exactly one process holds `data.raw`. | Nothing: blob, header copy, choice file, state folder, H are removed. Evidence line in the system log. | Section 6. |
| 1 | Refused, or failed before the old guest was asked to hand over. Nothing changed on the old guest. Also: the old guest refused `/handover` with a 4xx, or said it could not start (501, `handover_not_ready`, `handover_wrap_failed`); it stopped nothing. | Nothing. H stopped and removed, state folder removed. Read the one line on stderr. | Fix the cause the line names. A refused or used approval needs a new nonce, which means a new run. Then start again at `check`. |
| 3 | No handover. The old guest may have been quiesced, so the script took the way back: H stopped, `images/current` to the old image, old `sealed.env` and units, blob and choice removed, old guest started or restarted, old measurement confirmed. Customers saw one guest restart. | State folder removed. A copy of the new image in `$SDIR/images/` may stay. After a failed install `$SDIR/handover-installer.log` (600) stays. | Read the line for the reason. The old guest was restarted, so the approval is used up: get a NEW approval. Read the installer log if there is one. Do `check` again before any new try. |
| 4 | OPERATOR NEEDED. The way back ran but the old measurement was not confirmed. The old guest may not be running. | State folder KEPT (`old-image`, `old-measurement`, `sealed.env`, `stage`, maybe `luks-header` and `installer.log`, all 600). Possibly H's leftover link and folder, `images/current`, a blob. The log line names the unit, the old image and the state folder. | Recovery below. |

Exit 4, exact recovery steps:
1. Do NOT start anything yet. Run `sealed-handover-host.sh attached <installed sealed.env>`. If more than one process
   holds `data.raw`, stop and ask Fred. Two guests on one disk destroy it.
2. Read `$SDIR/handover-run/stage`. It says how far the run got.
3. Run `sealed-handover-host.sh restore <installed sealed.env>`. It is safe to run again: it stops H (and removes its
   leftovers), links `images/current` to the old image, puts the saved `sealed.env` back and rewrites the units,
   removes the blob and the choice file, starts or restarts the unit, then waits for the old measurement.
   `restore` reads H's saved identity (`handover-h/h-identity`: pid, start time, hotel) and stops H only if the pid, its start time and its QEMU command line all match; if H is already gone it says so and cleans up; on "H identity mismatch" it kills nothing, keeps the state folder and exits 4: look at that pid by hand before any retry.
   On "H identity incomplete: pid N looks like H but was never recorded" (the run was killed between the launch of H and the write of its pid), `restore` killed nothing and kept the state folder: check pid N by hand (`ps -o pid,lstart,args -p N`), stop it yourself if it is the H of this hotel, then run `restore` again.
4. If `restore` exits 0, the state folder is removed. Check as in section 6 (old unit, one holder), then ask Fred
   for a new approval before any new try.
5. If `restore` exits 4 again, do the same by hand from the files in the state folder, in this order: stop H and
   its link; link `$SDIR/images/current` to the path in `old-image`; copy `sealed.env` from the state folder over the
   installed one (mode 600) and run `write-units.sh` on it; remove `$SDIR/handover-blob`, `handover-blob.part.*` and
   `$SDIR/data-on-new-build`; start or restart `room-sealed-<hotel>.service`; check the measurement equals the
   text in `old-measurement`. If the guest does not come up: `key-handover-old-guest.md` section 5, and ask Fred.
6. Never delete the state folder by hand before the old measurement is confirmed.

Other exits exist but are not planned: a signal in `h-test`, `h-boot-test` or `carry` ends with 130 or 143 after H
is stopped. An unguarded command failing under `set -e` ends with that command's own code. In `run`, a signal
before the old guest was asked gives exit 1; after it, the way back (3 or 4).

## 6. After a good run (exit 0)

Check, from the host:
1. Measurement: the new guest's attestation gives the NEW measurement (the script checked it; the line is
   `run: confirmed: the new guest gives <measurement>; one holder of data.raw`).
2. One holder: `sealed-handover-host.sh attached <installed sealed.env>` says `processes with data.raw open: 1`.
3. `$SDIR/images/current` points to the new image, and the installed `sealed.env` is the new one.
4. The old unit: `room-sealed-<hotel>.service` is the one unit running the new guest. Nothing else holds the disk.
5. Nothing left: no `handover-blob`, no `handover-h`, no `handover-run`, no `data-on-new-build`.
6. The system log has the line `key handover done` (tag `cathedral-key-handover`).
7. The timing line `down for N s` is the time customers saw no guest. Write it down.

## 7. Secrets

Never in output, in any log, or in a file that stays:
- the blob (text, base64 of it, hex of it), the approval, the signature, the nonce.

How the script keeps that:
- bodies and answers are built and read by one helper that prints only a code word;
- the request bodies are read from files by `curl`, never from the command line;
- the installer log is filtered after the installer ends: any line that holds the blob is dropped before the log is
  printed or kept;
- if the filter fails, the log is replaced by one line that says so.

File modes: the script sets `umask 077`. State folder 700. Blob file, every file in the state folder, and
`handover-installer.log` are 600.

Limit: the log filter knows three shapes of the blob (as written, base64 of it, hex of it). An installer that prints
it in a fourth shape (for example URL-safe base64, or split over lines) passes the filter. The real installer does
not print the blob. The filter is a guard, not proof.

## 8. Limits

- Not yet run on a real machine. Every row above comes from the code and from fake-host tests.
- The first real run is on our test hotel, together with Mr Spock. No customer hotel before that.
- The same open items as in `key-handover-old-guest.md` section 9 apply (real key derive, disk detach, and so on).
- `check` does not look at the SNP key slot count. A full host makes H's start fail; that is exit 1, nothing changed.
- Timing limits in the code: H waits up to 180 s to answer; the old guest has 200 s for `/handover`; the nonce lives
  60 s and the carry stops with exit 1 if less than 5 s is left; the old guest has 120 s to stop; the new guest has
  180 s to give its attestation.
