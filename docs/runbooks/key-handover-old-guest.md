# Key handover: the OLD guest's side (runbook for ops)

Status: written from the code on branch `feature/key-handover-quiesce`. Nothing here has run on a real hotel.
Every step marked "not yet run on a hotel" is what the code says should happen, not something anybody saw.

Words used: the OLD guest is the guest that holds the data disk today. The SUCCESSOR is the guest that
should get the key. A "try" is one call to the handover route.

## 1. What it is

This is the OLD guest's side of a key handover. It does four things, in this order:
1. checks the signed approval and the successor's proof (`decide()`);
2. derives the data key, wraps it to the successor's key, and wipes its own copy;
3. stops the room units, checks that nothing touches the disk, closes the volume;
4. answers 200 with the wrap.

The order inside step 3 is: door, count, stop. The receipts front shuts its door first: while it is shut, every write
(create, exec, delete) is answered 503 handover_in_progress by the front and never reaches the room API; reads pass.
Then it waits for the writes already inside, then makes the last room count with the door shut, and only then stops
the units. Every answer except 200 opens the door again; after 200 it stays shut until the guest restarts.

The switch `ROOM_KEY_HANDOVER` is OFF on every hotel. No hotel can use this before the successor side
(it opens the disk with the wrap) and the host disk move (detach from old, attach to successor) exist.
They are not in this branch. This branch also does not add a key slot for the successor: the old key slot is
the only one, and the code on this branch never removes it.

## 2. Before the call (ops)

- The hotel is closed to new orders.
- The hotel has ZERO rooms. Back up and recreate every room first, as in every hotel update. The route does not
  empty the hotel for you: it answers 409 if any room container is running.
- The request carries a statement signed with the approval key. Fred holds that key. The guest holds only the public half
  (build setting `ROOM_KEY_HANDOVER_APPROVAL_PUBKEY`). Ops never has the private half.
- The approval (schema `cathedral.keyhandover.approval/v2`) names the hotel, the old build(s), the new build, the chip(s),
  a release number, a time window, and `from_report_id`: the SNP REPORT_ID of the one launch of the old guest that may
  hand over. A restart of the old guest is a new launch, so it needs a new approval. A v1 approval is refused.
- Every try needs a NEW nonce. A nonce is used up when the route checks it.

### Who may call

Both routes (`POST /handover/challenge` and `POST /handover`) take the hotel bearer OR a valid signed approval in the
body. On a customer hotel the machine that runs a handover does not hold the bearer, so the approval is the way in.
- The body carries `approval` and `approval_sig` (base64; on `/handover` they are two of the request fields, on
  `/handover/challenge` they are the whole body, at most 64 KiB). The guest accepts the caller when the approval is
  signed by the pinned key and names THIS hotel, this old build, this chip and this launch (`from_report_id`), is
  inside its window, and its release is not below the highest release already handed over. The successor's build is
  not compared at this step.
- Every refused caller gets the same 401. The answer never says which part failed, and a 401 neither uses up a nonce
  nor counts against the open-challenge limit.
- A holder of a COPY of a valid approval can open challenges (up to the limit of 4 open at a time) and can send
  `/handover` requests, which `decide()` still checks in full and refuses. A copy does NOT give a wrap: that needs a
  successor on the same chip, with the approved build, whose attestation and signed statement pass `decide()`.
- Log line: `room-receipts: handover handover_caller_approval` each time a caller is let in by approval. A refusal
  writes nothing. A call with a good bearer writes nothing here.
- On a customer hotel (`ROOM_MINER=1`) the front refuses ANY request body over 64 KiB from a caller without the
  bearer, before it reads it (401). A `/handover` request that is let in by approval must fit in 64 KiB.

## 3. Every answer of the route, and the state after it

Columns: units = room units running? Volume open = the data volume is mounted? Frozen = the volume agent is frozen
(it cannot commit)? New try = may ops try again, with a NEW nonce?

| Answer | What happened | Units | Volume open | Frozen | New try | What ops does |
|---|---|---|---|---|---|---|
| 200 | Wrap returned. Volume closed, status `handed_over`. | stopped | no | YES (stays frozen on purpose) | NO: the next call gets 503 handover_not_ready | Hand the wrap to the successor. Host moves the disk. If the wrap is lost or the successor never opens the disk: rows g and h in section 4. |
| 409 handover_rooms_running | A room container is running (checked before and again after the freeze). Nothing touched. | running | yes | no | yes, after the hotel is empty | Back up and recreate rooms until zero. Then a new nonce. Also see section 6. |
| 503 handover_in_progress | NOT an answer of the handover route. It is what a caller of the hotel (create, exec, delete or any other write) sees while a handover try holds the door shut. The write never reached the room API. | as before | as before | as before | n/a | The caller retries after a few seconds (the answer has a Retry-After header). After a 200 for the handover the door stays shut on that guest on purpose (it is being handed over); a caller then gets this answer until the guest restarts. A later /handover call on a guest that already answered 200 gets 503 handover_not_ready and does not open the door. |
| 503 handover_not_ready | The route's settings are missing, or the data volume is not mounted, or the room API is not active, or the docker list could not be read. Nothing touched. | as before | as before | no | yes, once the cause is gone | Check health. If the volume is not mounted or the API is down, the guest is not serving: guest restart (section 5), then a new nonce. |
| 503 handover_wrap_failed | The key tool, the wrap or the key wipe failed. Nothing touched. | running | yes | no | yes | New nonce. If it repeats, stop and tell engineering. The log has only this one word, not the reason. |
| 503 handover_quiesce_failed, stage `freeze` | The agent lock could not be taken in 20 s, or the freeze failed. Nothing stopped. | running | yes | no (thawed) | yes | New nonce. |
| ... stage `budget` | The 120 s budget ran out. If units were already stopped they were started again. | running | yes | no (thawed) | yes | New nonce; if it repeats, look at why stops are slow. |
| ... stage `stop` | A unit would not stop. The units that were stopped were started again. | running | yes | no (thawed) | yes | New nonce. |
| ... stage `rollback` | Putting units back failed (or a rollback after a failed close failed). | some NOT running | usually yes | no (thawed) | NO | Guest restart (section 5). Rooms are already zero. |
| ... stage `check` | The quiet check or the unmount failed: something still holds the disk. The volume and the bind were put back. | running (rolled back) | yes | no (thawed) | yes, after you find who holds it | Read the quiesce log lines (unit names, `pid N holds ...`). New nonce. |
| ... stage `close` | `cryptsetup close` failed (or the exit code was odd and `reopen` worked). The volume was put back. | running (rolled back) | yes | no (thawed) | yes | New nonce. If it repeats, tell engineering. |
| ... stage `broken` | Put back failed too (script exit 22), or `reopen` failed, or a timed-out script left a child running (answer 125: not proved gone, so the hook did no rollback or reopen). Status file says `broken`; for 125 the hook writes it through `mark-broken`, and if that write failed too the file can be stale (trust the log line, not the file). | stopped | maybe not | no (thawed) | NO | Prove the disk is on the old guest only, then restart the guest from the host (section 5). |
| 500 handover_failed | An error nobody planned for (inside the hook, or `decide()` did not give a good key and nonce). The hook tried to undo whatever it had done; if that undo answered 125 (a killed step may have left a process running), the hook wrote the status file as `broken` through `mark-broken`, and the log line has `handover_failed` plus `mark_broken_failed` if that write failed too. | unknown | unknown | no | only after you read the health state | Read the health state. `open`: new nonce. `handed_over` or `broken`: guest restart. |
| 403 {error: code} | `decide()` refused. One of: nonce_unknown, nonce_expired, approval_invalid, hotel_mismatch, source_unapproved, boot_mismatch, window_invalid, release_stale, measurement_unapproved, chip_mismatch, attestation_invalid, binding_mismatch, statement_invalid, challenge_mismatch, key_invalid. Nothing touched. | running | yes | no | yes | Fix the cause the code names (for example a new signed statement for `release_stale`). New nonce. |
| 403 {error: boot_mismatch} | The approval names another launch of the old guest (its `from_report_id` is not this guest's REPORT_ID). Nothing touched. | running | yes | no | yes, with a new approval | Read the old guest's current REPORT_ID from its attestation and have a new approval signed for it. A restart of the old guest changes the REPORT_ID. New nonce. |

Other answers from the same route, nothing touched: 409 handover_busy (one handover at a time), 400 bad_request,
413 too_large, 501 handover_wrap_not_built (the hook did not load: the route serves but cannot wrap).

Not yet run on a hotel: every row.

## 4. Rows g and h: the wrap left, the disk did not move

A sealed guest has no shell for ops. So `sealed-data-quiesce.sh reopen` is NOT a step an operator can type.
`reopen` is used in one place: by the hook itself, after a failed `close`, before any 200 has left the guest.
Nothing runs `reopen` after a 200. No automatic reopen, ever.

The ops step for g and h is: restart the guest from the host. The boot runs `sealed-data.sh`, which opens the volume
with the same key (derived from the chip and the measurement) and mounts it. The old key slot stays: the code on
this branch has no step that removes or changes a key slot.

- Row g: the 200 was lost on the wire. The old guest is closed. The successor never got the wrap.
  Before the restart, confirm on the host that the disk is still attached to the old guest only.
- Row h: the successor got the wrap and never opened the disk. FIRST prove two things on the host:
  (1) the successor is dead (not running, not able to open the disk), and (2) the host has the disk attached to the
  old guest only. Two guests on one disk destroy it. If you cannot prove both, do not restart. Ask Fred.

After the restart, do the checks in section 5. Then the hotel needs a new approval and a new nonce for any new try.
Not yet run on a hotel.

## 5. Stage `broken` (exit 22 or 125) and guest restart

When the stage is `broken`: the units stay stopped, the status file says `broken`, and the hook does not try a
rollback or a reopen. The step is the same guest restart from the host.

The door for writes is OPEN again after a `broken` answer (every answer except 200 opens it). That does not mean the
hotel serves: the room API unit is stopped, so a write gets 502 `hotel_api_no_answer` from the front, not 503
`handover_in_progress`. The guest restart is still the step.

For exit 22 the script wrote the status. For answer 125 the script was killed, so the hook writes the status through
the `mark-broken` verb (one status write, nothing else). If that write failed too, the log line has
`mark_broken_failed` and the status file can be stale (it may still say `open`): trust the log line, not the file.

After the restart check, from the host:
1. the data volume is mounted (status file says `open`, not `handed_over` or `broken`);
2. the room API unit is active;
3. health answers ok;
4. the receipts front is up (it starts a fresh release watermark, see section 7).

Not yet run on a hotel.

## 6. 409 handover_rooms_running on an empty hotel

The health unit starts short probe containers on the room docker (`docker run --rm`, a few seconds each).
If one is running when the route looks, the route sees a container and answers 409. Step: try again with a NEW nonce.
Not yet run on a hotel: this is read from the code, nobody has seen it.

## 7. Row i: the front restarts after a close

If the receipts front restarts after the volume was closed, systemd starts it again, but the room API and room docker
stay stopped and the volume stays closed. The highest release seen is kept only in RAM, so it is lost too.
Step: guest restart (section 5). Not yet run on a hotel.

## 8. What is never in a log, and the words that are

Never in a log or an answer: the key, any part of the wrap or its ciphertext, the shared secret, the nonce, the
successor's key, the approval or its signature, report or certificate bytes, paths, file names, command lines, or
the text of an exception. The tests scan the captured log of every failure case for these bytes.

One word per event. The hook writes `room-receipts: key handover: <word>` (`handover_hook.py`):
- `handover_ok`
- `handover_not_ready`
- `handover_rooms_running`
- `handover_wrap_failed`
- `handover_quiesce_failed:<stage>`, stage one of freeze, budget, stop, rollback, check, close, broken
- `handover_failed`

The route writes `room-receipts: handover <word>` (`handover_route.py`):
- `handover_busy`, `handover_not_ready`, `too_large`, `bad_request`, `handover_failed`
- `handover_caller_approval`: the caller had no bearer and was let in by a valid approval (section 2, "Who may call")
- the 15 refusal words of `decide()` (section 3)
- on any hook answer that is not 200, the answer's own error word (without the stage)

A failure therefore writes two lines: one from the hook, one from the route. That is by design.
At start the front writes `key handover route on (wrap built)`, `key handover wrap NOT built: <exception type>` or
`key handover route NOT serving: <exception type>` (the type name only).
The quiesce script writes to the same journal: unit names with their state or exit code, `pid <n> holds
cwd|root|fd|map`, `pid <n> unreadable`, and step names (`stopped`, `started`, `unmounted`, `closed`, `handed_over`,
`put back: ...`).

## 9. Still owed on a real hotel (plan section 6, last paragraph)

Open items. None of these has run anywhere. Ops runs them on a test hotel that holds no customer room, chosen at that time.
- [ ] real SNP key derive
- [ ] systemd stop order, and the Wants= change in the receipts unit
- [ ] gVisor rooms holding workspace files
- [ ] the host detaches the disk
- [ ] the successor opens the disk
- [ ] kill the successor half way, then restart the old guest (rows g and h)
- [ ] host reboot half way
- [ ] room create and fork timing with the flag off
- [ ] Before the first switch-on build: re-pin the cathedral package in room-kit/versions.lock (3ac8675 is too old). Needs Toby's word: a re-pin changes every guest build. A guest with the switch on and an old package logs "key handover: cathedral package too old (missing: ...)" at start and the route answers 501.

Also open, from the branch itself: the CI job `key-handover-quiesce-root` (real loop device, LUKS, xfs, as root) has
never run; it runs only in CI. The health-probe 409 of section 6 and the stage names of section 3 under real systemd
have not been seen on a hotel.
