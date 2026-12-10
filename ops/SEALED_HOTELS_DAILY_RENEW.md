# Daily Signed Sealed Hotel List Renewal

Automates time-only renewal of the signed sealed hotel list (`cathedral_sealed_hotels_v1`) so
console sealed terminals and `ctcli` do not hit `valid_until` / 24 h age refusals
(`sealed-client.mjs checkListTimes`).

## What it reuses

- `ops/sealed-hotels-renew.sh --no-upload` — signs the next release via
  `scripts/cathedral_sealed_hotels_publish.py` and checks it with
  `room-kit/verify_sealed_hotels.py` without uploading to Workers KV.
- `room-kit/verify_sealed_hotels.py` — standalone customer verifier reused for both
  renewal-only PR validation (`verify-pr`) and live served-list checks (`check-served`).
- Standard `cathedralai/cathedral-site` release layout:
  - `public/approved-measurements.signed.json` (updated, exact canonical bytes)
  - `public/approved-measurements/<digest>.json` (added, byte-equal archive copy)
  - `public/approved-measurements.json` (verified unchanged)

## Safety guards

- **Refuses before signing** (burns zero release numbers) if `SEALED_HOTELS_INVENTORY`
  differs in any hotel, `chip_id`, or measurement from either the local last release
  (verified against `last_digest` in publisher state) or `origin/main` in `cathedral-site`,
  instructing the operator to run the manual `signed_list` flow
  (`scripts/cathedral_sealed_hotels_publish.py`) when an inventory change is intentional.
- **Idempotent while a renewal PR is open**: lists open `data/hotel-list-*` PRs before
  signing. If a fresh renewal PR is already open (`>= 18 h` remaining validity by default),
  skips cleanly without burning a release number. If an older renewal PR is stale (`< 18 h`
  left), opens the fresh renewal PR and closes the superseded one(s) with a link to the new
  PR so at most one renewal PR stays open. Refuses before signing if an open `data/hotel-list-*`
  PR changes hotels or measurements.
- **Refuses before signing** if `origin/main` holds a release newer than local publisher
  state, if the target branch `data/hotel-list-<N>` already exists on the remote, if
  `public/approved-measurements.json` disagrees with `signed.hotels`, or if token file
  permissions are wider than `0600`.
- **Recovers from interrupted runs**: handles `SIGTERM` gracefully and prunes any orphaned
  worktrees or leftover local `data/hotel-list-*` branches under the exclusive lock before
  starting.
- **Never merges or pushes to `main`**: creates a fresh branch and non-draft PR only.
- **Self-checks the commit with `verify-pr`** before `git push`.
- **Core chat expiry alarm (`check-served`)**: fetches the live served
  `approved-measurements.signed.json` every 30 minutes and alerts the Core Telegram chat if
  less than 6 hours remain before the earliest client cutoff (`min(valid_until,
  generated_at + 24h, pin.not_after)`), or if the list is expired, invalid, or unreachable.
  Alerts name the exact open renewal PR, show times in US Eastern, Tanzania (EAT), and UTC,
  serialize state updates with a file lock shared with `renew`, repeat at most once per hour
  while in alarm, and send one recovery notice once fresh.

## Switch-on and rollback (custodian only — not installed by this PR)

Nothing is installed automatically. On the key host:

1. Clone `cathedralai/cathedral-site` under `/var/lib/cathedral-sealed-hotels/cathedral-site`.
2. Place mode-600 secret files (GitHub fine-grained token for `cathedral-site` with
   `Contents: write` and `Pull requests: write` only, and the Telegram alert bot token).
3. Copy `ops/sealed-hotels-daily-renew.env.example` to
   `/etc/cathedral/sealed-hotels-daily-renew.env` (mode `0600`) and fill in paths and chat ID.
4. Copy the four unit files to `/etc/systemd/system/`:
   - `ops/sealed-hotels-daily-renew.service`
   - `ops/sealed-hotels-daily-renew.timer` (runs every 12 h so CI + deploy never race 24 h)
   - `ops/sealed-hotels-expiry-alarm.service`
   - `ops/sealed-hotels-expiry-alarm.timer` (runs every 30 min)
5. Test with `--dry-run-pr` and `check-served --no-telegram` first, then run:
   ```
   sudo systemctl daemon-reload
   sudo systemctl enable --now sealed-hotels-daily-renew.timer sealed-hotels-expiry-alarm.timer
   ```

**Rollback**: `sudo systemctl disable --now sealed-hotels-daily-renew.timer sealed-hotels-expiry-alarm.timer`.
No production host, customer room, or manual release workflow is affected; manual PRs keep
working identically.

## What needs Toby's approval

1. **Auto-merge / auto-pass rule on `cathedralai/cathedral-site` for renewal-only PRs**:
   Approve adding a CI check / auto-merge rule in `cathedralai/cathedral-site` that enables
   auto-merge only when required site checks pass AND `verify-pr` confirms:
   - changed paths are strictly `public/approved-measurements.signed.json` and
     `public/approved-measurements/<sha256>.json` (`public/approved-measurements.json` and all
     other files untouched),
   - the new envelope verifies under pinned keys as a successor (`release > base.release`,
     `valid_until > base.valid_until`),
   - `key_id` is unchanged (key rotation still requires human review), and
   - `hotels` is byte-equal to `main` (zero hotel, `chip_id`, or measurement changes).
2. **Scoped PR-opener credential**: Confirm the fine-grained GitHub token / bot account
   allowed to push `data/hotel-list-*` branches and open PRs on `cathedralai/cathedral-site`
   (never granted merge rights).
3. **Production enablement**: Custodian sign-off to install and start the systemd timers and
   confirm the Core Telegram chat ID for the `< 6 h` expiry alarm.
