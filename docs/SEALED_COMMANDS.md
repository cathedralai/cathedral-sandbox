# Customer-sealed commands (AB#417)

**Status:** behind `ROOM_SEALED_EXEC=1` (default 0). No hotel runs it. Line 3 of the security table ("our API can read commands and secrets before they reach the machine"): with this, our API, the cathedral.computer Worker and the broker carry only ciphertext for a command and its output. Same pattern as sealed secrets (`docs/SEALED_SECRETS.md`, slice 1). Client: `ctcli sandbox exec --sealed` (cathedral-pool). API relay: polariscomputer `POST /v1/sandboxes/{id}/exec` with a `sealed` body.

## 1. Key binding

- At start the receipts front (`room-kit/room_receipts.py`, `SealedExec`) makes an X25519 key in memory, one per boot, and names it in the binding: `"sealed_exec": {"schema": "cathedral_sealed_exec_v1", "algorithm": "x25519-hkdf-sha256-aes256gcm-v1", "x25519_public_b64": ...}`.
- REPORT_DATA is unchanged in rule (`sha256(canonical(binding)) || 32 zero bytes`), so the AMD report commits to the key. `verify_receipts.py` is unchanged (sha256 `ae585ab6...`); it hashes the binding whole. Flag off: the binding is byte for byte what it was. Level 1 never offers the key.
- Its own key, not the sealed secrets key: three X25519 keys, three HKDF infos, three AAD labels (plant, secrets, exec), no cross-use.

## 2. Wire format

Request (`POST /v1/sandboxes/<room>/sealed-exec` at the front; the customer sends it as `{"sealed": <doc>}` to the API's `/exec`):

| Field | Value |
|---|---|
| `schema`, `algorithm` | `cathedral_sealed_exec_v1`, `x25519-hkdf-sha256-aes256gcm-v1` |
| `binding_sha256` | the binding the client verified |
| `sandbox_id` | the guest's room id (its create receipt's `sandbox_id`) |
| `room_create_receipt_sha256` | the room incarnation, as for sealed secrets |
| `issued_at` | unix seconds; the guest takes 120 s back to 30 s ahead |
| `timeout_seconds` | 1 to 1,800; the one the room enforces. The answer exists only in the front's reply, so the front must outwait it (it waits 120 s more); longer is `400 sealed_exec_timeout_too_long` |
| `response_public_b64` | X25519 key the client made for this exec; the answer is sealed to it |
| `ephemeral_public_b64`, `nonce_b64`, `ciphertext_b64` | the envelope |

- Plaintext: canonical JSON `{"cmd", "env", "stdin", "cwd", "user"}` (cmd required; at most 6 MiB).
- AAD = `"cathedral.sealed-exec.v1\n" || canonical(the eight header fields)`; HKDF info `"cathedral.sealed-exec.v1" || eph || recipient`. A relay can read the header but cannot change it: a longer timeout, a fresh `issued_at`, its own answer key or another room all fail the open (tested per field).
- Answer: HTTP 200 `{"sealed_response": {"schema": "cathedral_sealed_exec_response_v1", "algorithm", "request_sha256", "ephemeral_public_b64", "nonce_b64", "ciphertext_b64"}}`, plus `room_alive: false` and `oom_killed` only when the room died. The plaintext is `{"status": <room API status>, "answer": <room API JSON>}` (or `answer_b64`). AAD = `"cathedral.sealed-exec-response.v1\n" || canonical({schema, algorithm, binding_sha256, sandbox_id, room_create_receipt_sha256, request_sha256, response_public_b64})`, so an answer opens only as the answer to its own request.
- WebCrypto has every step, as for sealed secrets.

## 3. In the guest

- Checks, in order: flag, bearer, size, exact fields, ASCII envelope fields, algorithm, this boot's binding, room in path equals body, formats, freshness, a usable answer key, the room's current incarnation, a replay, then the open, then the exec shape. Nothing reaches the room API before all pass.
- **Runs once.** An envelope's ephemeral key is its identity (it is in the ECDH and the HKDF info, so a relay cannot change it). The front keeps each accepted one, by its key's bytes (base64 must be written the one way b64encode writes it), per room incarnation while its `issued_at` is in the window; outside the window the envelope is refused anyway. The front's clock never goes back: a host that steps the guest clock back cannot reopen a window. Two racing copies: one runs (tested with 8 threads). Bounds: 4,096 per room per window (429), 131,072 per boot (503, after a sweep of rooms that are gone).
- **Kept out of the room API's records.** The front sends the opened exec to the room API's own route `POST /v1/sandboxes/<id>/exec-sealed`, which runs it as `/exec` does but writes no exec history and no container log (`GET .../logs` serves both to whoever holds the hotel key). The front refuses that route to every caller: it matches `^/v1/sandboxes/[^/]+/exec-sealed$` as the API does (after `urlparse`), on the raw and the decoded path; every other path passes as before. A guest built with an older API tarball answers 404 there: the command does not run (fail closed), it does not leak into the log.
- **Receipt.** One exec receipt per sealed exec: `action: "exec"`, `command_sha256` = sha256 of the plaintext command (as today), `status: 200` (the front's answer), `result_sha256` of the answer bytes, plus `sealed: true`, `room_create_receipt_sha256`, `sealed_request_sha256` and `sealed_response_sha256` (canonical sha256 of each envelope, so they survive re-encoding by relays). The client accepts an answer only with this receipt, signed by the attested receipt key and naming its own request and this answer: anyone holding the public answer key could seal a fake answer, only the guest can sign it.

## 4. What the relays see, and what still leaks

| Leak | Why it stays |
|---|---|
| Sizes: request about plaintext + 16 bytes, answer about output size | No padding yet. Bucketed padding is cheap to add (both sides); not in this slice. |
| Timing: when an exec starts and how long it runs | The relay carries the request and waits for the answer. |
| `timeout_seconds`, `issued_at` in the clear (authenticated) | The API refuses sync execs over 45 s and the broker sizes its wait from the timeout; `issued_at` bounds the replay table. |
| `room_alive: false`, `oom_killed` in the clear, only when the room died | The API ends a dead room's billing on them (billing unchanged). |
| `command_sha256` in the guest receipt, readable by the relay and stored by our API | Required: receipts keep signing sha256 of the plaintext command as today. A guessable command (`["ls"]`) can be confirmed by hashing guesses. Fix (flag `ROOM_SEALED_REPLIES`, section 7): a salted digest with the salt inside the envelope. |
| Who, which room, when, how often | Metadata the relay needs to route. |
| **Not leaked:** command, env, stdin, cwd, user, exit code, room API status and errors, stdout, stderr | Inside the envelopes. |

## 5. What this does NOT protect

- **The relay can still run its own commands.** Plaintext exec, files, processes and terminals stay open to whoever holds the hotel bearer (our API, broker), so they can read what a sealed exec wrote to disk or `/run/secrets`. Every such exec is in the guest-signed chain: seen, not stopped. Closing it needs a sealed-only room mode plus a customer key named in the create receipt that signs each request (the slice 1 section 7 gap).
- **No sender authentication.** Anyone with the attestation can seal an exec to the guest key, as for sealed secrets. This adds confidentiality for the customer's own commands, not authorization.
- **Sync only.** Background execs (`/execs`), process starts and terminals are plaintext. Through cathedral.computer that limits a sealed exec to 45 s.
- **Withholding and delay.** A relay can drop an exec or hold it up to the 120 s window. The client sees a missing or unsigned answer, or an unsigned refusal, as unverified (ctcli exits 125 and names when the envelope stops being runnable), never a fake answer and never a false "nothing ran".
- **Room identity on shared hotels** and **measurement trust**: as for sealed secrets (our API serves the bundle; the customer pins the measurement).
- **Inside the guest** the plaintext exists in memory (front, room API, the `docker exec` argv and env), which SNP encrypts. Room to room is gVisor only.

## 6. Rollout (Toby's go-live)

1. Merge with the flag off. No runtime change.
2. Bump the guest API tarball (`room-kit/make-dist.sh`, `CATHEDRAL_COMMIT`, `CATHEDRAL_TARBALL` and sha256 in `versions.lock`): the `exec-sealed` route lives in the API. Without it every sealed exec answers a sealed 404 and runs nothing.
3. Build with `SEALED_ROOM_SEALED_EXEC=1`: **a new measurement**; add it to the broker's `sealed_measurements`.
4. Isolated fleet (AB#379): `ctcli sandbox exec --sealed` end to end; `GET .../logs` shows nothing of it; the receipt verifies; a replayed envelope gets 409.
5. Ship in the combined guest release with sealed secrets; then turn on the API relay flag (`CATHEDRAL_SEALED_EXEC_RELAY`).

## 7. Sealed replies and salted command digests (Wave 2A, SEC-03)

**Status:** behind `ROOM_SEALED_REPLIES=1` (default 0), which needs `ROOM_SEALED_EXEC=1` on a sealed guest. Build flag `SEALED_ROOM_SEALED_REPLIES=1` (written to `room.env` only when 1, so a build with it off keeps its measurement). No hotel runs it. Off: the binding, routes and receipts are byte for byte as before (tests: `tests/test_room_kit_sealed_replies.py`).

On, the binding gains `"sealed_replies": {"schema": "cathedral_sealed_replies_v1", "algorithm": "x25519-hkdf-sha256-aes256gcm-v1", "header": "X-Cathedral-Sealed-Reply", "command_digest": "hmac-sha256-salted-v1"}`. A client uses either feature only after it sees this in the attested binding.

### 7.1 Salted `command_sha256` (closes the section 4 row "a guessable command can be confirmed")

- The sealed exec plaintext may carry `command_salt_b64`: 32 random bytes the client draws per exec, base64 written the one way `b64encode` writes it. Anything else is `400 sealed_exec_request_invalid` before anything runs. Flag off: refused exactly as any unknown field was.
- The receipt then signs `command_sha256 = hex(HMAC-SHA256(key = salt, message = canonical(cmd)))` and `command_digest: "hmac-sha256-salted-v1"`. The salt exists only inside the envelope and the front's memory for the call; it never reaches the room API or a relay. The client, holding the salt, recomputes the digest (`salted_command_sha256` in `room_receipts.py`).
- Without a salt the receipt signs sha256 as before, so older clients and verifiers see no change. `verify_receipts.py` does not recompute an exec's `command_sha256` and passes both forms (tested).

### 7.2 Sealed replies for logs and execs

- A caller sends `X-Cathedral-Sealed-Reply: <base64 raw X25519 key it made for this call>` on `GET .../logs`, `GET .../processes/<pid>/logs` or `POST .../exec`. The front forwards the call unchanged, then answers `200 {"sealed_reply": <envelope>, "signature_b64": ...}`.
- Envelope: `schema cathedral_sealed_reply_v1`, `algorithm`, `binding_sha256`, `sandbox_id`, `room_create_receipt_sha256` (the front's incarnation, or null), `target` (`METHOD path?query` as forwarded), `response_public_b64`, plus `ephemeral_public_b64`, `nonce_b64`, `ciphertext_b64`. Plaintext: canonical `{"status", "content_type", "body_b64"}` of the room API's answer. AAD = `"cathedral.sealed-reply.v1\n" || canonical(the seven header fields)`, HKDF info `"cathedral.sealed-reply.v1" || eph || recipient`: its own label, no cross-use with exec, secrets or plant.
- `signature_b64` = Ed25519 by the attested receipt key over `"cathedral.sealed-reply-signature.v1\n" || canonical(envelope)`. A receipt signs canonical JSON (starts with `{`), so the two never collide. The client (`open_sealed_reply`) checks the signature, then that the envelope names its binding, room, call and key, then opens. A relay holding the caller's public key can seal, but cannot sign.
- Exec with a sealed reply: the exec receipt signs `status: 200`, `result_sha256` of the sealed bytes, `sealed_reply: true` and `sealed_reply_sha256`. Only a room that died is said in the clear (`room_alive`, `oom_killed`), as for a sealed exec. The command itself is in the plain request, as before: use a sealed exec to hide it.
- The header on any other route (files, tar, stat, sealed-exec, ...) is `400 sealed_reply_unsupported`, unsent: a caller never gets plaintext it asked to have sealed. A bad or repeated header is `400 sealed_reply_invalid`, unsent.

### 7.3 Background execs

- Plain exec with `X-Room-Exec-Handle` (the broker's background path) and a sealed reply: the front keeps only the sealed answer, and `GET .../exec/result` serves those same bytes. Broker memory, its database and our API hold ciphertext.
- Sealed exec with `X-Room-Exec-Handle` (flag on): the front keeps the sealed answer and its receipt under the handle, so a sealed exec can outlive one HTTP call. A malformed handle is refused before the envelope opens (not spent); a handle a running exec holds is `409 exec_handle_in_use` after the open, so the client seals again. Flag off: the header is ignored on sealed-exec, as before.

### 7.4 What this does NOT protect

- **The reply key header is not authenticated.** A relay that holds the hotel bearer can drop the header or put in its own key and read the answer. This slice stops passive retention (broker, API database, logs, disk) of logs and exec output; it does not stop an active relay. That needs the sealed_only room mode (Wave 2A SEC-01) with the room owner's signature covering the reply key; follow-up: add the reply key to the owner-signed message and list the sealed log and exec routes in the sealed_only owner-signed routes.
- Sizes and timing leak as in section 4. Log reads carry no receipt; the signature proves the guest sealed them.
- Clients: the API relay (polariscomputer) must pass `X-Cathedral-Sealed-Reply` through and keep the sealed body as is; ctcli (cathedral-pool) needs `--sealed-reply` and the salt. Neither is in this change.

### 7.5 Rollout

1. Merge with the flag off. No runtime change.
2. Build a canary guest with `SEALED_ROOM_SEALED_EXEC=1 SEALED_ROOM_SEALED_REPLIES=1`: a new measurement; add it to the broker's `sealed_measurements`.
3. Isolated fleet: a salted sealed exec verifies; a sealed log read opens only with the caller's key; `GET .../exec/result` of a sealed background exec holds no plaintext.
4. Roll back: build without the flag (the old measurement). Nothing is stored that the old guest needs.
