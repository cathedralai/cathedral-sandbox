# Sealed screen: guest terminator with owner-signed view and control grants

Status: opt-in, default off (`ROOM_SEALED_STREAM=0`). Not wired into any room yet. SEC-02 (V1, V2,
V3), Wave 2B-1. 12 Dec 2026.

## What it is

`room-kit/custom-guest/cmd/cathedral-sealed-screen` runs inside the SEV-SNP guest and puts a sealed
stream v1 terminator (cathedral-desktop `tee/SEALED-STREAM.md`, the same protocol and Noise code as
`tee/boxd`) in front of the guest's own loopback screen ports:

| Target  | Guest address (default) | Grant modes |
|---|---|---|
| `vnc`   | `127.0.0.1:5901` (raw RFB) | `view`, `control` |
| `novnc` | `127.0.0.1:6080` (websockify) | `control` only |

The host, the broker, a tunnel or a Worker carry only AES-GCM frames. They see sizes, timing and
the (public) attestation report.

## What is new compared to boxd

1. **Owner grants, not Cathedral tickets.** A stream opens only with a grant signed by the room
   owner's Ed25519 key. The guest reads that key from the measured kernel argument
   `cathedral.owner` (the one `internal/bootstrap` already checks). Cathedral does not hold the
   owner's private key, so Cathedral cannot mint a grant.
2. **Both keys in REPORT_DATA.**

   ```
   binding = {"sealed_screen":{"max_grant_ttl_s":43200,"owner_ed25519_b64":"<32 B>","schema":"sealed-screen-grants/v1"},
              "sealed_stream":{"schema":"sealed-stream/v1","x25519_public_b64":"<32 B>"}}
   REPORT_DATA = sha256(canonical(binding)) || 0x00 * 32
   ```

   `sealed_stream` is byte-for-byte the boxd object, so existing verifiers check it unchanged. A
   client must also check that `sealed_screen.owner_ed25519_b64` is the key it holds.
3. **View vs control, enforced in the guest.** A `view` stream passes the viewer's bytes through an
   RFB parser (`internal/sealedscreen/rfb.go`). It forwards the handshake, SetPixelFormat,
   SetEncodings, FramebufferUpdateRequest, EnableContinuousUpdates and ClientFence. It drops
   KeyEvent, PointerEvent, ClientCutText and SetDesktopSize. Anything else (RFB 3.3, other security
   types, QEMU or unknown messages) closes the stream: fail closed. websockify bytes cannot be
   filtered this way, so `view` grants are refused on `novnc`. The ClientInit shared-flag is always
   forwarded as 1 for a `view` stream, so a viewer cannot ask the RFB server to end the other
   sessions. A `view` grant still receives the desktop's clipboard (ServerCutText in the
   server-to-viewer half is not filtered): "view" includes what is copied inside the desktop. Start
   the RFB server with clipboard sending off if a viewer must not see it.
4. **Revocation counter.** The owner signs `{"v":1,"kind":"revoke","box","epoch","exp","nonce"}` and
   sends it as target `revoke`. The guest raises its counter to `epoch` (never lowers it), closes
   every live stream whose grant epoch is below it at once (client and screen sockets), and refuses
   such grants from then on. The counter is in memory: every grant names this boot's stream key, so
   after a reboot no old grant or revocation applies.
5. **Slots.** Live streams (32) and connections that are not a stream yet (32: handshakes and
   revocations) are counted apart, so live streams never take the room a revocation needs. A new
   connection has 5 s to send its first sealed message. When the 32 handshake slots are full, a new
   connection cuts the oldest one that has not sent its first sealed message, so idle callers
   cannot keep the owner from revoking.

## Grant

```
token = base64url(body) "." base64url(Ed25519(owner, "cathedral-sealed-screen-grant/v1\0" || body))
body  = {"v":1,"kind":"grant","box":"<stream key, std base64>","target":"vnc"|"novnc",
         "mode":"view"|"control","grant_id":"...","epoch":N,"exp":T,"nonce":"..."}
```

Refused unless: signature by the owner key with the grant domain; strict body (no unknown fields);
`box` is this guest's stream key; `target` is the requested target; `mode` is view or control;
`grant_id` and `nonce` are 1 to 128 printable ASCII; `now < exp <= now + 12 h`; `epoch >= counter`;
not used before (single use until `exp`). The stream closes at `exp`. The grant travels in the
`ticket` field of NK message 1, so existing clients send it unchanged. Revocations use the domain
`cathedral-sealed-screen-revoke/v1\0` and live at most 10 minutes.

## Switching on and off

- Off (default): `ROOM_SEALED_STREAM` unset or `0`. The binary prints one line and exits 0. It reads
  no key, asks for no report and opens no port. X11 (`DISPLAY`, `xdotool`, screenshots),
  websockify and cloudflared are untouched. Any other value exits 2.
- On: `ROOM_SEALED_STREAM=1`, run as root (it needs `/dev/sev-guest`). Flags: `-listen` (`:8444`),
  `-target-vnc`, `-target-novnc` (empty disables a target). Targets must be loopback IPs. There is
  no dev mode: without a report it refuses to start.
- Roll back: stop the unit or set the flag to 0. Nothing is persisted.

## Not done in this change (follow-ups)

- Not in the guest image or unit tree yet (`internal/vmroot`, `room-kit/vm/vm_initrd_closure.json`).
  Adding it changes the measurement, so it ships with a new measured image and Toby's go.
- Owner tooling to mint grants and revocations (Go `SignToken` exists; a CLI next to
  `room-kit/owner_sign.py` is next), and the client check of `sealed_screen.owner_ed25519_b64` in
  `tee/web/snp-verify.js` and `tee/client/sealed_stream.py`.
- Grey-cloud `*.cathedralusercontent.com` and retiring cloudflared (W2-B rest), after the yuBot notice.

## Threats

- Covered: relays and the host reading or changing screen bytes; Cathedral opening a stream (no
  owner key); a viewer typing, clicking or pasting under a view grant, even with a changed viewer;
  replay of a grant; use of a grant after revocation or expiry.
- Not covered: the host denying service; root inside the guest (the owner's own code can request
  any report and read the stream key); whoever serves the viewer page (see SEALED-STREAM.md).
  No page may say "no one can see your screen" until the follow-ups above are live and checked.

## Tests

`cd room-kit/custom-guest && go test ./internal/sealedscreen/ ./cmd/cathedral-sealed-screen/`

- `TestCiphertextOnlyThroughRelay`: a recording relay sees no RFB greeting, screen bytes, typed
  text or grant fields.
- `TestViewOnlyDropsInput`, `TestViewFilterByteByByteMatchesWhole`, `TestViewFilterFailsClosed`,
  `TestViewStreamClosedOnUnknownMessage`: input never reaches the screen under a view grant.
- `TestRevocationDisconnectsImmediately`, `TestRevocationNegatives`: revoked streams and their
  screen sockets close in under a second; the counter never goes down; Cathedral's key, the
  grant domain, another box, replays and long revocations are refused.
- `TestViewGrantAlwaysAsksForASharedSession`, `TestViewFilterForcesSharedAfterVNCAuth`: a viewer
  that sends shared-flag 0 reaches the screen with 1; the control session stays live.
- `TestIdleConnectionsCannotStarveARevocation`, `TestLiveStreamsDoNotTakeTheSlotsARevocationNeeds`,
  `TestAnIdleConnectionIsCutAtTheHandshakeDeadline`: 32 idle connections or full stream slots do
  not stop a revocation; an idle connection is cut at its deadline.
- `TestGrantNegatives`, `TestStreamClosesAtGrantExpiry`, `TestBindingAndConfig`,
  `TestOwnerFromCmdline`, `TestEnabledFlag`, and the command tests (`TestOffByDefaultTouchesNothing`).
