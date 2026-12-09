# Desktop Go WebSocket Relay Design Spec (Phase 4 Gate)

Status: Draft architecture gate and broker verifier/revocation contract.
Implementation in this slice: `broker/viewer_grants.go`, `broker/viewer_grants_test.go`, `broker/guest_port_ws.go`, `broker/main.go`.

## 1. Purpose and Scope

Browser desktop viewers must not proxy long-lived framebuffer WebSockets through the Python control-plane API. The Go broker already owns raw WebSocket pass-through (`broker/guest_port_ws.go`, `broker/terminal_ws.go`) and hotel admission/revocation state. This document specifies the Phase 4 Go WS relay gate:

1. Signed short-lived Ed25519 stream-grant tokens (`v1`) verified offline by the Go broker.
2. Live grant revocation (`POST /v1/broker/viewer-grants/revoke`) that immediately terminates active sockets and holds a revocation tombstone until expiry.
3. Byte-window rate-limit parity and wildcard TLS termination for `*.cathedralusercontent.com`.
4. License-clean Selkies WebCodecs-over-WS (`pixelflux`, MPL-2.0, non-GPL codec path) vs noVNC bake-off benchmark protocol and protocol-native `view_only` enforcement without an RFB proxy parser.

Every broker-side capability in this phase is strictly default-off until `viewer_grants_enabled: true` and `viewer_grant_public_keys` are configured.

---

## 2. Signed Ed25519 Stream-Grant Token (`v1`)

### 2.1 Wire Format

Compact three-segment JWS-style token, raw URL-safe base64 without padding (`base64.RawURLEncoding`), separated by `.`:

```text
token = b64url(header_json) "." b64url(payload_json) "." b64url(ed25519_sig)
```

- Signing input: exact ASCII bytes of `b64url(header_json) + "." + b64url(payload_json)`.
- Signature: raw 64-byte Ed25519 signature over the signing input (never over re-serialized JSON).
- Maximum token size: 8192 bytes (rejected before base64 decoding).

### 2.2 Header Schema

```json
{
  "kid": "viewer-grant-2026-q4",
  "alg": "EdDSA"
}
```

- `kid`: non-empty key identifier selecting an Ed25519 public key from `viewer_grant_public_keys`. Unknown `kid` fails closed.
- `alg`: must be `"EdDSA"`. Any other value (including `"none"` or `"HS256"`) fails closed.

### 2.3 Payload Schema (`v1`)

```json
{
  "v": "v1",
  "aud": "cathedral-broker-viewer",
  "grant_id": "vg_01J...",
  "jti": "jti_01J...",
  "sandbox_id": "c46.room-1234",
  "hotel": "c46",
  "room_id": "room-1234",
  "port": 6080,
  "mode": "view",
  "iat": 1765276800,
  "nbf": 1765276800,
  "exp": 1765276860,
  "origin": "https://v-01j9abc.cathedralusercontent.com"
}
```

| Field | Type | Constraints |
|---|---|---|
| `v` | string | Must equal `"v1"`. |
| `aud` | string | Must equal `"cathedral-broker-viewer"`. Prevents cross-service token confusion. |
| `grant_id` | string | Stable identifier for the viewer session grant. Used as the live revocation key across reconnects or parallel streams under the same grant. Non-empty, <= 256 chars. |
| `jti` | string | Unique per-handshake token ID. Consumed once in the broker replay cache until `exp + clock_skew`. Non-empty, <= 256 chars. |
| `sandbox_id` | string | Exact broker-facing sandbox ID bound to the grant (always enforced, never skipped). Non-empty. |
| `hotel` | string | Exact broker hotel ID where the room resides. Placement fence. |
| `room_id` | string | Exact hotel-local room ID (not a wildcard or alias). Placement fence. |
| `port` | int | Exact guest localhost TCP port (`1..65535`). Placement fence and `mode` port binding. |
| `mode` | string | Must be `"view"` or `"control"`. Any other value fails closed. |
| `iat` | int64 | Unix seconds issued-at. Must be `> 0` and `<= now + clock_skew`. |
| `nbf` | int64 (optional) | Unix seconds not-before. When non-zero, must satisfy `now + clock_skew >= nbf` and `exp > nbf`. |
| `exp` | int64 | Unix seconds expiry. Must satisfy `exp > iat`, `exp - iat <= 300s` (hard max TTL bound preventing replay-cache pinning DoS), `exp - now <= 300s + clock_skew`, and `now < exp + clock_skew`. Recommended handshake TTL: 30s to 60s. |
| `origin` | string | Exact RFC 6454 viewer origin (`http://` or `https://`, host[:port] only, no path/query/userinfo) allowed to open this WebSocket (always enforced, never skipped). |

### 2.4 Verification Order and Replay Defense

Verification executes strictly in this order so untrusted bytes never mutate memory or leak state:

1. Length and three-part structural check.
2. Decode header, verify `alg == "EdDSA"` and non-empty `kid`.
3. Look up `ed25519.PublicKey` by `kid` in `viewer_grant_public_keys`.
4. Decode signature (must be 64 bytes) and call `ed25519.Verify(pub, signingInput, sig)`. No claim is parsed or trusted before signature verification succeeds.
5. Decode payload JSON and validate `v == "v1"`, `aud == "cathedral-broker-viewer"`, required strings, strict RFC 6454 `origin`, `1 <= port <= 65535`, `mode in {"view", "control"}`, and timestamp ordering (`iat > 0`, `exp > iat`, `nbf == 0 || exp > nbf`).
6. Validate hard max lifetime (`exp - iat <= 300s` and `exp - now <= 300s + clock_skew`) and time window against `now` with `clock_skew = 5s` bound (`now + skew >= iat`, `now + skew >= nbf` if set, `now < exp + skew`).
7. Strictly enforce placement, sandbox, and origin fences (empty fence values fail closed): `claims.Hotel == expected.Hotel`, `claims.RoomID == expected.RoomID`, `claims.Port == expected.Port`, `claims.SandboxID == expected.SandboxID`, and `claims.Origin == expected.Origin`.
8. Check `grant_id` against the in-memory revocation tombstone set. If revoked and tombstone is live, reject (`viewer_grant_revoked`).
9. Check and insert `jti` into the bounded single-use replay cache (capacity 65,536 entries, expired entries swept on pressure and periodically). If `jti` already exists and has not expired, reject (`viewer_grant_replayed`). If the cache remains full after sweeping expired entries, fail closed (`viewer_grant_replay_cache_full`).

### 2.5 Key Rotation

`viewer_grant_public_keys` is a JSON map of `kid -> public_key` (accepting standard base64, raw URL base64, or 64-char hex encoding of the 32-byte Ed25519 public key). Rotation follows a standard two-step overlap:

1. Add the new `kid` public key alongside the active `kid` in broker config and restart broker.
2. Switch the control-plane API mint to sign with the new `kid`.
3. After the maximum token TTL plus skew elapses, remove the retired `kid` on the next deploy.

---

## 3. Live Revocation Push and Active-Socket Registry

### 3.1 Operator Route

- Endpoint: `POST /v1/broker/viewer-grants/revoke`
- Auth: `b.isOperator(r)` only. Missing or non-operator key returns `401 unauthorized`. Non-POST returns `405 method_not_allowed`.
- Default-off behavior: when `viewer_grants_enabled` is false (default), returns `503 viewer_grants_disabled`.
- Request body (max 16 KiB, unknown fields rejected):

```json
{
  "grant_id": "vg_01J...",
  "ttl_seconds": 3600
}
```

- `grant_id`: required non-empty string.
- `ttl_seconds`: optional non-negative number of seconds to retain the revocation tombstone. Defaults to `7200` (2h, matching `guestPortWSMaxSession`) when omitted or `0`; non-zero values below `305s` (`max_token_ttl + clock_skew`) are floored to `305s` so no unexpired 5m token can reconnect after revocation; sub-nanosecond positive values or values above `86400` (24h) return `400 invalid_ttl_seconds`, and direct registry calls cap tombstones at 24h.
- Response (`200 OK`):

```json
{
  "revoked": true,
  "closed_sockets": 2
}
```

### 3.2 In-Memory Registry and Lifecycle Guarantees

`viewerGrantRegistry` maintains two maps under a single mutex:

- `active`: `grant_id -> handle_id -> cancelFunc`
- `revoked`: `grant_id -> expiresAt` (bounded to 65,536 entries; expired entries swept automatically; if full on a new revoke, evicts the soonest-to-expire tombstone so a fresh revocation never fails open).

Lifecycle invariants:

1. `Register(grantID, cancel)` atomically checks `revoked[grantID]`. If a live tombstone exists, registration is refused immediately and no hotel dial occurs (`403 viewer_grant_revoked`).
2. In `proxyGuestPortWS` (only when `viewer_grants_enabled` is true):
   - When `X-Cathedral-Viewer-Grant-Token` is supplied, the broker runs `b.viewerGrants.Verify(token, fence)` against `(bid, h.cfg.ID, hid, port, Origin)` and fails closed (`401`/`403`/`503`) on invalid, expired, over-TTL, wrong-audience, wrong-origin, fence-mismatched, revoked, or replayed tokens before dialing the hotel, then registers the socket under `claims.GrantID`.
   - Bare `X-Cathedral-Viewer-Grant-ID` (without a signed token) is trusted only from authenticated API proxy guests (never self-serve or dedicated runtime guests, and further restricted to `viewer_grant_proxy_guests` when configured); other guests receive `403 viewer_grant_token_required`.
   - Neither `X-Cathedral-Viewer-Grant-Token` nor `X-Cathedral-Viewer-Grant-ID` is forwarded to the hotel.
   - One registry handle spans both the hotel handshake and the post-101 `pumpWebSocketWatched` loop. The cancel target atomically transitions from handshake context cancellation to closing both the client `net.Conn` and upstream hotel `io.ReadWriteCloser`.
3. `Revoke(grantID, expiresAt)` records the tombstone, detaches every active cancel handle for `grantID`, releases the registry mutex, invokes all cancel functions, and returns the exact count of closed sockets (`closed_sockets`).
4. Because one handle covers handshake through pump, there is no double-counting and no race window between 101 upgrade and pump startup where a revocation can be missed.
5. Room deletion (`registerRoomCall` and `portSocketRoomLive` 5s ticker) and `guestPortWSMaxSession` (2h hard session cap) remain active as independent backstops.

### 3.3 Multi-Broker Fan-Out and Restart Semantics

- If multiple broker replicas serve viewer traffic, the control plane pushes `POST /v1/broker/viewer-grants/revoke` to every broker replica in parallel (or routes revocation to the broker instance serving the sandbox's hotel).
- A broker restart closes all active WebSockets automatically. Because stream-grant handshake tokens are short-lived (`<= 60s`), a restarted broker rejects any reconnecting client once its short-lived token expires; for immediate post-restart protection of longer grants, the control plane may replay active revocations or keep grant token `exp` at `<= 60s` so replay across restarts is bounded to one minute.

---

## 4. Byte-Window Rate-Limit Parity and Wildcard TLS Termination (`cathedralusercontent.com`)

### 4.1 Byte-Window Rate-Limit Parity

Existing broker protections (`broker/guest_port_ws.go`) cap concurrent port sockets at `32` per guest per hotel (`429 port_sockets_guest_limit`, `Retry-After: 5`), enforce a 30s handshake timeout, a 15m idle timeout, and a 2h max session duration. Moving the desktop WebSocket relay out of Python requires byte-rate parity in the Go pump before opening public viewer traffic:

| Dimension | Default Limit | Enforcement Action |
|---|---|---|
| Concurrent sockets per guest per hotel | 32 (existing `guestPortSocketsPerHotel`) | Reject handshake with `429 port_sockets_guest_limit` + `Retry-After: 5`. |
| Concurrent sockets per `grant_id` | 4 (allows main stream + audio/clipboard/reconnect overlap) | Reject handshake with `429 viewer_grant_socket_limit`. |
| Upstream bytes (browser -> guest) | 2 MiB / 10s rolling window (burst 4 MiB); tighter for `"view"` mode (64 KiB / 10s for pings/acks only) | Close socket with WebSocket close / TCP close and log `viewer_rate_limit_upstream`. |
| Downstream bytes (guest -> browser) | 60 MiB / 10s rolling window (~48 Mbps peak for 1080p60 WebCodecs/VNC burst), sustained 25 MiB / 10s (~20 Mbps) | Backpressure read pacing first (token bucket sleep bounded by 500ms); close socket if sustained abuse exceeds 2x hard ceiling. |
| Aggregate per-hotel egress guard | Configurable per hotel (default 200 Mbps soft budget across viewer sockets) | Fair-share token refill reduction across active viewer pumps on that hotel. |

Implementation plan for the pump stage: wrap `pipe()` in `pumpWebSocketWatched` with an optional `*byteWindowLimiter` (token bucket / sliding 1s buckets over a 10s window) attached only to viewer-grant sockets, keeping raw `ctcli` and terminal sockets untouched unless explicitly opted in.

### 4.2 Wildcard TLS Termination Plan for `cathedralusercontent.com`

Desktop viewer pages and WebSockets must never share an origin with the Polaris dashboard (`app.polariscomputer.com`) or with other sandboxes:

1. **Origin Isolation**:
   - Each viewer session or sandbox binds to a dedicated subdomain under `cathedralusercontent.com`, e.g. `https://<viewer-slug>.cathedralusercontent.com` (or `https://<sandbox-slug>.<region>.cathedralusercontent.com`).
   - Browser same-origin policy isolates cookies, `localStorage`, IndexedDB, and WebCodecs/Clipboard permissions per sandbox.
   - The signed stream-grant `origin` claim pins the exact expected `Origin` header on the WebSocket upgrade request; mismatches fail closed at the relay before dialing the hotel.

2. **Wildcard Certificate Issuance and Renewal**:
   - Issue `*.cathedralusercontent.com` (and per-region `*.<region>.cathedralusercontent.com` if regional edge relays are used) via Let's Encrypt DNS-01 using Cloudflare scoped DNS-edit tokens, reusing the DNS-01 automation model established in `broker/acme_dns.go`.
   - Store TLS private keys only on the edge terminator (mode `600`, automated zero-downtime reload via `GetCertificate` hook or Caddy/Envoy/Nginx reload). Hotel hosts never hold the `cathedralusercontent.com` wildcard key.

3. **Edge TLS Termination to Go Broker Hop**:
   - Terminate public TLS 1.3 (HTTP/1.1 ALPN for WebSocket upgrade routes; HTTP/2 disabled on WS upgrade locations or converted cleanly to HTTP/1.1 `Upgrade: websocket` upstream, since h2/h2c hides RFC 6455 Upgrade as documented in `broker/README.md`).
   - Forward `Origin`, `Sec-WebSocket-*`, and stream-grant credential (via `Sec-WebSocket-Protocol` subprotocol carrier such as `cathedral.vgrant.<token>` or dedicated auth header; never in URL query strings so tokens do not leak into access logs or referrers).
   - Apply strict response headers on viewer shell HTML: `Content-Security-Policy` restricting `connect-src` to `wss://<exact-viewer-host>`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
   - Broker-to-hotel leg remains unchanged: attested guest TLS (`guest_tls` / SPKI pin) over private network with hotel Bearer key never exposed to the browser.

---

## 5. Selkies WebCodecs-over-WS (`pixelflux`) vs noVNC Bake-Off and Native `view_only`

### 5.1 License-Clean Media Stack Audit

Before shipping a WebCodecs desktop streamer into commercial sealed images, every component in the capture/encode pipeline must avoid GPL/AGPL copyleft obligations on proprietary broker/control-plane binaries:

| Component | License | Commercial Compatibility | Notes |
|---|---|---|---|
| Selkies core / `pixelflux` capture & WS streamer | MPL-2.0 | Clean (file-level weak copyleft; publish modifications to MPL-2.0 files only, keep separate from proprietary broker) | Runs inside the guest desktop container; communicates over standard WebSocket. |
| WebP (`libwebp`) | BSD-3-Clause | Clean | Strong text/UI sharpness, low CPU on static/text screens. |
| VP9 (`libvpx`) | BSD-3-Clause | Clean | Royalty-free video codec supported natively by browser WebCodecs `VideoDecoder`. |
| OpenH264 (Cisco `libopenh264`) | BSD-2-Clause | Clean (software H.264 without GPL `x264`) | Optional fallback when WebCodecs VP9 HW decode is unavailable; avoid GPL `x264` and `--enable-gpl` FFmpeg builds strictly. |
| noVNC / TigerVNC / WayVNC (baseline) | MPL-2.0 / GPL-2.0 (server process in guest) | Baseline already isolated inside guest image | RFB over WebSocket via websockify or native WS listener. |

Build gate: the Selkies image build MUST assert `ldd` / package manifest contains zero `libx264`, `libx265`, or GPL-compiled `ffmpeg` shared libraries.

### 5.2 Bake-Off Benchmark Protocol (`n >= 10`)

Evaluate Selkies WebCodecs-over-WS (`pixelflux` with WebP, VP9, and OpenH264 profiles) against the current noVNC (TigerVNC/WayVNC + Tight/ZRLE) baseline on identical hardware before choosing the default Phase 4 transport.

**Fixed Testbed**:
- Room class: `desktop-pool-4x8` (4 vCPU, 8 GiB RAM, SEV-SNP sealed hotel, software encoding only).
- Display geometry: `1280x800` (primary laptop viewport) and `1920x1080` (full HD stress).
- Network profiles: (a) LAN / low-RTT (`< 10ms`, 0% loss) and (b) realistic broadband (`60ms` RTT, 0.2% loss, 20 Mbps cap via `tc netem`).
- Sample size: **`n >= 10` independent runs** per `(transport, codec_profile, resolution, network_profile)` cell. Discard 1 warmup run per fresh room; report median, p50, p95, and IQR across all `n >= 10` measured runs.

**Synthetic Workloads**:
1. **Input-to-frame latency probe**: Inject timestamped synthetic keydown / cursor-click events over the viewer WebSocket that trigger a deterministic high-contrast pixel marker (colored patch / QR timestamp) in a guest X11/Wayland harness; measure browser `performance.now()` delta from input send to decoded frame paint (`requestAnimationFrame` after WebCodecs/canvas draw). 200 samples per run.
2. **Scrolling FPS**: Continuous smooth scroll (`60 Hz` wheel events for 30s) on a dense documentation + code-editor page in Chromium inside the guest. Measure client-rendered unique frame rate (sustained FPS and 1% low FPS).
3. **Terminal flood**: `seq 1 100000` in a maximized terminal emulator for 15s (worst-case full-screen text churn).
4. **Static idle**: 60s static desktop with blinking cursor only (verifies idle bandwidth and CPU drop).

**Metrics Collected per Run**:

| Metric | Measurement Method | Target Promotion Gate (Selkies over noVNC) |
|---|---|---|
| Input-to-frame p50 (ms) | Client-to-paint marker timestamp delta | `<= 60 ms` on LAN, `<= 120 ms` at 60ms RTT, and `>= 25%` better than noVNC |
| Input-to-frame p95 (ms) | 95th percentile across 200 probes per run | `<= 110 ms` on LAN, `<= 200 ms` at 60ms RTT |
| Scrolling FPS (sustained / 1% low) | Unique painted frames per second on browser canvas | `>= 30 FPS` sustained (`>= 20 FPS` 1% low) at 1280x800 on 4 vCPU |
| Guest CPU on 4 vCPU (%) | `cgroup` `cpu.stat` `usage_usec` delta over workload window (400% = 4 full cores) | `< 150%` (<= 1.5 cores) during 1280x800 scroll; `< 10%` at idle |
| Bandwidth (Mbps) | Broker socket byte counters (upstream + downstream) | `<= 12 Mbps` during 1280x800 scroll; `< 0.05 Mbps` at idle |
| Time to first frame (ms) | WS open to first decoded full frame | `<= 800 ms` p95 |

### 5.3 Protocol-Native `view_only` Enforcement (No Fragile RFB Proxy Parser)

The Go broker MUST remain a raw-byte WebSocket pump (`pumpWebSocketWatched`) and MUST NOT parse or filter RFB or Selkies application frames in the proxy layer.

Why an RFB proxy parser is rejected:
- RFB frame boundaries depend on negotiated security types, client-requested encodings, stateful `SetEncodings` / `ClientCutText` / QEMU extended key events, and variable-length pseudo-encodings. Any parser mismatch desynchronizes the stream or introduces security bypasses where an unknown message type sneaks input events past the filter.
- Maintaining protocol-specific parsers in the broker couples broker releases to desktop server versions and breaks binary pass-through simplicity.

**Protocol-Native Enforcement Design**:

1. **Dual-Port Server Binding (works for both Selkies and VNC)**:
   - The guest desktop supervisor binds two localhost listeners inside the room:
     - **Control port** (e.g. `127.0.0.1:6080`): accepts framebuffer, audio/clipboard, and keyboard/pointer input.
     - **View-only port** (e.g. `127.0.0.1:6081`): runs the desktop streamer in native read-only mode (`-ViewOnly` / WayVNC view-only listener / Selkies `--view-only` input-disabled endpoint) where the guest server drops or rejects all keyboard, pointer, and clipboard-write events at the protocol handler itself.
   - The control plane mints `"mode": "view"` grants ONLY with `"port": 6081` and `"mode": "control"` grants with `"port": 6080`.
   - The Go broker enforces the exact `(hotel, room_id, port)` placement fence and mode-to-port policy (a `"view"` grant can never target the control port, even if the browser manipulates the URL).

2. **Selkies Native Session Capability Flag (defense in depth)**:
   - On the Selkies view-only listener (or single-daemon mode), input channels/messages are disabled at session accept time in the server process, so even if a malicious browser sends raw input JSON/binary packets over the WebSocket, the server ignores them without relying on client UI state or broker frame inspection.
   - Combined with the tighter upstream byte-window cap for `"view"` sockets (64 KiB / 10s, Section 4.1), a read-only viewer cannot inject input or flood the upstream pipe.

---

## 6. Go Broker Implementation Summary (This Slice)

| File | Responsibility |
|---|---|
| `broker/viewer_grants.go` | Config loader (`loadViewerGrantKeys`), strict RFC 6454 origin validator (`isValidViewerOrigin`), Ed25519 signer/verifier (`signViewerGrant`, `viewerGrantVerifier`), thread-safe active-socket & tombstone registry (`viewerGrantRegistry`), `viewerGrantState`, live WS grant resolver (`resolveGuestPortWSGrant`, `isViewerGrantProxyGuest`), and `POST /v1/broker/viewer-grants/revoke` handler. |
| `broker/main.go` | Default-off config fields (`viewer_grants_enabled`, `viewer_grant_public_keys`, `viewer_grant_proxy_guests`), startup/`-check-config`/reload validation via `validateTopConfig`, wiring in `loadBroker`, and operator route registration. |
| `broker/guest_port_ws.go` | Live `X-Cathedral-Viewer-Grant-Token` verification and proxy-guest `X-Cathedral-Viewer-Grant-ID` tracking in `proxyGuestPortWS` via `resolveGuestPortWSGrant`, gated strictly on `b.viewerGrantsEnabled()`. |
| `broker/viewer_grants_test.go` | Unit, integration, live TCP/WS revocation, default-off, and `-race` concurrency tests. |
