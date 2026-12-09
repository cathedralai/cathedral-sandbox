package main

// Viewer stream grants and live WebSocket revocation (Phase 4 Go WS relay gate,
// docs/DESKTOP_GO_WS_RELAY_SPEC.md).
//
// Strictly default-off: when viewer_grants_enabled is false (the default),
// viewerGrants is nil, POST /v1/broker/viewer-grants/revoke answers 503
// viewer_grants_disabled, and proxyGuestPortWS takes its unchanged path.
//
// Wire format (compact JWS-style, base64url raw, no padding, "." separated):
//
//	token = b64url(header) "." b64url(payload) "." b64url(ed25519_sig)
//
//	header  = {"kid": <key-id>, "alg": "EdDSA"}
//	payload = {"v": "v1", "grant_id": ..., "jti": ..., "sandbox_id": ...,
//	           "hotel": ..., "room_id": ..., "port": ...,
//	           "mode": "view" | "control",
//	           "iat": <unix>, "nbf": <unix, optional>, "exp": <unix>,
//	           "origin": ...}

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	viewerGrantVersion          = "v1"
	viewerGrantAlg              = "EdDSA"
	viewerGrantModeView         = "view"
	viewerGrantModeControl      = "control"
	viewerGrantHeaderID         = "X-Cathedral-Viewer-Grant-ID"
	viewerGrantMaxTokenLen      = 8192
	viewerGrantMaxIDLen         = 256
	viewerGrantDefaultSkew      = 5 * time.Second
	viewerGrantDefaultMaxJTI    = 65536
	viewerGrantDefaultMaxRevoke = 65536
	viewerGrantSweepInterval    = time.Minute
	viewerGrantDefaultRevokeTTL = guestPortWSMaxSession
	viewerGrantMaxRevokeTTL     = 24 * time.Hour
	viewerGrantRevokeBodyMax    = 16 << 10
)

var (
	errViewerGrantMalformed       = errors.New("viewer grant malformed")
	errViewerGrantUnsupportedAlg  = errors.New("viewer grant unsupported alg")
	errViewerGrantUnknownKey      = errors.New("viewer grant unknown kid")
	errViewerGrantBadSig          = errors.New("viewer grant invalid signature")
	errViewerGrantUnsupportedVer  = errors.New("viewer grant unsupported version")
	errViewerGrantInvalidClaims   = errors.New("viewer grant invalid claims")
	errViewerGrantInvalidMode     = errors.New("viewer grant invalid mode")
	errViewerGrantExpired         = errors.New("viewer grant expired")
	errViewerGrantNotYetValid     = errors.New("viewer grant not yet valid")
	errViewerGrantFenceMismatch   = errors.New("viewer grant placement fence mismatch")
	errViewerGrantOriginMismatch  = errors.New("viewer grant origin mismatch")
	errViewerGrantRevoked         = errors.New("viewer grant revoked")
	errViewerGrantReplayed        = errors.New("viewer grant jti replayed")
	errViewerGrantReplayCacheFull = errors.New("viewer grant replay cache full")
)

// viewerGrantKeySet maps key id (kid) to an Ed25519 public key.
type viewerGrantKeySet map[string]ed25519.PublicKey

type viewerGrantHeader struct {
	Kid string `json:"kid"`
	Alg string `json:"alg"`
}

// viewerGrantClaims is the signed v1 stream-grant payload.
type viewerGrantClaims struct {
	V         string `json:"v"`
	GrantID   string `json:"grant_id"`
	JTI       string `json:"jti"`
	SandboxID string `json:"sandbox_id"`
	Hotel     string `json:"hotel"`
	RoomID    string `json:"room_id"`
	Port      int    `json:"port"`
	Mode      string `json:"mode"`
	Iat       int64  `json:"iat"`
	Nbf       int64  `json:"nbf,omitempty"`
	Exp       int64  `json:"exp"`
	Origin    string `json:"origin"`
}

// viewerGrantFence names the exact placement target a verified stream grant
// must match. Hotel, RoomID, and Port are required; SandboxID and Origin are
// checked when non-empty.
type viewerGrantFence struct {
	SandboxID string
	Hotel     string
	RoomID    string
	Port      int
	Origin    string
}

// parseViewerGrantPublicKey decodes a 32-byte Ed25519 public key encoded as
// 64-character hex or standard/URL base64 (with or without padding).
func parseViewerGrantPublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty public key")
	}
	if len(s) == ed25519.PublicKeySize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		b, err := enc.DecodeString(s)
		if err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, errors.New("must be a 32-byte Ed25519 public key in hex or base64")
}

// loadViewerGrantKeys validates viewer_grants_enabled and
// viewer_grant_public_keys. When both are unset, returns (nil, nil).
func loadViewerGrantKeys(c config) (viewerGrantKeySet, error) {
	if !c.ViewerGrantsEnabled && len(c.ViewerGrantPublicKeys) == 0 {
		return nil, nil
	}
	if c.ViewerGrantsEnabled && len(c.ViewerGrantPublicKeys) == 0 {
		return nil, errors.New("config: viewer_grants_enabled needs viewer_grant_public_keys")
	}
	keys := make(viewerGrantKeySet, len(c.ViewerGrantPublicKeys))
	for kid, raw := range c.ViewerGrantPublicKeys {
		k := strings.TrimSpace(kid)
		if k == "" || k != kid || len(k) > viewerGrantMaxIDLen {
			return nil, fmt.Errorf("config: viewer_grant_public_keys has invalid kid %q", kid)
		}
		pub, err := parseViewerGrantPublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("config: viewer_grant_public_keys[%q]: %w", kid, err)
		}
		keys[k] = pub
	}
	return keys, nil
}

// signViewerGrant signs claims with priv under kid using Ed25519. Intended for
// tests and tooling; production brokers hold public keys only.
func signViewerGrant(kid string, priv ed25519.PrivateKey, claims viewerGrantClaims) (string, error) {
	if strings.TrimSpace(kid) == "" {
		return "", errors.New("viewer grant kid required")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("viewer grant invalid Ed25519 private key")
	}
	hb, err := json.Marshal(viewerGrantHeader{Kid: kid, Alg: viewerGrantAlg})
	if err != nil {
		return "", err
	}
	pb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// viewerGrantRegistry tracks active WebSocket cancel callbacks and live
// revocation tombstones keyed by grant_id. All methods are safe for concurrent
// use.
type viewerGrantRegistry struct {
	mu         sync.Mutex
	now        func() time.Time
	nextID     uint64
	active     map[string]map[uint64]func()
	revoked    map[string]time.Time
	maxRevoked int
	lastSweep  time.Time
}

func newViewerGrantRegistry(now func() time.Time) *viewerGrantRegistry {
	if now == nil {
		now = time.Now
	}
	return &viewerGrantRegistry{
		now:        now,
		active:     map[string]map[uint64]func(){},
		revoked:    map[string]time.Time{},
		maxRevoked: viewerGrantDefaultMaxRevoke,
	}
}

func (r *viewerGrantRegistry) sweepRevokedLocked(now time.Time) {
	for id, exp := range r.revoked {
		if !now.Before(exp) {
			delete(r.revoked, id)
		}
	}
	r.lastSweep = now
}

// IsRevoked reports whether grantID has a live revocation tombstone.
func (r *viewerGrantRegistry) IsRevoked(grantID string) bool {
	if r == nil || grantID == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	exp, ok := r.revoked[grantID]
	if !ok {
		return false
	}
	if !r.now().Before(exp) {
		delete(r.revoked, grantID)
		return false
	}
	return true
}

// Register tracks cancel under grantID and returns an idempotent unregister
// callback. If grantID is already revoked (or invalid), Register refuses
// immediately and returns ok=false.
func (r *viewerGrantRegistry) Register(grantID string, cancel func()) (unregister func(), ok bool) {
	if r == nil || grantID == "" || cancel == nil {
		return func() {}, false
	}
	r.mu.Lock()
	now := r.now()
	if exp, revoked := r.revoked[grantID]; revoked {
		if now.Before(exp) {
			r.mu.Unlock()
			return func() {}, false
		}
		delete(r.revoked, grantID)
	}
	r.nextID++
	id := r.nextID
	m := r.active[grantID]
	if m == nil {
		m = map[uint64]func(){}
		r.active[grantID] = m
	}
	m[id] = cancel
	r.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if cur := r.active[grantID]; cur != nil {
				delete(cur, id)
				if len(cur) == 0 {
					delete(r.active, grantID)
				}
			}
			r.mu.Unlock()
		})
	}, true
}

// Revoke records a revocation tombstone for grantID until expiresAt and
// immediately invokes every registered cancel callback for that grantID.
// Returns the number of active sockets closed.
func (r *viewerGrantRegistry) Revoke(grantID string, expiresAt time.Time) int {
	if r == nil || grantID == "" {
		return 0
	}
	r.mu.Lock()
	now := r.now()
	if !r.lastSweep.IsZero() && now.Sub(r.lastSweep) >= viewerGrantSweepInterval {
		r.sweepRevokedLocked(now)
	}
	if expiresAt.After(now) {
		if cur, exists := r.revoked[grantID]; exists {
			if expiresAt.After(cur) {
				r.revoked[grantID] = expiresAt
			}
		} else {
			if len(r.revoked) >= r.maxRevoked {
				r.sweepRevokedLocked(now)
			}
			if len(r.revoked) >= r.maxRevoked {
				// Never fail a fresh revocation open: evict the soonest-to-expire tombstone.
				var victim string
				var earliest time.Time
				for id, exp := range r.revoked {
					if victim == "" || exp.Before(earliest) {
						victim = id
						earliest = exp
					}
				}
				if victim != "" {
					delete(r.revoked, victim)
				}
			}
			r.revoked[grantID] = expiresAt
			if r.lastSweep.IsZero() {
				r.lastSweep = now
			}
		}
	}
	handles := r.active[grantID]
	delete(r.active, grantID)
	cancels := make([]func(), 0, len(handles))
	for _, fn := range handles {
		cancels = append(cancels, fn)
	}
	r.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	return len(cancels)
}

// ActiveCount returns the number of currently registered sockets for grantID.
func (r *viewerGrantRegistry) ActiveCount(grantID string) int {
	if r == nil || grantID == "" {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.active[grantID])
}

// viewerGrantVerifier verifies Ed25519-signed stream grants against a rotating
// keyset, clock skew bound, placement fence, revocation registry, and bounded
// single-use JTI replay cache.
type viewerGrantVerifier struct {
	keys      viewerGrantKeySet
	registry  *viewerGrantRegistry
	clockSkew time.Duration
	now       func() time.Time

	jtiMu     sync.Mutex
	seenJTI   map[string]time.Time
	maxJTI    int
	lastSweep time.Time
}

func newViewerGrantVerifier(keys viewerGrantKeySet, registry *viewerGrantRegistry, now func() time.Time) *viewerGrantVerifier {
	if now == nil {
		now = time.Now
	}
	cloned := make(viewerGrantKeySet, len(keys))
	for kid, pub := range keys {
		cloned[kid] = append(ed25519.PublicKey(nil), pub...)
	}
	return &viewerGrantVerifier{
		keys:      cloned,
		registry:  registry,
		clockSkew: viewerGrantDefaultSkew,
		now:       now,
		seenJTI:   map[string]time.Time{},
		maxJTI:    viewerGrantDefaultMaxJTI,
	}
}

func (v *viewerGrantVerifier) sweepJTILocked(now time.Time) {
	for id, exp := range v.seenJTI {
		if !now.Before(exp) {
			delete(v.seenJTI, id)
		}
	}
	v.lastSweep = now
}

// Verify verifies token against the configured keyset, time bounds, placement
// fence, revocation tombstones, and single-use JTI replay cache.
func (v *viewerGrantVerifier) Verify(token string, fence viewerGrantFence) (viewerGrantClaims, error) {
	var zero viewerGrantClaims
	if v == nil || token == "" || len(token) > viewerGrantMaxTokenLen {
		return zero, errViewerGrantMalformed
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return zero, errViewerGrantMalformed
	}
	hd, pd, sd := parts[0], parts[1], parts[2]
	if hd == "" || pd == "" || sd == "" {
		return zero, errViewerGrantMalformed
	}

	hb, err := b64urlDecode(hd)
	if err != nil {
		return zero, errViewerGrantMalformed
	}
	var hdr viewerGrantHeader
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return zero, errViewerGrantMalformed
	}
	if hdr.Alg != viewerGrantAlg {
		return zero, errViewerGrantUnsupportedAlg
	}
	pub, ok := v.keys[hdr.Kid]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return zero, errViewerGrantUnknownKey
	}

	// Verify signature over exact received bytes before trusting any claim.
	sig, err := b64urlDecode(sd)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return zero, errViewerGrantBadSig
	}
	if !ed25519.Verify(pub, []byte(hd+"."+pd), sig) {
		return zero, errViewerGrantBadSig
	}

	pb, err := b64urlDecode(pd)
	if err != nil {
		return zero, errViewerGrantMalformed
	}
	var claims viewerGrantClaims
	if err := json.Unmarshal(pb, &claims); err != nil {
		return zero, errViewerGrantMalformed
	}

	if claims.V != viewerGrantVersion {
		return zero, errViewerGrantUnsupportedVer
	}
	if claims.Mode != viewerGrantModeView && claims.Mode != viewerGrantModeControl {
		return zero, errViewerGrantInvalidMode
	}
	if claims.GrantID == "" || len(claims.GrantID) > viewerGrantMaxIDLen ||
		claims.JTI == "" || len(claims.JTI) > viewerGrantMaxIDLen ||
		claims.SandboxID == "" || len(claims.SandboxID) > viewerGrantMaxIDLen ||
		claims.Hotel == "" || claims.RoomID == "" || claims.Origin == "" ||
		claims.Port < 1 || claims.Port > 65535 ||
		claims.Iat <= 0 || claims.Exp <= claims.Iat || claims.Nbf < 0 ||
		(claims.Nbf > 0 && claims.Exp <= claims.Nbf) {
		return zero, errViewerGrantInvalidClaims
	}

	now := v.now()
	skew := v.clockSkew
	if skew < 0 {
		skew = 0
	}
	expAt := time.Unix(claims.Exp, 0)
	if !now.Before(expAt.Add(skew)) {
		return zero, errViewerGrantExpired
	}
	if now.Add(skew).Before(time.Unix(claims.Iat, 0)) {
		return zero, errViewerGrantNotYetValid
	}
	if claims.Nbf > 0 && now.Add(skew).Before(time.Unix(claims.Nbf, 0)) {
		return zero, errViewerGrantNotYetValid
	}

	// Enforce exact hotel + room_id + port placement fence (and optional sandbox_id / origin).
	if fence.Hotel == "" || fence.RoomID == "" || fence.Port < 1 || fence.Port > 65535 {
		return zero, errViewerGrantFenceMismatch
	}
	if claims.Hotel != fence.Hotel || claims.RoomID != fence.RoomID || claims.Port != fence.Port {
		return zero, errViewerGrantFenceMismatch
	}
	if fence.SandboxID != "" && claims.SandboxID != fence.SandboxID {
		return zero, errViewerGrantFenceMismatch
	}
	if fence.Origin != "" && claims.Origin != fence.Origin {
		return zero, errViewerGrantOriginMismatch
	}

	// Check grant revocation before burning single-use JTI.
	if v.registry != nil && v.registry.IsRevoked(claims.GrantID) {
		return zero, errViewerGrantRevoked
	}

	// Single-use JTI replay defense with bounded cache and expiry sweep.
	v.jtiMu.Lock()
	if !v.lastSweep.IsZero() && now.Sub(v.lastSweep) >= viewerGrantSweepInterval {
		v.sweepJTILocked(now)
	}
	if prevExp, seen := v.seenJTI[claims.JTI]; seen {
		if now.Before(prevExp) {
			v.jtiMu.Unlock()
			return zero, errViewerGrantReplayed
		}
		delete(v.seenJTI, claims.JTI)
	}
	if len(v.seenJTI) >= v.maxJTI {
		v.sweepJTILocked(now)
		if len(v.seenJTI) >= v.maxJTI {
			v.jtiMu.Unlock()
			return zero, errViewerGrantReplayCacheFull
		}
	}
	v.seenJTI[claims.JTI] = expAt.Add(skew)
	if v.lastSweep.IsZero() {
		v.lastSweep = now
	}
	v.jtiMu.Unlock()

	return claims, nil
}

// viewerGrantState holds the broker's active viewer grant verifier and live
// socket revocation registry. Nil when viewer grants are disabled.
type viewerGrantState struct {
	registry *viewerGrantRegistry
	verifier *viewerGrantVerifier
}

func newViewerGrantState(keys viewerGrantKeySet, now func() time.Time) *viewerGrantState {
	reg := newViewerGrantRegistry(now)
	ver := newViewerGrantVerifier(keys, reg, now)
	return &viewerGrantState{registry: reg, verifier: ver}
}

func (s *viewerGrantState) now() time.Time {
	return s.registry.now()
}

func (s *viewerGrantState) Register(grantID string, cancel func()) (func(), bool) {
	return s.registry.Register(grantID, cancel)
}

func (s *viewerGrantState) Revoke(grantID string, expiresAt time.Time) int {
	return s.registry.Revoke(grantID, expiresAt)
}

func (s *viewerGrantState) IsRevoked(grantID string) bool {
	return s.registry.IsRevoked(grantID)
}

func (s *viewerGrantState) Verify(token string, fence viewerGrantFence) (viewerGrantClaims, error) {
	return s.verifier.Verify(token, fence)
}

func (b *broker) viewerGrantsEnabled() bool {
	return b.viewerGrants != nil
}

// handleViewerGrantRevoke serves POST /v1/broker/viewer-grants/revoke.
// Operator key only; returns 503 viewer_grants_disabled when viewer grants are
// off (the default).
func (b *broker) handleViewerGrantRevoke(w http.ResponseWriter, r *http.Request) {
	if !b.isOperator(r) {
		writeErr(w, 401, "unauthorized", "operator key required")
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		writeErr(w, 405, "method_not_allowed", "POST only")
		return
	}
	if !b.viewerGrantsEnabled() {
		writeErr(w, 503, "viewer_grants_disabled", "viewer grants are disabled on this broker")
		return
	}
	var req struct {
		GrantID    string  `json:"grant_id"`
		TTLSeconds float64 `json:"ttl_seconds,omitempty"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, viewerGrantRevokeBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, 400, "invalid_json", `body must be {"grant_id": "...", "ttl_seconds": ...}`)
		return
	}
	var trailing struct{}
	if err := dec.Decode(&trailing); err != io.EOF {
		writeErr(w, 400, "invalid_json", "unexpected trailing data in JSON body")
		return
	}
	grantID := strings.TrimSpace(req.GrantID)
	if grantID == "" || len(grantID) > viewerGrantMaxIDLen {
		writeErr(w, 400, "invalid_grant_id", "grant_id must be a non-empty string")
		return
	}
	if req.TTLSeconds < 0 || math.IsNaN(req.TTLSeconds) || math.IsInf(req.TTLSeconds, 0) {
		writeErr(w, 400, "invalid_ttl_seconds", "ttl_seconds must be non-negative")
		return
	}
	ttl := viewerGrantDefaultRevokeTTL
	if req.TTLSeconds > 0 {
		if req.TTLSeconds >= viewerGrantMaxRevokeTTL.Seconds() {
			ttl = viewerGrantMaxRevokeTTL
		} else {
			ttl = time.Duration(req.TTLSeconds * float64(time.Second))
		}
	}
	closed := b.viewerGrants.Revoke(grantID, b.viewerGrants.now().Add(ttl))
	writeJSON(w, 200, map[string]any{
		"revoked":        true,
		"closed_sockets": closed,
	})
}
