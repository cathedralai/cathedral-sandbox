package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func genViewerKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func sampleViewerClaims(now time.Time) viewerGrantClaims {
	return viewerGrantClaims{
		V:         "v1",
		Aud:       viewerGrantAudience,
		GrantID:   "vg-100",
		JTI:       "jti-100",
		SandboxID: "b.room-42",
		Hotel:     "b",
		RoomID:    "room-42",
		Port:      6080,
		Mode:      "view",
		Iat:       now.Unix(),
		Nbf:       now.Unix(),
		Exp:       now.Add(60 * time.Second).Unix(),
		Origin:    "https://v-sbx100.cathedralusercontent.com",
	}
}

func sampleViewerFence() viewerGrantFence {
	return viewerGrantFence{
		Audience:  viewerGrantAudience,
		SandboxID: "b.room-42",
		Hotel:     "b",
		RoomID:    "room-42",
		Port:      6080,
		Origin:    "https://v-sbx100.cathedralusercontent.com",
	}
}

func TestViewerGrantConfigDefaultOffAndKeyFormats(t *testing.T) {
	// Default-off: neither set returns (nil, nil).
	keys, err := loadViewerGrantKeys(config{})
	if err != nil || keys != nil {
		t.Fatalf("empty config: keys=%v err=%v, want nil nil", keys, err)
	}

	// Enabled without keys must fail closed.
	if _, err := loadViewerGrantKeys(config{ViewerGrantsEnabled: true}); err == nil {
		t.Fatal("expected error when viewer_grants_enabled is true without public keys")
	}

	pub1, _ := genViewerKey(t)
	pub2, _ := genViewerKey(t)
	pub3, _ := genViewerKey(t)

	// Supports standard base64, raw URL base64, and 64-char hex.
	cfg := config{
		ViewerGrantsEnabled: true,
		ViewerGrantPublicKeys: map[string]string{
			"k-std": base64.StdEncoding.EncodeToString(pub1),
			"k-url": base64.RawURLEncoding.EncodeToString(pub2),
			"k-hex": hex.EncodeToString(pub3),
		},
		Guests:                 []guestConfig{{ID: "api-proxy"}},
		ViewerGrantProxyGuests: []string{"api-proxy"},
	}
	keys, err = loadViewerGrantKeys(cfg)
	if err != nil {
		t.Fatalf("valid keys failed: %v", err)
	}
	if len(keys) != 3 || !keys["k-std"].Equal(pub1) || !keys["k-url"].Equal(pub2) || !keys["k-hex"].Equal(pub3) {
		t.Fatalf("decoded keys did not match input keys")
	}

	// Unknown guest in viewer_grant_proxy_guests fails closed.
	badProxy := cfg
	badProxy.ViewerGrantProxyGuests = []string{"unknown-guest"}
	if _, err := loadViewerGrantKeys(badProxy); err == nil {
		t.Fatal("expected error for unknown viewer_grant_proxy_guests entry")
	}

	// Invalid public key and empty kid fail closed even when viewer_grants_enabled is false.
	for name, bad := range map[string]map[string]string{
		"empty key":  {"k1": ""},
		"short key":  {"k1": base64.StdEncoding.EncodeToString([]byte("short"))},
		"bad hex":    {"k1": strings.Repeat("z", 64)},
		"empty kid":  {"": hex.EncodeToString(pub1)},
		"spaced kid": {" k1 ": hex.EncodeToString(pub1)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadViewerGrantKeys(config{ViewerGrantPublicKeys: bad}); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}

	// loadBroker keeps viewerGrants nil when viewer_grants_enabled is false even if keys are staged.
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "broker.json")
	raw, _ := json.Marshal(map[string]any{
		"listen":                   "127.0.0.1:0",
		"viewer_grants_enabled":    false,
		"viewer_grant_public_keys": map[string]string{"k1": hex.EncodeToString(pub1)},
	})
	if err := os.WriteFile(cfgFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := loadBroker(cfgFile)
	if err != nil {
		t.Fatalf("loadBroker staged-off: %v", err)
	}
	if b.viewerGrantsEnabled() {
		t.Fatal("viewerGrants should remain off when viewer_grants_enabled is false")
	}

	// Enabling viewer_grants_enabled activates viewerGrants in loadBroker.
	rawOn, _ := json.Marshal(map[string]any{
		"listen":                   "127.0.0.1:0",
		"viewer_grants_enabled":    true,
		"viewer_grant_public_keys": map[string]string{"k1": hex.EncodeToString(pub1)},
	})
	if err := os.WriteFile(cfgFile, rawOn, 0o600); err != nil {
		t.Fatal(err)
	}
	bOn, err := loadBroker(cfgFile)
	if err != nil {
		t.Fatalf("loadBroker enabled: %v", err)
	}
	if !bOn.viewerGrantsEnabled() {
		t.Fatal("viewerGrants should be enabled when viewer_grants_enabled is true")
	}
}

func TestViewerGrantDefaultOffRouteAndSocketUntouched(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)

	// Default-off: operator POST /v1/broker/viewer-grants/revoke answers 503 viewer_grants_disabled.
	code, doc := tc.call(t, "operator-key", "POST", "/v1/broker/viewer-grants/revoke", map[string]any{
		"grant_id":    "vg-1",
		"ttl_seconds": 60,
	})
	if code != 503 {
		t.Fatalf("status %d %v, want 503", code, doc)
	}
	if got := doc["error"].(map[string]any)["code"]; got != "viewer_grants_disabled" {
		t.Fatalf("error code %v, want viewer_grants_disabled", got)
	}

	// Non-operator gets 401 unauthorized (does not leak disabled state).
	code, _ = tc.call(t, "key1", "POST", "/v1/broker/viewer-grants/revoke", map[string]any{"grant_id": "vg-1"})
	if code != 401 {
		t.Fatalf("guest key status %d, want 401", code)
	}
	code, _ = tc.call(t, "", "POST", "/v1/broker/viewer-grants/revoke", map[string]any{"grant_id": "vg-1"})
	if code != 401 {
		t.Fatalf("no key status %d, want 401", code)
	}

	// Non-POST as operator gets 405 method_not_allowed.
	code, _ = tc.call(t, "operator-key", "GET", "/v1/broker/viewer-grants/revoke", nil)
	if code != 405 {
		t.Fatalf("GET status %d, want 405", code)
	}

	// Existing guest_port_ws works identically even if grant headers are sent while disabled.
	conn, rd, resp := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
		viewerGrantHeaderID:    "vg-ignored",
		viewerGrantHeaderToken: "not-a-valid-token",
	}, "hi")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d, want 101", resp.StatusCode)
	}
	if got := termReadN(t, rd, 2); got != "hi" {
		t.Fatalf("echo %q, want hi", got)
	}
	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if got := termReadN(t, rd, 4); got != "pong" {
		t.Fatalf("echo %q, want pong", got)
	}
}

func TestViewerGrantVerifyValidRotationAndModes(t *testing.T) {
	now := time.Unix(1_765_276_800, 0)
	pub1, priv1 := genViewerKey(t)
	pub2, priv2 := genViewerKey(t)

	reg := newViewerGrantRegistry(func() time.Time { return now })
	ver := newViewerGrantVerifier(viewerGrantKeySet{"k1": pub1, "k2": pub2}, reg, func() time.Time { return now })

	// Valid "view" grant signed with k1.
	c1 := sampleViewerClaims(now)
	c1.Mode = "view"
	c1.JTI = "jti-k1"
	tok1, err := signViewerGrant("k1", priv1, c1)
	if err != nil {
		t.Fatal(err)
	}
	got1, err := ver.Verify(tok1, sampleViewerFence())
	if err != nil {
		t.Fatalf("verify k1 view failed: %v", err)
	}
	if got1.GrantID != c1.GrantID || got1.Mode != "view" || got1.Port != 6080 {
		t.Fatalf("unexpected claims: %+v", got1)
	}

	// Valid "control" grant signed with rotated key k2.
	c2 := sampleViewerClaims(now)
	c2.Mode = "control"
	c2.JTI = "jti-k2"
	tok2, err := signViewerGrant("k2", priv2, c2)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := ver.Verify(tok2, sampleViewerFence())
	if err != nil {
		t.Fatalf("verify k2 control failed: %v", err)
	}
	if got2.Mode != "control" {
		t.Fatalf("mode %q, want control", got2.Mode)
	}

	// Explicit mode pin on fence rejects mismatched mode.
	cMode := sampleViewerClaims(now)
	cMode.Mode = "control"
	cMode.JTI = "jti-mode-pin"
	tokMode, _ := signViewerGrant("k2", priv2, cMode)
	viewOnlyFence := sampleViewerFence()
	viewOnlyFence.Mode = "view"
	if _, err := ver.Verify(tokMode, viewOnlyFence); !errors.Is(err, errViewerGrantInvalidMode) {
		t.Fatalf("mode pin mismatch err=%v, want errViewerGrantInvalidMode", err)
	}

	// Unknown kid rejected.
	c3 := sampleViewerClaims(now)
	c3.JTI = "jti-unknown"
	tok3, _ := signViewerGrant("k-unknown", priv1, c3)
	if _, err := ver.Verify(tok3, sampleViewerFence()); !errors.Is(err, errViewerGrantUnknownKey) {
		t.Fatalf("unknown kid err=%v, want errViewerGrantUnknownKey", err)
	}

	// Signed with priv1 but claiming kid k2 must fail signature verification.
	c4 := sampleViewerClaims(now)
	c4.JTI = "jti-mismatch-key"
	tok4, _ := signViewerGrant("k2", priv1, c4)
	if _, err := ver.Verify(tok4, sampleViewerFence()); !errors.Is(err, errViewerGrantBadSig) {
		t.Fatalf("wrong key err=%v, want errViewerGrantBadSig", err)
	}
}

func TestViewerGrantVerifyRejectionsMaxTTLAndStrictFences(t *testing.T) {
	now := time.Unix(1_765_276_800, 0)
	curNow := now
	pub, priv := genViewerKey(t)
	reg := newViewerGrantRegistry(func() time.Time { return curNow })
	ver := newViewerGrantVerifier(viewerGrantKeySet{"k1": pub}, reg, func() time.Time { return curNow })

	sign := func(mutate func(*viewerGrantClaims)) string {
		c := sampleViewerClaims(now)
		if mutate != nil {
			mutate(&c)
		}
		tok, err := signViewerGrant("k1", priv, c)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	// Hard max-TTL bound (300s): rejects long-lived tokens that could pin JTI replay entries.
	tokTooLong := sign(func(c *viewerGrantClaims) {
		c.JTI = "jti-ttl-301"
		c.Exp = now.Add(viewerGrantMaxTTL + time.Second).Unix()
	})
	if _, err := ver.Verify(tokTooLong, sampleViewerFence()); !errors.Is(err, errViewerGrantTTLTooLong) {
		t.Fatalf("exp-iat 301s err=%v, want errViewerGrantTTLTooLong", err)
	}
	tokYears := sign(func(c *viewerGrantClaims) {
		c.JTI = "jti-ttl-years"
		c.Exp = now.Add(365 * 24 * time.Hour).Unix()
	})
	if _, err := ver.Verify(tokYears, sampleViewerFence()); !errors.Is(err, errViewerGrantTTLTooLong) {
		t.Fatalf("1y ttl err=%v, want errViewerGrantTTLTooLong", err)
	}
	// Exact 300s boundary is allowed.
	tokMaxOK := sign(func(c *viewerGrantClaims) {
		c.JTI = "jti-ttl-300"
		c.Exp = now.Add(viewerGrantMaxTTL).Unix()
	})
	if _, err := ver.Verify(tokMaxOK, sampleViewerFence()); err != nil {
		t.Fatalf("exact maxTTL 300s failed: %v", err)
	}

	// Strict audience enforcement: missing or wrong aud fails closed.
	for _, badAud := range []string{"", "other-service", "cathedral-api"} {
		tok := sign(func(c *viewerGrantClaims) {
			c.JTI = "jti-aud-" + badAud
			c.Aud = badAud
		})
		if _, err := ver.Verify(tok, sampleViewerFence()); !errors.Is(err, errViewerGrantInvalidAudience) {
			t.Fatalf("aud %q err=%v, want errViewerGrantInvalidAudience", badAud, err)
		}
	}

	// Strict origin format validation in claims.
	for _, badOrigin := range []string{"", "null", "javascript:alert(1)", "https://v.cathedralusercontent.com/path", "https://user@v.cathedralusercontent.com"} {
		tok := sign(func(c *viewerGrantClaims) {
			c.JTI = "jti-origin-" + badOrigin
			c.Origin = badOrigin
		})
		if _, err := ver.Verify(tok, sampleViewerFence()); !errors.Is(err, errViewerGrantInvalidClaims) {
			t.Fatalf("bad claim origin %q err=%v, want errViewerGrantInvalidClaims", badOrigin, err)
		}
	}

	// Expired beyond clock skew (5s) rejected.
	tokExpired := sign(func(c *viewerGrantClaims) {
		c.JTI = "jti-exp"
		c.Iat = now.Add(-120 * time.Second).Unix()
		c.Nbf = now.Add(-120 * time.Second).Unix()
		c.Exp = now.Add(-6 * time.Second).Unix()
	})
	if _, err := ver.Verify(tokExpired, sampleViewerFence()); !errors.Is(err, errViewerGrantExpired) {
		t.Fatalf("expired err=%v, want errViewerGrantExpired", err)
	}

	// Within small clock skew (3s past exp) accepted.
	tokSkewExp := sign(func(c *viewerGrantClaims) {
		c.JTI = "jti-skew-exp"
		c.Iat = now.Add(-60 * time.Second).Unix()
		c.Nbf = now.Add(-60 * time.Second).Unix()
		c.Exp = now.Add(-3 * time.Second).Unix()
	})
	if _, err := ver.Verify(tokSkewExp, sampleViewerFence()); err != nil {
		t.Fatalf("within exp skew failed: %v", err)
	}

	// nbf beyond clock skew rejected; within clock skew accepted.
	tokFutureNbf := sign(func(c *viewerGrantClaims) {
		c.JTI = "jti-future-nbf"
		c.Nbf = now.Add(10 * time.Second).Unix()
		c.Exp = now.Add(120 * time.Second).Unix()
	})
	if _, err := ver.Verify(tokFutureNbf, sampleViewerFence()); !errors.Is(err, errViewerGrantNotYetValid) {
		t.Fatalf("future nbf err=%v, want errViewerGrantNotYetValid", err)
	}
	tokSkewNbf := sign(func(c *viewerGrantClaims) {
		c.JTI = "jti-skew-nbf"
		c.Nbf = now.Add(3 * time.Second).Unix()
		c.Exp = now.Add(120 * time.Second).Unix()
	})
	if _, err := ver.Verify(tokSkewNbf, sampleViewerFence()); err != nil {
		t.Fatalf("within nbf skew failed: %v", err)
	}

	// Strict placement, sandbox_id, and origin fence checks (empty values MUST fail closed).
	fenceCases := map[string]struct {
		fence viewerGrantFence
		want  error
	}{
		"wrong hotel": {
			fence: viewerGrantFence{SandboxID: "b.room-42", Hotel: "other-hotel", RoomID: "room-42", Port: 6080, Origin: "https://v-sbx100.cathedralusercontent.com"},
			want:  errViewerGrantFenceMismatch,
		},
		"wrong room_id": {
			fence: viewerGrantFence{SandboxID: "b.room-42", Hotel: "b", RoomID: "room-999", Port: 6080, Origin: "https://v-sbx100.cathedralusercontent.com"},
			want:  errViewerGrantFenceMismatch,
		},
		"wrong port": {
			fence: viewerGrantFence{SandboxID: "b.room-42", Hotel: "b", RoomID: "room-42", Port: 6081, Origin: "https://v-sbx100.cathedralusercontent.com"},
			want:  errViewerGrantFenceMismatch,
		},
		"wrong sandbox_id": {
			fence: viewerGrantFence{SandboxID: "b.room-other", Hotel: "b", RoomID: "room-42", Port: 6080, Origin: "https://v-sbx100.cathedralusercontent.com"},
			want:  errViewerGrantFenceMismatch,
		},
		"empty sandbox_id fails closed": {
			fence: viewerGrantFence{SandboxID: "", Hotel: "b", RoomID: "room-42", Port: 6080, Origin: "https://v-sbx100.cathedralusercontent.com"},
			want:  errViewerGrantFenceMismatch,
		},
		"wrong origin": {
			fence: viewerGrantFence{SandboxID: "b.room-42", Hotel: "b", RoomID: "room-42", Port: 6080, Origin: "https://evil.example.com"},
			want:  errViewerGrantOriginMismatch,
		},
		"empty origin fails closed": {
			fence: viewerGrantFence{SandboxID: "b.room-42", Hotel: "b", RoomID: "room-42", Port: 6080, Origin: ""},
			want:  errViewerGrantOriginMismatch,
		},
	}
	for name, tc := range fenceCases {
		t.Run(name, func(t *testing.T) {
			tok := sign(func(c *viewerGrantClaims) { c.JTI = "jti-" + name })
			if _, err := ver.Verify(tok, tc.fence); !errors.Is(err, tc.want) {
				t.Fatalf("%s: err=%v, want %v", name, err, tc.want)
			}
		})
	}

	// Invalid mode rejected.
	for _, badMode := range []string{"", "admin", "rw", "VIEW"} {
		tok := sign(func(c *viewerGrantClaims) {
			c.JTI = "jti-mode-" + badMode
			c.Mode = badMode
		})
		if _, err := ver.Verify(tok, sampleViewerFence()); !errors.Is(err, errViewerGrantInvalidMode) {
			t.Fatalf("mode %q: err=%v, want errViewerGrantInvalidMode", badMode, err)
		}
	}

	// Unsupported version rejected.
	tokV2 := sign(func(c *viewerGrantClaims) {
		c.V = "v2"
		c.JTI = "jti-v2"
	})
	if _, err := ver.Verify(tokV2, sampleViewerFence()); !errors.Is(err, errViewerGrantUnsupportedVer) {
		t.Fatalf("v2 err=%v, want errViewerGrantUnsupportedVer", err)
	}

	// Tampered payload rejected.
	goodTok := sign(func(c *viewerGrantClaims) { c.JTI = "jti-tamper" })
	parts := strings.Split(goodTok, ".")
	tamperedClaims := sampleViewerClaims(now)
	tamperedClaims.Mode = "control"
	tamperedClaims.JTI = "jti-tamper"
	tpb, _ := json.Marshal(tamperedClaims)
	tamperedTok := parts[0] + "." + base64.RawURLEncoding.EncodeToString(tpb) + "." + parts[2]
	if _, err := ver.Verify(tamperedTok, sampleViewerFence()); !errors.Is(err, errViewerGrantBadSig) {
		t.Fatalf("tampered payload err=%v, want errViewerGrantBadSig", err)
	}

	// Tampered signature rejected.
	sigBytes, _ := b64urlDecode(parts[2])
	sigBytes[0] ^= 0xff
	badSigTok := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sigBytes)
	if _, err := ver.Verify(badSigTok, sampleViewerFence()); !errors.Is(err, errViewerGrantBadSig) {
		t.Fatalf("tampered sig err=%v, want errViewerGrantBadSig", err)
	}

	// Wrong alg in header rejected.
	badHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"kid":"k1","alg":"none"}`))
	if _, err := ver.Verify(badHdr+"."+parts[1]+"."+parts[2], sampleViewerFence()); !errors.Is(err, errViewerGrantUnsupportedAlg) {
		t.Fatalf("alg none err=%v, want errViewerGrantUnsupportedAlg", err)
	}

	// Malformed tokens rejected.
	for _, bad := range []string{"", "not-a-token", "a.b", "a.b.c.d", ".."} {
		if _, err := ver.Verify(bad, sampleViewerFence()); !errors.Is(err, errViewerGrantMalformed) {
			t.Fatalf("malformed %q err=%v, want errViewerGrantMalformed", bad, err)
		}
	}

	// Single-use JTI replay rejected on second Verify.
	replayTok := sign(func(c *viewerGrantClaims) { c.JTI = "jti-once" })
	if _, err := ver.Verify(replayTok, sampleViewerFence()); err != nil {
		t.Fatalf("first verify failed: %v", err)
	}
	if _, err := ver.Verify(replayTok, sampleViewerFence()); !errors.Is(err, errViewerGrantReplayed) {
		t.Fatalf("replay err=%v, want errViewerGrantReplayed", err)
	}

	// Bounded JTI cache sweeps expired entries and fails closed when full of live entries.
	smallVer := newViewerGrantVerifier(viewerGrantKeySet{"k1": pub}, reg, func() time.Time { return curNow })
	smallVer.maxJTI = 2
	for i := 0; i < 2; i++ {
		tok := sign(func(c *viewerGrantClaims) {
			c.JTI = fmt.Sprintf("jti-cap-%d", i)
			c.Exp = curNow.Add(30 * time.Second).Unix()
		})
		if _, err := smallVer.Verify(tok, sampleViewerFence()); err != nil {
			t.Fatalf("cap insert %d failed: %v", i, err)
		}
	}
	tokFull := sign(func(c *viewerGrantClaims) {
		c.JTI = "jti-cap-overflow"
		c.Exp = curNow.Add(30 * time.Second).Unix()
	})
	if _, err := smallVer.Verify(tokFull, sampleViewerFence()); !errors.Is(err, errViewerGrantReplayCacheFull) {
		t.Fatalf("full cache err=%v, want errViewerGrantReplayCacheFull", err)
	}
	// Advance clock past previous JTI expiries + skew so sweep frees room.
	curNow = now.Add(40 * time.Second)
	tokAfterSweep := sign(func(c *viewerGrantClaims) {
		c.JTI = "jti-after-sweep"
		c.Iat = curNow.Unix()
		c.Nbf = curNow.Unix()
		c.Exp = curNow.Add(60 * time.Second).Unix()
	})
	if _, err := smallVer.Verify(tokAfterSweep, sampleViewerFence()); err != nil {
		t.Fatalf("after sweep failed: %v", err)
	}

	// Revoked grant_id rejected by Verify, and unblocked after tombstone expires.
	reg.Revoke("vg-revoked", curNow.Add(20*time.Second))
	tokRev := sign(func(c *viewerGrantClaims) {
		c.GrantID = "vg-revoked"
		c.JTI = "jti-rev-1"
		c.Iat = curNow.Unix()
		c.Nbf = curNow.Unix()
		c.Exp = curNow.Add(60 * time.Second).Unix()
	})
	if _, err := ver.Verify(tokRev, sampleViewerFence()); !errors.Is(err, errViewerGrantRevoked) {
		t.Fatalf("revoked grant err=%v, want errViewerGrantRevoked", err)
	}
	curNow = curNow.Add(25 * time.Second)
	if _, err := ver.Verify(tokRev, sampleViewerFence()); err != nil {
		t.Fatalf("after tombstone expiry failed (jti should not have been burned while revoked): %v", err)
	}

	// Registry enforces hard max tombstone TTL (24h) and max-entry cap.
	smallReg := newViewerGrantRegistry(func() time.Time { return curNow })
	smallReg.maxRevoked = 2
	smallReg.Revoke("vg-cap-1", curNow.Add(10*time.Second))
	smallReg.Revoke("vg-cap-2", curNow.Add(365*24*time.Hour)) // clamped to 24h
	smallReg.Revoke("vg-cap-3", curNow.Add(60*time.Second))   // evicts soonest-to-expire (vg-cap-1)
	if smallReg.IsRevoked("vg-cap-1") {
		t.Fatal("soonest-to-expire tombstone vg-cap-1 should have been evicted at cap")
	}
	if !smallReg.IsRevoked("vg-cap-2") || !smallReg.IsRevoked("vg-cap-3") {
		t.Fatal("newer tombstones should remain revoked")
	}
	curNow = curNow.Add(viewerGrantMaxRevokeTTL + time.Second)
	if smallReg.IsRevoked("vg-cap-2") {
		t.Fatal("vg-cap-2 should have expired at 24h max tombstone cap")
	}
}

func TestViewerGrantLiveSocketRevocationAndRejectsSubsequent(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)
	pub, _ := genViewerKey(t)
	tc.b.viewerGrants = newViewerGrantState(viewerGrantKeySet{"k1": pub}, nil)

	// Open 2 live WS sockets under grant "vg-live-1", 1 under "vg-other", and 1 untracked.
	c1, rd1, resp1 := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
		viewerGrantHeaderID: "vg-live-1",
	}, "a1")
	if resp1.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("c1 status %d, want 101", resp1.StatusCode)
	}
	if got := termReadN(t, rd1, 2); got != "a1" {
		t.Fatalf("c1 echo %q", got)
	}

	c2, rd2, resp2 := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
		viewerGrantHeaderID: "vg-live-1",
	}, "a2")
	if resp2.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("c2 status %d, want 101", resp2.StatusCode)
	}
	if got := termReadN(t, rd2, 2); got != "a2" {
		t.Fatalf("c2 echo %q", got)
	}

	cOther, rdOther, respOther := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
		viewerGrantHeaderID: "vg-other",
	}, "ok")
	if respOther.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("cOther status %d, want 101", respOther.StatusCode)
	}
	if got := termReadN(t, rdOther, 2); got != "ok" {
		t.Fatalf("cOther echo %q", got)
	}

	cRaw, rdRaw, respRaw := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", nil, "rw")
	if respRaw.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("cRaw status %d, want 101", respRaw.StatusCode)
	}
	if got := termReadN(t, rdRaw, 2); got != "rw" {
		t.Fatalf("cRaw echo %q", got)
	}

	// Ensure X-Cathedral-Viewer-Grant-ID is never forwarded to the hotel.
	hotel.mu.Lock()
	for i, h := range hotel.got {
		if v := h.Get(viewerGrantHeaderID); v != "" {
			hotel.mu.Unlock()
			t.Fatalf("hotel request %d leaked %s=%q", i, viewerGrantHeaderID, v)
		}
	}
	dialsBeforeRevoke := len(hotel.got)
	hotel.mu.Unlock()

	if got := tc.b.viewerGrants.registry.ActiveCount("vg-live-1"); got != 2 {
		t.Fatalf("active count for vg-live-1 = %d, want 2", got)
	}

	// Revoke vg-live-1 via operator route.
	code, doc := tc.call(t, "operator-key", "POST", "/v1/broker/viewer-grants/revoke", map[string]any{
		"grant_id":    "vg-live-1",
		"ttl_seconds": 300,
	})
	if code != 200 {
		t.Fatalf("revoke status %d %v, want 200", code, doc)
	}
	if doc["revoked"] != true || doc["closed_sockets"] != float64(2) {
		t.Fatalf("revoke body %v, want revoked=true closed_sockets=2", doc)
	}

	// Both sockets registered under vg-live-1 terminate immediately.
	expectPortWSClosed(t, c1, rd1, 2*time.Second)
	expectPortWSClosed(t, c2, rd2, 2*time.Second)

	// Unrelated grant socket and untracked socket stay open and keep echoing.
	if _, err := cOther.Write([]byte("still")); err != nil {
		t.Fatalf("cOther write failed: %v", err)
	}
	if got := termReadN(t, rdOther, 5); got != "still" {
		t.Fatalf("cOther echo %q, want still", got)
	}
	if _, err := cRaw.Write([]byte("alive")); err != nil {
		t.Fatalf("cRaw write failed: %v", err)
	}
	if got := termReadN(t, rdRaw, 5); got != "alive" {
		t.Fatalf("cRaw echo %q, want alive", got)
	}

	// Subsequent connection using revoked grant_id is rejected immediately with 403 before dialing hotel.
	_, _, respAfter := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
		viewerGrantHeaderID: "vg-live-1",
	}, "")
	if respAfter.StatusCode != 403 {
		t.Fatalf("post-revoke status %d, want 403", respAfter.StatusCode)
	}
	if errCode := termErrBody(t, respAfter)["error"].(map[string]any)["code"]; errCode != "viewer_grant_revoked" {
		t.Fatalf("post-revoke code %v, want viewer_grant_revoked", errCode)
	}
	hotel.mu.Lock()
	dialsAfterRevoke := len(hotel.got)
	hotel.mu.Unlock()
	if dialsAfterRevoke != dialsBeforeRevoke {
		t.Fatalf("hotel was dialed %d extra time(s) for a revoked grant", dialsAfterRevoke-dialsBeforeRevoke)
	}

	// Revoking again is idempotent and reports closed_sockets=0.
	code, doc = tc.call(t, "operator-key", "POST", "/v1/broker/viewer-grants/revoke", map[string]any{
		"grant_id": "vg-live-1",
	})
	if code != 200 || doc["revoked"] != true || doc["closed_sockets"] != float64(0) {
		t.Fatalf("repeat revoke: status=%d body=%v", code, doc)
	}

	// Bad revoke payloads (including ttl_seconds > 86400) return 400.
	for name, body := range map[string]any{
		"empty grant_id": map[string]any{"grant_id": "   "},
		"negative ttl":   map[string]any{"grant_id": "vg-x", "ttl_seconds": -5},
		"excessive ttl":  map[string]any{"grant_id": "vg-x", "ttl_seconds": 86401},
		"unknown field":  map[string]any{"grant_id": "vg-x", "extra": true},
	} {
		code, _ := tc.call(t, "operator-key", "POST", "/v1/broker/viewer-grants/revoke", body)
		if code != 400 {
			t.Fatalf("%s: status %d, want 400", name, code)
		}
	}
}

func TestViewerGrantLiveWSSignedTokenVerificationAndProxyRestriction(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)
	pub, priv := genViewerKey(t)
	tc.b.viewerGrants = newViewerGrantState(viewerGrantKeySet{"k1": pub}, nil)

	// Extract hotelID ("b") and hotel-local roomID from bid ("b.<hid>").
	hotelID, hid, ok := strings.Cut(room, ".")
	if !ok {
		t.Fatalf("unexpected room id %q", room)
	}
	origin := "https://v-live.cathedralusercontent.com"

	mint := func(mutate func(*viewerGrantClaims)) string {
		now := time.Now()
		c := viewerGrantClaims{
			V:         "v1",
			Aud:       viewerGrantAudience,
			GrantID:   "vg-tok-1",
			JTI:       fmt.Sprintf("jti-%d", time.Now().UnixNano()),
			SandboxID: room,
			Hotel:     hotelID,
			RoomID:    hid,
			Port:      6080,
			Mode:      "control",
			Iat:       now.Unix(),
			Nbf:       now.Unix(),
			Exp:       now.Add(60 * time.Second).Unix(),
			Origin:    origin,
		}
		if mutate != nil {
			mutate(&c)
		}
		tok, err := signViewerGrant("k1", priv, c)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	// 1. Valid signed X-Cathedral-Viewer-Grant-Token upgrades cleanly, never leaks token to hotel, and revokes live.
	validTok := mint(func(c *viewerGrantClaims) { c.JTI = "jti-live-ok" })
	conn, rd, resp := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
		"Origin":               origin,
		viewerGrantHeaderToken: validTok,
	}, "live")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("valid token status %d %v, want 101", resp.StatusCode, termErrBody(t, resp))
	}
	if got := termReadN(t, rd, 4); got != "live" {
		t.Fatalf("echo %q, want live", got)
	}
	hotel.mu.Lock()
	if v := hotel.got[0].Get(viewerGrantHeaderToken); v != "" {
		hotel.mu.Unlock()
		t.Fatalf("hotel leaked %s=%q", viewerGrantHeaderToken, v)
	}
	dialsAfterValid := len(hotel.got)
	hotel.mu.Unlock()

	// 2. Replaying the same signed token fails closed with 401 viewer_grant_replayed before dialing hotel.
	_, _, respReplay := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
		"Origin":               origin,
		viewerGrantHeaderToken: validTok,
	}, "")
	if respReplay.StatusCode != 401 {
		t.Fatalf("replay status %d, want 401", respReplay.StatusCode)
	}
	if code := termErrBody(t, respReplay)["error"].(map[string]any)["code"]; code != "viewer_grant_replayed" {
		t.Fatalf("replay code %v, want viewer_grant_replayed", code)
	}

	// 3. Invalid token, over-TTL token, wrong Origin, wrong port, wrong aud, and mismatched Grant-ID header all fail closed without dialing hotel.
	badCases := []struct {
		name       string
		path       string
		hdr        map[string]string
		wantStatus int
		wantCode   string
	}{
		{
			name:       "malformed token",
			path:       "/v1/sandboxes/" + room + "/ports/6080/ws",
			hdr:        map[string]string{"Origin": origin, viewerGrantHeaderToken: "bad.tok.sig"},
			wantStatus: 401,
			wantCode:   "viewer_grant_invalid",
		},
		{
			name: "over-TTL token",
			path: "/v1/sandboxes/" + room + "/ports/6080/ws",
			hdr: map[string]string{
				"Origin": origin,
				viewerGrantHeaderToken: mint(func(c *viewerGrantClaims) {
					c.JTI = "jti-live-ttl"
					c.Exp = time.Now().Add(10 * time.Minute).Unix()
				}),
			},
			wantStatus: 401,
			wantCode:   "viewer_grant_ttl_too_long",
		},
		{
			name: "wrong audience",
			path: "/v1/sandboxes/" + room + "/ports/6080/ws",
			hdr: map[string]string{
				"Origin": origin,
				viewerGrantHeaderToken: mint(func(c *viewerGrantClaims) {
					c.JTI = "jti-live-aud"
					c.Aud = "wrong-aud"
				}),
			},
			wantStatus: 401,
			wantCode:   "viewer_grant_invalid_audience",
		},
		{
			name: "wrong origin header",
			path: "/v1/sandboxes/" + room + "/ports/6080/ws",
			hdr: map[string]string{
				"Origin":               "https://attacker.example.com",
				viewerGrantHeaderToken: mint(func(c *viewerGrantClaims) { c.JTI = "jti-live-origin" }),
			},
			wantStatus: 403,
			wantCode:   "viewer_grant_origin_mismatch",
		},
		{
			name: "wrong port fence",
			path: "/v1/sandboxes/" + room + "/ports/6081/ws",
			hdr: map[string]string{
				"Origin":               origin,
				viewerGrantHeaderToken: mint(func(c *viewerGrantClaims) { c.JTI = "jti-live-port" }),
			},
			wantStatus: 403,
			wantCode:   "viewer_grant_fence_mismatch",
		},
		{
			name: "mismatched grant id header",
			path: "/v1/sandboxes/" + room + "/ports/6080/ws",
			hdr: map[string]string{
				"Origin":               origin,
				viewerGrantHeaderID:    "vg-different",
				viewerGrantHeaderToken: mint(func(c *viewerGrantClaims) { c.JTI = "jti-live-id-mismatch" }),
			},
			wantStatus: 403,
			wantCode:   "viewer_grant_mismatch",
		},
	}
	for _, bc := range badCases {
		t.Run(bc.name, func(t *testing.T) {
			_, _, r := portWSDial(t, srv, bc.path, bc.hdr, "")
			if r.StatusCode != bc.wantStatus {
				t.Fatalf("%s: status %d, want %d", bc.name, r.StatusCode, bc.wantStatus)
			}
			if code := termErrBody(t, r)["error"].(map[string]any)["code"]; code != bc.wantCode {
				t.Fatalf("%s: code %v, want %s", bc.name, code, bc.wantCode)
			}
		})
	}

	hotel.mu.Lock()
	if len(hotel.got) != dialsAfterValid {
		hotel.mu.Unlock()
		t.Fatalf("rejected token handshakes dialed hotel %d extra time(s)", len(hotel.got)-dialsAfterValid)
	}
	hotel.mu.Unlock()

	// 4. Revoking the grant closes the token-authenticated live socket immediately, and fresh tokens for that grant fail closed with 403 viewer_grant_revoked.
	code, doc := tc.call(t, "operator-key", "POST", "/v1/broker/viewer-grants/revoke", map[string]any{
		"grant_id":    "vg-tok-1",
		"ttl_seconds": 300,
	})
	if code != 200 || doc["closed_sockets"] != float64(1) {
		t.Fatalf("revoke signed socket: status=%d doc=%v", code, doc)
	}
	expectPortWSClosed(t, conn, rd, 2*time.Second)

	freshTokRevokedGrant := mint(func(c *viewerGrantClaims) { c.JTI = "jti-after-revoke" })
	_, _, respRev := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
		"Origin":               origin,
		viewerGrantHeaderToken: freshTokRevokedGrant,
	}, "")
	if respRev.StatusCode != 403 {
		t.Fatalf("revoked grant token status %d, want 403", respRev.StatusCode)
	}
	if errCode := termErrBody(t, respRev)["error"].(map[string]any)["code"]; errCode != "viewer_grant_revoked" {
		t.Fatalf("revoked grant token code %v, want viewer_grant_revoked", errCode)
	}

	// 5. Bare X-Cathedral-Viewer-Grant-ID is refused for non-proxy guests (when ViewerGrantProxyGuests restricts it or guest is selfServe), while signed token still works.
	tc.b.cfg.ViewerGrantProxyGuests = []string{"other-api-proxy"}
	_, _, respNoTok := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
		viewerGrantHeaderID: "vg-untrusted",
	}, "")
	if respNoTok.StatusCode != 403 {
		t.Fatalf("non-proxy bare grant id status %d, want 403", respNoTok.StatusCode)
	}
	if errCode := termErrBody(t, respNoTok)["error"].(map[string]any)["code"]; errCode != "viewer_grant_token_required" {
		t.Fatalf("non-proxy bare grant id code %v, want viewer_grant_token_required", errCode)
	}
	// Signed token from the same guest is still accepted.
	tokNonProxy := mint(func(c *viewerGrantClaims) {
		c.GrantID = "vg-tok-2"
		c.JTI = "jti-non-proxy-signed"
	})
	_, rd2, resp2 := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
		"Origin":               origin,
		viewerGrantHeaderToken: tokNonProxy,
	}, "ok")
	if resp2.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("non-proxy signed token status %d %v, want 101", resp2.StatusCode, termErrBody(t, resp2))
	}
	if got := termReadN(t, rd2, 2); got != "ok" {
		t.Fatalf("echo %q, want ok", got)
	}
}

func TestViewerGrantRevokeMidHandshake(t *testing.T) {
	started := make(chan struct{})
	releaseHotel := make(chan struct{})
	tc := newChain(t)
	advertiseGuestPortWS(tc, "b", 1)
	room := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	tc.hotels["b"].upgrade = func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
		case <-releaseHotel:
		}
	}
	pub, _ := genViewerKey(t)
	tc.b.viewerGrants = newViewerGrantState(viewerGrantKeySet{"k1": pub}, nil)

	hs := httptest.NewServer(tc.b.handler())
	t.Cleanup(hs.Close)
	defer close(releaseHotel)

	respCh := make(chan *http.Response, 1)
	go func() {
		_, _, resp := portWSDial(t, hs, "/v1/sandboxes/"+room+"/ports/6080/ws", map[string]string{
			viewerGrantHeaderID: "vg-mid-hs",
		}, "")
		respCh <- resp
	}()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("hotel handshake never started")
	}

	code, doc := tc.call(t, "operator-key", "POST", "/v1/broker/viewer-grants/revoke", map[string]any{
		"grant_id":    "vg-mid-hs",
		"ttl_seconds": 60,
	})
	if code != 200 || doc["closed_sockets"] != float64(1) {
		t.Fatalf("mid-handshake revoke: %d %v", code, doc)
	}

	select {
	case resp := <-respCh:
		if resp.StatusCode != 403 {
			t.Fatalf("mid-handshake status %d, want 403", resp.StatusCode)
		}
		if errCode := termErrBody(t, resp)["error"].(map[string]any)["code"]; errCode != "viewer_grant_revoked" {
			t.Fatalf("mid-handshake code %v, want viewer_grant_revoked", errCode)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("mid-handshake request did not terminate after revoke")
	}
}

func TestViewerGrantRegistryAndVerifierConcurrencyRace(t *testing.T) {
	now := time.Now()
	pub, priv := genViewerKey(t)
	state := newViewerGrantState(viewerGrantKeySet{"k1": pub}, func() time.Time { return now })

	const workers = 16
	const iters = 40

	var cancelled atomic.Int64
	var wg sync.WaitGroup

	// Concurrent Register / Unregister / Revoke / IsRevoked across shared grants.
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				gid := fmt.Sprintf("vg-race-%d", i%8)
				unreg, ok := state.Register(gid, func() {
					cancelled.Add(1)
				})
				if ok {
					if i%3 == 0 {
						state.Revoke(gid, now.Add(time.Minute))
					}
					unreg()
					unreg() // idempotent double unregister
				}
				_ = state.IsRevoked(gid)
			}
		}(w)
	}

	// Concurrent Verify with unique and intentionally colliding JTIs.
	sharedClaims := sampleViewerClaims(now)
	sharedClaims.GrantID = "vg-verify-shared"
	sharedClaims.JTI = "jti-collide"
	sharedTok, err := signViewerGrant("k1", priv, sharedClaims)
	if err != nil {
		t.Fatal(err)
	}
	var sharedAccepted atomic.Int64

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			if _, err := state.Verify(sharedTok, sampleViewerFence()); err == nil {
				sharedAccepted.Add(1)
			}
			for i := 0; i < iters; i++ {
				c := sampleViewerClaims(now)
				c.GrantID = fmt.Sprintf("vg-unique-%d-%d", wid, i)
				c.JTI = fmt.Sprintf("jti-unique-%d-%d", wid, i)
				tok, err := signViewerGrant("k1", priv, c)
				if err != nil {
					t.Errorf("sign failed: %v", err)
					return
				}
				if _, err := state.Verify(tok, sampleViewerFence()); err != nil {
					t.Errorf("verify unique %s failed: %v", c.JTI, err)
					return
				}
			}
		}(w)
	}

	wg.Wait()

	if got := sharedAccepted.Load(); got != 1 {
		t.Fatalf("colliding single-use JTI accepted %d times, want exactly 1", got)
	}
	for i := 0; i < 8; i++ {
		gid := fmt.Sprintf("vg-race-%d", i)
		if n := state.registry.ActiveCount(gid); n != 0 {
			t.Fatalf("leaked %d active handles for %s", n, gid)
		}
	}
}

// portWSDialRawHeaders dials a raw WebSocket HTTP/1.1 request with an explicit
// ordered slice of header (name, value) pairs, allowing duplicate or empty
// headers to be sent on the wire verbatim.
func portWSDialRawHeaders(t *testing.T, srv *httptest.Server, path string, extra [][2]string) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var sb strings.Builder
	sb.WriteString("GET " + path + " HTTP/1.1\r\nHost: broker\r\n")
	sb.WriteString("Authorization: Bearer key1\r\n")
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: keep-alive, Upgrade\r\n")
	sb.WriteString("Sec-WebSocket-Key: " + testWSKey + "\r\n")
	sb.WriteString("Sec-WebSocket-Version: 13\r\n")
	sb.WriteString("X-Guest-Target: /app\r\n")
	for _, kv := range extra {
		sb.WriteString(kv[0] + ": " + kv[1] + "\r\n")
	}
	sb.WriteString("\r\n")
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		t.Fatal(err)
	}
	rd := bufio.NewReader(conn)
	resp, err := http.ReadResponse(rd, nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestViewerGrantMultiHeaderAndEmptyHeaderFailClosed(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)
	pub, priv := genViewerKey(t)
	tc.b.viewerGrants = newViewerGrantState(viewerGrantKeySet{"k1": pub}, nil)

	hotelID, hid, ok := strings.Cut(room, ".")
	if !ok {
		t.Fatalf("unexpected room id %q", room)
	}
	origin := "https://v-multi.cathedralusercontent.com"

	mint := func(jti string) string {
		now := time.Now()
		tok, err := signViewerGrant("k1", priv, viewerGrantClaims{
			V:         "v1",
			Aud:       viewerGrantAudience,
			GrantID:   "vg-multi-1",
			JTI:       jti,
			SandboxID: room,
			Hotel:     hotelID,
			RoomID:    hid,
			Port:      6080,
			Mode:      "view",
			Iat:       now.Unix(),
			Nbf:       now.Unix(),
			Exp:       now.Add(60 * time.Second).Unix(),
			Origin:    origin,
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	path := "/v1/sandboxes/" + room + "/ports/6080/ws"
	cases := []struct {
		name       string
		hdrs       [][2]string
		wantStatus int
		wantCode   string
	}{
		{
			name: "empty first token smuggles real second token",
			hdrs: [][2]string{
				{viewerGrantHeaderToken, ""},
				{viewerGrantHeaderToken, mint("jti-dup-1")},
				{"Origin", origin},
			},
			wantStatus: 401,
			wantCode:   "viewer_grant_invalid",
		},
		{
			name: "two valid tokens rejected",
			hdrs: [][2]string{
				{viewerGrantHeaderToken, mint("jti-dup-2a")},
				{viewerGrantHeaderToken, mint("jti-dup-2b")},
				{"Origin", origin},
			},
			wantStatus: 401,
			wantCode:   "viewer_grant_invalid",
		},
		{
			name: "single empty token header fails closed",
			hdrs: [][2]string{
				{viewerGrantHeaderToken, "   "},
				{"Origin", origin},
			},
			wantStatus: 401,
			wantCode:   "viewer_grant_invalid",
		},
		{
			name: "empty first grant id smuggles second grant id",
			hdrs: [][2]string{
				{viewerGrantHeaderID, ""},
				{viewerGrantHeaderID, "vg-smuggled"},
			},
			wantStatus: 400,
			wantCode:   "invalid_grant_id",
		},
		{
			name: "duplicate grant id headers rejected",
			hdrs: [][2]string{
				{viewerGrantHeaderID, "vg-a"},
				{viewerGrantHeaderID, "vg-b"},
			},
			wantStatus: 400,
			wantCode:   "invalid_grant_id",
		},
		{
			name: "single empty grant id header fails closed",
			hdrs: [][2]string{
				{viewerGrantHeaderID, "  "},
			},
			wantStatus: 400,
			wantCode:   "invalid_grant_id",
		},
		{
			name: "duplicate Origin with valid first smuggles attacker second",
			hdrs: [][2]string{
				{viewerGrantHeaderToken, mint("jti-dup-orig-1")},
				{"Origin", origin},
				{"Origin", "https://attacker.example.com"},
			},
			wantStatus: 403,
			wantCode:   "viewer_grant_origin_mismatch",
		},
		{
			name: "missing Origin with signed token fails closed",
			hdrs: [][2]string{
				{viewerGrantHeaderToken, mint("jti-no-orig")},
			},
			wantStatus: 403,
			wantCode:   "viewer_grant_origin_mismatch",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := portWSDialRawHeaders(t, srv, path, c.hdrs)
			if resp.StatusCode != c.wantStatus {
				t.Fatalf("%s: status %d, want %d", c.name, resp.StatusCode, c.wantStatus)
			}
			if code := termErrBody(t, resp)["error"].(map[string]any)["code"]; code != c.wantCode {
				t.Fatalf("%s: code %v, want %s", c.name, code, c.wantCode)
			}
		})
	}

	hotel.mu.Lock()
	dials := len(hotel.got)
	hotel.mu.Unlock()
	if dials != 0 {
		t.Fatalf("hotel was dialed %d time(s) on multi/empty header bypass attempts, want 0", dials)
	}
}

func TestViewerGrantStrictOriginValidationAndClaimWhitespace(t *testing.T) {
	validOrigins := []string{
		"https://v.example.com",
		"https://v.example.com:8443",
		"http://127.0.0.1:8080",
		"https://[::1]:8443",
	}
	for _, o := range validOrigins {
		if !isValidViewerOrigin(o) {
			t.Fatalf("expected valid origin %q", o)
		}
	}

	invalidOrigins := []string{
		"",
		"null",
		"javascript:alert(1)",
		"https://v.example.com?",
		"https://v.example.com#",
		"https://v.example.com/",
		"https://v.example.com/path",
		"https://user@v.example.com",
		"https://:443",
		"https://v.example.com:",
		"https://v.example.com:0",
		"https://v.example.com:99999",
		"https://v.example.com:abc",
		"HTTPS://v.example.com",
		"https://V.Example.Com",
		"https://v.example.com\\foo",
		" https://v.example.com",
		"https://v.example.com ",
	}
	for _, o := range invalidOrigins {
		if isValidViewerOrigin(o) {
			t.Fatalf("expected invalid origin %q to be rejected", o)
		}
	}

	// O3: leading/trailing whitespace in signed claims must be rejected by Verify.
	now := time.Unix(1_765_276_800, 0)
	pub, priv := genViewerKey(t)
	reg := newViewerGrantRegistry(func() time.Time { return now })
	ver := newViewerGrantVerifier(viewerGrantKeySet{"k1": pub}, reg, func() time.Time { return now })

	wsCases := map[string]func(*viewerGrantClaims){
		"leading space GrantID":    func(c *viewerGrantClaims) { c.GrantID = " vg-100" },
		"trailing space GrantID":   func(c *viewerGrantClaims) { c.GrantID = "vg-100 " },
		"leading space JTI":        func(c *viewerGrantClaims) { c.JTI = " jti-ws" },
		"trailing space JTI":       func(c *viewerGrantClaims) { c.JTI = "jti-ws\t" },
		"leading space SandboxID":  func(c *viewerGrantClaims) { c.SandboxID = " b.room-42" },
		"trailing space Hotel":     func(c *viewerGrantClaims) { c.Hotel = "b " },
		"leading space RoomID":     func(c *viewerGrantClaims) { c.RoomID = " room-42" },
		"trailing query in Origin": func(c *viewerGrantClaims) { c.Origin = "https://v.example.com?" },
		"uppercase scheme Origin":  func(c *viewerGrantClaims) { c.Origin = "HTTPS://v.example.com" },
	}
	for name, mutate := range wsCases {
		t.Run(name, func(t *testing.T) {
			c := sampleViewerClaims(now)
			c.JTI = "jti-ws-" + name
			mutate(&c)
			tok, err := signViewerGrant("k1", priv, c)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ver.Verify(tok, sampleViewerFence()); !errors.Is(err, errViewerGrantInvalidClaims) {
				t.Fatalf("%s: err=%v, want errViewerGrantInvalidClaims", name, err)
			}
		})
	}
}

func TestViewerGrantRevokeTTLSubNanosecondAndFloor(t *testing.T) {
	now := time.Unix(1_765_276_800, 0)
	curNow := now
	tc := newChain(t)
	pub, _ := genViewerKey(t)
	tc.b.viewerGrants = newViewerGrantState(viewerGrantKeySet{"k1": pub}, func() time.Time { return curNow })

	// Sub-nanosecond positive ttl_seconds truncating to 0ns must return 400 invalid_ttl_seconds.
	code, doc := tc.call(t, "operator-key", "POST", "/v1/broker/viewer-grants/revoke", map[string]any{
		"grant_id":    "vg-subns",
		"ttl_seconds": 1e-12,
	})
	if code != 400 {
		t.Fatalf("sub-nanosecond ttl: status %d %v, want 400", code, doc)
	}
	if errCode := doc["error"].(map[string]any)["code"]; errCode != "invalid_ttl_seconds" {
		t.Fatalf("sub-nanosecond ttl code %v, want invalid_ttl_seconds", errCode)
	}
	if tc.b.viewerGrants.IsRevoked("vg-subns") {
		t.Fatal("rejected revoke should not record tombstone")
	}

	// Short non-zero ttl_seconds (1s) is floored to viewerGrantMinRevokeTTL (305s).
	code, doc = tc.call(t, "operator-key", "POST", "/v1/broker/viewer-grants/revoke", map[string]any{
		"grant_id":    "vg-short-ttl",
		"ttl_seconds": 1,
	})
	if code != 200 || doc["revoked"] != true {
		t.Fatalf("short ttl revoke: status %d %v, want 200", code, doc)
	}
	curNow = now.Add(300 * time.Second)
	if !tc.b.viewerGrants.IsRevoked("vg-short-ttl") {
		t.Fatal("vg-short-ttl should still be revoked at +300s (floored to 305s)")
	}
	curNow = now.Add(viewerGrantMinRevokeTTL + time.Second)
	if tc.b.viewerGrants.IsRevoked("vg-short-ttl") {
		t.Fatal("vg-short-ttl should expire after 305s floor")
	}

	// Omitted ttl_seconds uses the 2h default.
	curNow = now
	code, doc = tc.call(t, "operator-key", "POST", "/v1/broker/viewer-grants/revoke", map[string]any{
		"grant_id": "vg-default-ttl",
	})
	if code != 200 || doc["revoked"] != true {
		t.Fatalf("default ttl revoke: status %d %v, want 200", code, doc)
	}
	curNow = now.Add(viewerGrantDefaultRevokeTTL - time.Second)
	if !tc.b.viewerGrants.IsRevoked("vg-default-ttl") {
		t.Fatal("vg-default-ttl should remain revoked until 2h default")
	}
	curNow = now.Add(viewerGrantDefaultRevokeTTL + time.Second)
	if tc.b.viewerGrants.IsRevoked("vg-default-ttl") {
		t.Fatal("vg-default-ttl should expire after 2h default")
	}
}
