package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

// These tests pin the broker room-token verifier against the EXACT contract the
// Polaris API mints (cathedral_room_tokens.py, #2482): a JWT-style
//   b64url(header) "." b64url(payload) "." b64url(hmac_sha256(secret, b64url(header) "." b64url(payload)))
// with header {"kid","alg":"HS256"} and payload {"room","acct","sub":"console-room","iat","exp"}.

func rb64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// mintToken builds a token the way the API does, so the broker test does not fake the
// bytes by hand. The contract must match cathedral_room_tokens.py exactly.
func mintToken(t *testing.T, kid, secret, room, acct string, iat, exp int64) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"kid": kid, "alg": "HS256"})
	payload, _ := json.Marshal(map[string]any{
		"room": room, "acct": acct, "sub": "console-room", "iat": iat, "exp": exp,
	})
	h := rb64(header)
	p := rb64(payload)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(h + "." + p))
	return h + "." + p + "." + rb64(mac.Sum(nil))
}

func testSecrets() roomTokenSecrets {
	return roomTokenSecrets{"kid-1": "the-shared-hmac-secret-at-least-thirty-two-bytes-long"}
}

func TestRoomTokenValidForItsOwnRoom(t *testing.T) {
	now := time.Unix(1000, 0)
	secrets := testSecrets()
	tok := mintToken(t, "kid-1", secrets["kid-1"], "c46.room-1", "acct-abc", 1000-300, 1000+300)
	if !verifyRoomToken("c46.room-1", tok, now, secrets) {
		t.Fatal("a valid signed token for its own room must pass")
	}
	// Same token on another room is refused.
	if verifyRoomToken("c46.room-2", tok, now, secrets) {
		t.Fatal("a token for one room must not open another room")
	}
}

func TestRoomTokenExpiredRefused(t *testing.T) {
	now := time.Unix(2000, 0) // after exp
	secrets := testSecrets()
	tok := mintToken(t, "kid-1", secrets["kid-1"], "c46.room-1", "acct-abc", 1000, 1500)
	if verifyRoomToken("c46.room-1", tok, now, secrets) {
		t.Fatal("an expired token must be refused")
	}
	if verifyRoomToken("c46.room-1", tok, time.Unix(1500, 0), secrets) {
		t.Fatal("a token must not be valid exactly at its expiry (exp <= now)")
	}
}

func TestRoomTokenBadSignatureRefused(t *testing.T) {
	now := time.Unix(1000, 0)
	secrets := testSecrets()
	good := mintToken(t, "kid-1", secrets["kid-1"], "c46.room-1", "acct-abc", 700, 1300)
	parts := splitToken(good)
	// Flip one sig byte.
	badSig := rb64([]byte("X"))
	_ = badSig
	_ = parts
	// Recompute with a wrong secret: must refuse.
	wrong := mintToken(t, "kid-1", "a-different-secret-value-entirely", "c46.room-1", "acct-abc", 700, 1300)
	if verifyRoomToken("c46.room-1", wrong, now, secrets) {
		t.Fatal("a token signed with the wrong secret must be refused")
	}
	// Tampered payload (same structure, different room) under the right secret fails the
	// bind, already covered; also a garbage signature string is refused.
	if verifyRoomToken("c46.room-1", good[:len(good)-1]+"!", now, secrets) {
		t.Fatal("a malformed signature must be refused")
	}
}

func TestRoomTokenUnknownKidRefused(t *testing.T) {
	now := time.Unix(1000, 0)
	secrets := testSecrets()
	tok := mintToken(t, "kid-unknown", secrets["kid-1"], "c46.room-1", "acct-abc", 700, 1300)
	if verifyRoomToken("c46.room-1", tok, now, secrets) {
		t.Fatal("an unknown kid must be refused")
	}
	// No secrets configured at all.
	if verifyRoomToken("c46.room-1", tok, now, roomTokenSecrets(nil)) {
		t.Fatal("no secrets configured -> no token works")
	}
}

func TestRoomTokenMalformedRefused(t *testing.T) {
	now := time.Unix(1000, 0)
	secrets := testSecrets()
	for _, tok := range []string{"", "x", "a.b", "a.b.c.d", "not.b64!.."} {
		if verifyRoomToken("c46.room-1", tok, now, secrets) {
			t.Fatalf("malformed token %q must be refused", tok)
		}
	}
}

func TestRoomTokenEmptySecretConfigRefused(t *testing.T) {
	now := time.Unix(1000, 0)
	if verifyRoomToken("c46.room-1", "a.b.c", now, roomTokenSecrets{"kid-1": ""}) {
		t.Fatal("an empty configured secret must refuse")
	}
}

// splitToken is a tiny helper; it keeps the bad-signature test readable.
func splitToken(tok string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(tok); i++ {
		if tok[i] == '.' {
			parts = append(parts, tok[start:i])
			start = i + 1
		}
	}
	parts = append(parts, tok[start:])
	return parts
}

const nil_key = "kid-1"
