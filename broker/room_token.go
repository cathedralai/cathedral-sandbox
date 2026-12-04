package main

// Console room tokens (spec 2d G7 / session-grant helper, task 4 console 3x).
//
// The Polaris API mints a SHORT-LIVED, ROOM-SCOPED HMAC bearer token for a signed-in
// console session. The broker verifies it and grants exec/files access to ONE room
// without that caller holding the room's guest key. This is the "other half" of the
// token: the mint is polariscomputer #2482 (cathedral_room_tokens.py), and the two
// sides MUST agree on the wire format below.
//
// Wire format (JWT-like, base64url raw, NO padding, "." separated):
//
//	token = b64url(header) "." b64url(payload) "." b64url(hmac_sha256(secret, b64url(header) "." b64url(payload)))
//
//	header  = {"kid": <key-id>, "alg": "HS256"}
//	payload = {"room": <room_id>, "acct": <billed_account_uuid>, "sub": "console-room",
//	           "iat": <unix>, "exp": <unix>}
//
// Verification (constant-time): split on ".", base64url-decode header and payload (JSON),
// check alg == HS256 and sub == "console-room", look up the secret by kid, recompute the
// HMAC over the EXACT received `header_b64 + "." + payload_b64` bytes and compare with
// hmac.Equal, then require exp > now. The token is accepted only on the one room it names
// and only for the direct actions (exec, files, and their tails); every other tail is
// refused. A token whose room is gone or whose owner changed is refused by the caller's
// ownership/room checks, exactly as a guest-key caller would be.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

const (
	roomTokenSubject = "console-room"
	roomTokenAlg     = "HS256"
)

// roomTokenClaims is the signed payload. JSON field order in the payload does not matter
// to the broker: the HMAC is over the raw header_b64.payload_b64 strings the mint sent,
// not over a re-serialization, so any sibling field order verifies.
type roomTokenClaims struct {
	Room string `json:"room"`
	Acct string `json:"acct"`
	Sub  string `json:"sub"`
	Iat  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
}

type roomTokenHeader struct {
	Kid string `json:"kid"`
	Alg string `json:"alg"`
}

// roomTokenSecrets holds the shared HMAC secret per key id. The secret is the raw value
// the API's session_grant_room_token_secret holds (env only), never logged.
type roomTokenSecrets map[string]string

// find returns the secret for kid, or "" when the kid is unknown.
func (s roomTokenSecrets) find(kid string) string {
	if s == nil {
		return ""
	}
	return s[kid]
}

func b64urlDecode(s string) ([]byte, error) {
	// Go's RawURLEncoding matches Python's urlsafe_b64encode with padding stripped.
	return base64.RawURLEncoding.DecodeString(s)
}

// verifyRoomToken checks a minted token for roomID at time now.
// It returns true only when: the token parses, the kid's secret is configured, the
// HMAC matches constant-time, alg and sub and exp are valid, the "room" claim equals
// roomID, and the token has not expired.
func verifyRoomToken(roomID, token string, now time.Time, secrets roomTokenSecrets) bool {
	if token == "" || strings.Count(token, ".") != 2 {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	hd, pd, sd := parts[0], parts[1], parts[2]

	var header roomTokenHeader
	hb, err := b64urlDecode(hd)
	if err != nil || json.Unmarshal(hb, &header) != nil || header.Alg != roomTokenAlg {
		return false
	}

	var claims roomTokenClaims
	pb, err := b64urlDecode(pd)
	if err != nil || json.Unmarshal(pb, &claims) != nil {
		return false
	}
	if claims.Sub != roomTokenSubject || claims.Room != roomID {
		return false
	}
	if claims.Exp <= now.Unix() {
		return false
	}

	secret := secrets.find(header.Kid)
	if secret == "" {
		return false
	}

	// The signature is over the exact header_b64.payload_b64 the mint produced.
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(hd + "." + pd))
	expected := mac.Sum(nil)

	sb, err := b64urlDecode(sd)
	if err != nil || len(sb) != len(expected) || !hmac.Equal(sb, expected) {
		return false
	}
	return true
}
