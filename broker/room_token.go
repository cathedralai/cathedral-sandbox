package main

// Console room tokens (spec 2d G7 / session-grant helper, task 4 console 3x).
//
// The Polaris API mints a SHORT-LIVED, ROOM-SCOPED HMAC bearer token for a signed-in
// console session that owns the room (polariscomputer #2482, cathedral_room_tokens.py).
// The broker verifies it here. The two sides MUST agree on the wire format below.
//
// Wire format (JWT-like, base64url raw, NO padding, "." separated):
//
//	token = b64url(header) "." b64url(payload) "." b64url(hmac_sha256(secret, b64url(header) "." b64url(payload)))
//
//	header  = {"kid": <key-id>, "alg": "HS256"}
//	payload = {"room": <room_id>, "acct": <calling user id>, "sub": "console-room",
//	           "iat": <unix>, "exp": <unix>}
//
// Verification: split on ".", look up the secret by the header's kid, recompute the HMAC
// over the EXACT received `header_b64 "." payload_b64` bytes and compare it in constant
// time (hmac.Equal) before any claim is trusted. Then require alg HS256, sub console-room,
// the room claim equal to the room the URL names, and exp after now.
//
// Config: room_token_key_id and room_token_secret_file, both or neither. The file holds the
// raw secret (at least 32 bytes, mode 600 or 640), the same value as the API's
// SESSION_GRANT_ROOM_TOKEN_SECRET. The secret never sits in the config file, never in an
// answer and never in a log line. Both are read at start only: a reload that changes them
// answers needs_restart.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	roomTokenSubject      = "console-room"
	roomTokenAlg          = "HS256"
	roomTokenMinSecretLen = 32
)

// roomTokenClaims is the signed payload. Field order does not matter: the HMAC is over the
// raw header_b64.payload_b64 strings the mint sent, never over a re-serialization.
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

// roomTokenSecrets holds the shared HMAC secret per key id. Never logged.
type roomTokenSecrets map[string]string

// find returns the secret for kid, or "" when the kid is unknown.
func (s roomTokenSecrets) find(kid string) string {
	if s == nil || kid == "" {
		return ""
	}
	return s[kid]
}

func b64urlDecode(s string) ([]byte, error) {
	// RawURLEncoding matches Python's urlsafe_b64encode with the padding stripped.
	return base64.RawURLEncoding.DecodeString(s)
}

// loadRoomTokenSecrets reads room_token_secret_file for room_token_key_id. Neither set: no
// secrets, so no room token verifies. One without the other, a file readable by others, or a
// secret under 32 bytes refuses the start.
func loadRoomTokenSecrets(c config) (roomTokenSecrets, error) {
	if c.RoomTokenKeyID == "" && c.RoomTokenSecretFile == "" {
		if c.RoomTokenEnabled {
			return nil, errors.New("config: room_token_enabled needs room_token_key_id and room_token_secret_file")
		}
		return nil, nil
	}
	if c.RoomTokenKeyID == "" || c.RoomTokenSecretFile == "" {
		return nil, errors.New("config: room_token_key_id and room_token_secret_file go together")
	}
	st, err := os.Stat(c.RoomTokenSecretFile)
	if err != nil {
		return nil, fmt.Errorf("config: room_token_secret_file: %w", err)
	}
	// 600, or 640 root:<broker group>, as the other key files: never readable by others,
	// never writable by the group.
	if st.Mode().Perm()&0o027 != 0 {
		return nil, errors.New("config: room_token_secret_file must be mode 600 or 640")
	}
	raw, err := os.ReadFile(c.RoomTokenSecretFile)
	if err != nil {
		return nil, fmt.Errorf("config: room_token_secret_file: %w", err)
	}
	secret := strings.TrimSpace(string(raw))
	if len(secret) < roomTokenMinSecretLen {
		return nil, fmt.Errorf("config: room_token_secret_file must hold a secret of at least %d bytes", roomTokenMinSecretLen)
	}
	return roomTokenSecrets{c.RoomTokenKeyID: secret}, nil
}

// verifyRoomToken checks a minted token for roomID at time now. True only when the token
// parses, its kid has a configured secret, the HMAC matches, alg and sub are right, the room
// claim is roomID and the token has not expired.
func verifyRoomToken(roomID, token string, now time.Time, secrets roomTokenSecrets) bool {
	if roomID == "" || token == "" {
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
	secret := secrets.find(header.Kid)
	if secret == "" {
		return false
	}
	// The signature first: no claim is read until the bytes are known to be the mint's.
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(hd + "." + pd))
	sb, err := b64urlDecode(sd)
	if err != nil || !hmac.Equal(sb, mac.Sum(nil)) {
		return false
	}

	var claims roomTokenClaims
	pb, err := b64urlDecode(pd)
	if err != nil || json.Unmarshal(pb, &claims) != nil {
		return false
	}
	return claims.Sub == roomTokenSubject && claims.Room == roomID && claims.Exp > now.Unix()
}
