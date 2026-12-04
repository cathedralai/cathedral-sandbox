package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests pin the broker room-token verifier to the contract the Polaris API mints
// (cathedral_room_tokens.py, polariscomputer #2482).

const testRoomTokenSecret = "the-shared-hmac-secret-at-least-thirty-two-bytes-long"

func rb64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signRoomToken(secret, h, p string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(h + "." + p))
	return h + "." + p + "." + rb64(mac.Sum(nil))
}

// mintToken builds a token the way the API does: compact JSON, base64url without padding.
func mintToken(t *testing.T, kid, secret, room string, iat, exp int64) string {
	t.Helper()
	return mintTokenWith(t, kid, secret, map[string]any{"alg": "HS256"}, map[string]any{
		"room": room, "acct": "acct-abc", "sub": "console-room", "iat": iat, "exp": exp,
	})
}

func mintTokenWith(t *testing.T, kid, secret string, header, payload map[string]any) string {
	t.Helper()
	header["kid"] = kid
	hj, _ := json.Marshal(header)
	pj, _ := json.Marshal(payload)
	return signRoomToken(secret, rb64(hj), rb64(pj))
}

func testSecrets() roomTokenSecrets {
	return roomTokenSecrets{"kid-1": testRoomTokenSecret}
}

// The bytes cathedral_room_tokens.py produces for kid-1, room c46.room-1, acct acct-abc,
// iat 700, exp 1300 (json.dumps with separators=(",", ":"), its own key order).
func TestRoomTokenVerifiesTheAPIBytes(t *testing.T) {
	h := rb64([]byte(`{"kid":"kid-1","alg":"HS256"}`))
	p := rb64([]byte(`{"room":"c46.room-1","acct":"acct-abc","sub":"console-room","iat":700,"exp":1300}`))
	tok := signRoomToken(testRoomTokenSecret, h, p)
	if !verifyRoomToken("c46.room-1", tok, time.Unix(1000, 0), testSecrets()) {
		t.Fatal("the API's own bytes must verify")
	}
}

func TestRoomTokenValidForItsOwnRoomOnly(t *testing.T) {
	now := time.Unix(1000, 0)
	tok := mintToken(t, "kid-1", testRoomTokenSecret, "c46.room-1", 700, 1300)
	if !verifyRoomToken("c46.room-1", tok, now, testSecrets()) {
		t.Fatal("a valid signed token for its own room must pass")
	}
	if verifyRoomToken("c46.room-2", tok, now, testSecrets()) {
		t.Fatal("a token for one room must not open another room")
	}
	if verifyRoomToken("", tok, now, testSecrets()) {
		t.Fatal("an empty room id must never verify")
	}
}

func TestRoomTokenExpiredRefused(t *testing.T) {
	tok := mintToken(t, "kid-1", testRoomTokenSecret, "c46.room-1", 1000, 1500)
	if verifyRoomToken("c46.room-1", tok, time.Unix(2000, 0), testSecrets()) {
		t.Fatal("an expired token must be refused")
	}
	if verifyRoomToken("c46.room-1", tok, time.Unix(1500, 0), testSecrets()) {
		t.Fatal("a token must not be valid exactly at its expiry (exp <= now)")
	}
}

func TestRoomTokenBadSignatureRefused(t *testing.T) {
	now := time.Unix(1000, 0)
	wrong := mintToken(t, "kid-1", "a-different-secret-value-entirely-32-bytes", "c46.room-1", 700, 1300)
	if verifyRoomToken("c46.room-1", wrong, now, testSecrets()) {
		t.Fatal("a token signed with the wrong secret must be refused")
	}
	good := mintToken(t, "kid-1", testRoomTokenSecret, "c46.room-1", 700, 1300)
	if verifyRoomToken("c46.room-1", good[:len(good)-1]+"!", now, testSecrets()) {
		t.Fatal("a malformed signature must be refused")
	}
	if verifyRoomToken("c46.room-1", good[:strings.LastIndex(good, ".")+1], now, testSecrets()) {
		t.Fatal("an empty signature must be refused")
	}
	// A payload swapped under a signature made for another payload.
	parts := strings.Split(good, ".")
	other := strings.Split(mintToken(t, "kid-1", testRoomTokenSecret, "c46.room-1", 700, 9999), ".")
	if verifyRoomToken("c46.room-1", parts[0]+"."+other[1]+"."+parts[2], now, testSecrets()) {
		t.Fatal("a payload swapped under another payload's signature must be refused")
	}
}

func TestRoomTokenWrongAlgOrSubjectRefused(t *testing.T) {
	now := time.Unix(1000, 0)
	payload := map[string]any{"room": "c46.room-1", "acct": "a", "sub": "console-room", "iat": 700, "exp": 1300}
	for _, alg := range []string{"none", "HS512", ""} {
		tok := mintTokenWith(t, "kid-1", testRoomTokenSecret, map[string]any{"alg": alg}, payload)
		if verifyRoomToken("c46.room-1", tok, now, testSecrets()) {
			t.Fatalf("alg %q must be refused", alg)
		}
	}
	other := map[string]any{"room": "c46.room-1", "acct": "a", "sub": "port-link", "iat": 700, "exp": 1300}
	if verifyRoomToken("c46.room-1", mintTokenWith(t, "kid-1", testRoomTokenSecret, map[string]any{"alg": "HS256"}, other), now, testSecrets()) {
		t.Fatal("another subject must be refused")
	}
}

func TestRoomTokenUnknownKidRefused(t *testing.T) {
	now := time.Unix(1000, 0)
	tok := mintToken(t, "kid-unknown", testRoomTokenSecret, "c46.room-1", 700, 1300)
	if verifyRoomToken("c46.room-1", tok, now, testSecrets()) {
		t.Fatal("an unknown kid must be refused")
	}
	if verifyRoomToken("c46.room-1", mintToken(t, "kid-1", testRoomTokenSecret, "c46.room-1", 700, 1300), now, nil) {
		t.Fatal("no secrets configured: no token works")
	}
}

func TestRoomTokenMalformedRefused(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, tok := range []string{"", "x", "a.b", "a.b.c.d", "not.b64!..", "..", "a.b.c"} {
		if verifyRoomToken("c46.room-1", tok, now, testSecrets()) {
			t.Fatalf("malformed token %q must be refused", tok)
		}
	}
}

func TestRoomTokenEmptySecretRefused(t *testing.T) {
	tok := signRoomToken("", rb64([]byte(`{"kid":"kid-1","alg":"HS256"}`)),
		rb64([]byte(`{"room":"c46.room-1","sub":"console-room","exp":1300}`)))
	if verifyRoomToken("c46.room-1", tok, time.Unix(1000, 0), roomTokenSecrets{"kid-1": ""}) {
		t.Fatal("an empty configured secret must refuse, even a token signed with the empty key")
	}
}

func writeSecretFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "room-token-secret")
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadRoomTokenSecrets(t *testing.T) {
	if s, err := loadRoomTokenSecrets(config{}); err != nil || s != nil {
		t.Fatalf("neither set: no secrets and no error, got %v %v", s, err)
	}
	good := writeSecretFile(t, testRoomTokenSecret+"\n", 0o600)
	s, err := loadRoomTokenSecrets(config{RoomTokenKeyID: "kid-1", RoomTokenSecretFile: good})
	if err != nil || s.find("kid-1") != testRoomTokenSecret {
		t.Fatalf("a 600 file with a long secret loads, trimmed: %v", err)
	}
	if _, err := loadRoomTokenSecrets(config{RoomTokenKeyID: "kid-1", RoomTokenSecretFile: writeSecretFile(t, testRoomTokenSecret, 0o640)}); err != nil {
		t.Fatalf("640 is allowed: %v", err)
	}
	for name, c := range map[string]config{
		"kid only":      {RoomTokenKeyID: "kid-1"},
		"file only":     {RoomTokenSecretFile: good},
		"world-read":    {RoomTokenKeyID: "kid-1", RoomTokenSecretFile: writeSecretFile(t, testRoomTokenSecret, 0o644)},
		"group-write":   {RoomTokenKeyID: "kid-1", RoomTokenSecretFile: writeSecretFile(t, testRoomTokenSecret, 0o660)},
		"short secret":  {RoomTokenKeyID: "kid-1", RoomTokenSecretFile: writeSecretFile(t, "short\n", 0o600)},
		"missing file":  {RoomTokenKeyID: "kid-1", RoomTokenSecretFile: filepath.Join(t.TempDir(), "absent")},
		"blank content": {RoomTokenKeyID: "kid-1", RoomTokenSecretFile: writeSecretFile(t, strings.Repeat(" ", 40), 0o600)},
	} {
		if _, err := loadRoomTokenSecrets(c); err == nil {
			t.Fatalf("%s: must refuse the start", name)
		}
	}
}

// check-config refuses what the start refuses, so a preflight never says "config ok" for a
// room token key the broker will not start with.
func TestCheckConfigRefusesABadRoomTokenKey(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	path := filepath.Join(t.TempDir(), "config.json")
	write := func() {
		raw, _ := json.Marshal(c)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c.RoomTokenKeyID = "kid-1"
	write()
	if err := checkConfigFile(path); err == nil || !strings.Contains(err.Error(), "room_token") {
		t.Fatalf("kid without a secret file passed check-config: %v", err)
	}
	c.RoomTokenSecretFile = writeSecretFile(t, testRoomTokenSecret, 0o644)
	write()
	if err := checkConfigFile(path); err == nil || !strings.Contains(err.Error(), "room_token_secret_file") {
		t.Fatalf("a world-readable secret file passed check-config: %v", err)
	}
	c.RoomTokenSecretFile = writeSecretFile(t, testRoomTokenSecret, 0o600)
	write()
	if err := checkConfigFile(path); err != nil {
		t.Fatalf("a good room token key failed check-config: %v", err)
	}
}
