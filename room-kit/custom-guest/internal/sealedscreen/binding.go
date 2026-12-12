// Package sealedscreen is the in-guest terminator for the sealed desktop screen (SEC-02, Wave 2B).
//
// It listens for sealed stream v1 connections (cathedral-desktop tee/SEALED-STREAM.md: HELLO,
// ATTEST, Noise_NK_25519_AESGCM_SHA256, AES-GCM frames) and pipes the plaintext only to a
// loopback screen port inside this guest (RFB 127.0.0.1:5901, or the websockify port 6080). Any
// relay in front (the host, the broker, cloudflared, a Worker) carries ciphertext only.
//
// What differs from boxd: a stream is opened with a grant signed by the room OWNER's Ed25519 key
// (the measured cathedral.owner kernel argument), not by a Cathedral ticket key. A grant says
// "view" or "control". A view grant only reaches the RFB target, and the guest drops every
// keyboard, pointer, clipboard and resize message from the viewer before it reaches the server.
// The owner can also sign a revocation that raises this guest's revocation counter; every live
// stream opened under a lower epoch is closed at once and no such grant opens a new one.
//
// The owner key and the stream key are both in REPORT_DATA (see Binding), so a client that
// verifies the report knows which key this guest obeys before it sends a grant.
package sealedscreen

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

const (
	// BindingSchema names the grant rules in the binding object beside sealed_stream.
	BindingSchema = "sealed-screen-grants/v1"
	// EnvFlag turns the terminator on. Anything other than "1" leaves it off.
	EnvFlag = "ROOM_SEALED_STREAM"
)

// Enabled reads the opt-in flag. "" and "0" are off; "1" is on; any other value is an error, so a
// typo never silently turns the seal on or off.
func Enabled(value string) (bool, error) {
	switch value {
	case "", "0":
		return false, nil
	case "1":
		return true, nil
	}
	return false, errors.New(EnvFlag + " must be 0 or 1")
}

// Binding is the canonical JSON this guest commits to in REPORT_DATA. sealed_stream is the exact
// object boxd uses, so the existing verifiers (snp-verify.js, sealed_stream.py) check it as is;
// sealed_screen adds the owner key that signs grants and the longest grant life this guest allows.
func Binding(staticPub, ownerPub []byte) ([]byte, error) {
	if len(staticPub) != 32 || len(ownerPub) != 32 {
		return nil, errors.New("binding keys must be 32 bytes")
	}
	return canonicalJSON(map[string]any{
		"sealed_stream": map[string]any{
			"schema":            "sealed-stream/v1",
			"x25519_public_b64": base64.StdEncoding.EncodeToString(staticPub),
		},
		"sealed_screen": map[string]any{
			"schema":            BindingSchema,
			"owner_ed25519_b64": base64.StdEncoding.EncodeToString(ownerPub),
			"max_grant_ttl_s":   int64(MaxGrantTTL.Seconds()),
		},
	})
}

// ReportData is sha256(binding) || 32 zero bytes, the layout of sealed secrets and boxd.
func ReportData(binding []byte) [64]byte {
	var out [64]byte
	sum := sha256.Sum256(binding)
	copy(out[:32], sum[:])
	return out
}

// OwnerFromCmdline returns the 32-byte owner key from the measured kernel command line
// (cathedral.owner=<base64url, no padding>). It is the same token bootstrap.Cmdline checks; a
// missing, repeated or badly spelled token is refused.
func OwnerFromCmdline(line string) ([]byte, error) {
	var found []byte
	for _, token := range strings.Fields(line) {
		key, value, ok := strings.Cut(token, "=")
		if key != "cathedral.owner" {
			continue
		}
		if found != nil {
			return nil, errors.New("cathedral.owner repeated")
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if !ok || err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != value {
			return nil, errors.New("cathedral.owner invalid")
		}
		found = raw
	}
	if found == nil {
		return nil, errors.New("cathedral.owner missing from the kernel command line")
	}
	return found, nil
}

// canonicalJSON matches Python json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False).
func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
