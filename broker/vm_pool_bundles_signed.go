// The signed VM bundle list, schema cathedral_vm_bundles_v1 (AB 1033, r6 rule R6).
// A second signed file beside the sealed hotels list, same owner key and pins, its
// own schema, so the hotels list and its verifiers are untouched. The file is the
// exact canonical bytes the signer wrote. Read on every claim from a local file:
// no cache, so a new file or a removed file takes effect at the next claim.

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

const (
	vmBundlesSchema      = "cathedral_vm_bundles_v1"
	vmBundlesMaxBytes    = 16 * 1024
	vmBundlesMaxIDs      = 32
	vmBundlesMaxLifetime = 14 * 24 * time.Hour // valid_until minus generated_at
	vmBundlesFutureSkew  = 5 * time.Minute
	vmBundlesTime        = "2006-01-02T15:04:05Z"
)

// vmBundlesRelease is one verified release.
type vmBundlesRelease struct {
	Release    int64
	Digest     string // sha256 hex of the exact file bytes
	ValidUntil int64  // unix seconds
	IDs        []string
}

func verifyVMBundles(raw []byte, pins map[string]signedMeasurementPin, now time.Time) (vmBundlesRelease, error) {
	var rel vmBundlesRelease
	if len(raw) == 0 || len(raw) > vmBundlesMaxBytes {
		return rel, fmt.Errorf("vm bundles: bad length")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var top map[string]any
	if err := dec.Decode(&top); err != nil {
		return rel, fmt.Errorf("vm bundles: %v", err)
	}
	if dec.More() {
		return rel, fmt.Errorf("vm bundles: trailing data")
	}
	expected := map[string]bool{
		"schema": true, "release": true, "generated_at": true, "valid_from": true,
		"valid_until": true, "key_id": true, "bundles": true, "signature": true,
	}
	if len(top) != len(expected) {
		return rel, fmt.Errorf("vm bundles: fields wrong")
	}
	for k := range top {
		if !expected[k] {
			return rel, fmt.Errorf("vm bundles: fields wrong")
		}
	}
	canon, err := marshalCanonical(top)
	if err != nil || !bytes.Equal(canon, raw) {
		return rel, fmt.Errorf("vm bundles: bytes are not canonical JSON")
	}
	if top["schema"] != vmBundlesSchema {
		return rel, fmt.Errorf("vm bundles: schema is unsupported")
	}
	release, ok := top["release"].(json.Number)
	if !ok {
		return rel, fmt.Errorf("vm bundles: release is not a number")
	}
	rel.Release, err = release.Int64()
	if err != nil || rel.Release < 1 {
		return rel, fmt.Errorf("vm bundles: release is invalid")
	}
	parseTime := func(key string) (time.Time, error) {
		s, ok := top[key].(string)
		if !ok {
			return time.Time{}, fmt.Errorf("vm bundles: %s is not a string", key)
		}
		t, err := time.Parse(vmBundlesTime, s)
		if err != nil {
			return time.Time{}, fmt.Errorf("vm bundles: %s is invalid", key)
		}
		if t.UTC().Format(vmBundlesTime) != s {
			return time.Time{}, fmt.Errorf("vm bundles: %s is invalid", key)
		}
		return t, nil
	}
	generatedAt, err := parseTime("generated_at")
	if err != nil {
		return rel, err
	}
	validFrom, err := parseTime("valid_from")
	if err != nil {
		return rel, err
	}
	validUntil, err := parseTime("valid_until")
	if err != nil {
		return rel, err
	}
	keyID, ok := top["key_id"].(string)
	if !ok {
		return rel, fmt.Errorf("vm bundles: key_id is not a string")
	}
	pin, ok := pins[keyID]
	if !ok {
		return rel, fmt.Errorf("vm bundles: key %q is not pinned", keyID)
	}
	pubBytes, err := hex.DecodeString(pin.PublicKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return rel, fmt.Errorf("vm bundles: key %q is invalid", keyID)
	}
	pinNotBefore, err := time.Parse(time.RFC3339, pin.NotBefore)
	if err != nil {
		return rel, fmt.Errorf("vm bundles: pin not_before is invalid")
	}
	pinNotAfter, err := time.Parse(time.RFC3339, pin.NotAfter)
	if err != nil {
		return rel, fmt.Errorf("vm bundles: pin not_after is invalid")
	}
	sigMap, ok := top["signature"].(map[string]any)
	if !ok || len(sigMap) != 2 {
		return rel, fmt.Errorf("vm bundles: signature is invalid")
	}
	if sigMap["algorithm"] != "ed25519" {
		return rel, fmt.Errorf("vm bundles: signature algorithm is unsupported")
	}
	sigB64, ok := sigMap["value_base64"].(string)
	if !ok {
		return rel, fmt.Errorf("vm bundles: signature value is invalid")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != sigB64 {
		return rel, fmt.Errorf("vm bundles: signature value is invalid")
	}
	unsigned := make(map[string]any, len(top)-1)
	for k, v := range top {
		if k != "signature" {
			unsigned[k] = v
		}
	}
	msg, err := marshalCanonical(unsigned)
	if err != nil {
		return rel, fmt.Errorf("vm bundles: %v", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sig) {
		return rel, fmt.Errorf("vm bundles: signature verification failed")
	}
	if !validFrom.Before(validUntil) {
		return rel, fmt.Errorf("vm bundles: valid_from is not before valid_until")
	}
	if !generatedAt.Before(validUntil) {
		return rel, fmt.Errorf("vm bundles: generated_at is not before valid_until")
	}
	if validUntil.Sub(generatedAt) > vmBundlesMaxLifetime {
		return rel, fmt.Errorf("vm bundles: lifetime too long")
	}
	if generatedAt.After(now.Add(vmBundlesFutureSkew)) {
		return rel, fmt.Errorf("vm bundles: generated_at is in the future")
	}
	if generatedAt.Before(pinNotBefore) || generatedAt.After(pinNotAfter) {
		return rel, fmt.Errorf("vm bundles: generated_at is outside the pin window")
	}
	if now.Before(pinNotBefore) || now.After(pinNotAfter) {
		return rel, fmt.Errorf("vm bundles: now is outside the pin window")
	}
	if now.Before(validFrom) {
		return rel, fmt.Errorf("vm bundles: not yet valid")
	}
	if !now.Before(validUntil) {
		return rel, fmt.Errorf("vm bundles: expired")
	}
	bundles, ok := top["bundles"].([]any)
	if !ok || len(bundles) < 1 || len(bundles) > vmBundlesMaxIDs {
		return rel, fmt.Errorf("vm bundles: no bundles")
	}
	ids := make([]string, 0, len(bundles))
	for i, b := range bundles {
		s, ok := b.(string)
		if !ok || !vmBundleIDRE.MatchString(s) {
			return rel, fmt.Errorf("vm bundles: malformed bundle id")
		}
		if i > 0 && s <= ids[i-1] {
			return rel, fmt.Errorf("vm bundles: bundles are not strictly ascending")
		}
		ids = append(ids, s)
	}
	rel.Digest = sha256Hex(raw)
	rel.ValidUntil = validUntil.Unix()
	rel.IDs = ids
	return rel, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// vmPoolSignedBundles is the signed source of the allowed bundle set: the file at path,
// verified on every call. Called with s.mu held (poolAllowedBundlesLocked), so the
// high-water mark below needs no lock of its own. It never returns a set from an
// earlier read: a missing, unreadable, expired or badly signed file is an error.
// A release lower than one already accepted since start, or the same release with
// other bytes, is refused. The mark is memory only: a restart forgets it.
func (s *vmStore) vmPoolSignedBundles(path string, pins map[string]signedMeasurementPin) func() (vmPoolBundleSet, error) {
	var lastRelease int64
	var lastDigest string
	return func() (vmPoolBundleSet, error) {
		// Stat before open: opening a pipe would block, and this runs under s.mu.
		fi, err := os.Stat(path)
		if err != nil {
			return vmPoolBundleSet{}, err
		}
		if !fi.Mode().IsRegular() {
			return vmPoolBundleSet{}, fmt.Errorf("vm bundles: %s is not a regular file", path)
		}
		f, err := os.Open(path)
		if err != nil {
			return vmPoolBundleSet{}, err
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, vmBundlesMaxBytes+1))
		if err != nil {
			return vmPoolBundleSet{}, err
		}
		rel, err := verifyVMBundles(raw, pins, s.now().UTC())
		if err != nil {
			return vmPoolBundleSet{}, err
		}
		if rel.Release < lastRelease {
			return vmPoolBundleSet{}, fmt.Errorf("vm bundles: release %d is below release %d already accepted", rel.Release, lastRelease)
		}
		if rel.Release == lastRelease && rel.Digest != lastDigest {
			return vmPoolBundleSet{}, fmt.Errorf("vm bundles: release %d changed its bytes", rel.Release)
		}
		lastRelease = rel.Release
		lastDigest = rel.Digest
		return vmPoolBundleSet{IDs: rel.IDs, ValidUntil: rel.ValidUntil}, nil
	}
}
