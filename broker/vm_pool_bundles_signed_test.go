package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// bundlesDoc is a good unsigned release at fake time now: generated_at = valid_from = now minus 1 hour, valid_until = now plus 24 hours, release 1, key_id "vm-bundles-test-1".
func bundlesDoc(now time.Time, ids ...string) map[string]any {
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	bundles := make([]any, 0, len(sorted))
	for _, id := range sorted {
		bundles = append(bundles, id)
	}
	return map[string]any{
		"schema":       vmBundlesSchema,
		"release":      json.Number("1"),
		"generated_at": now.Add(-time.Hour).UTC().Format(vmBundlesTime),
		"valid_from":   now.Add(-time.Hour).UTC().Format(vmBundlesTime),
		"valid_until":  now.Add(24 * time.Hour).UTC().Format(vmBundlesTime),
		"key_id":       "vm-bundles-test-1",
		"bundles":      bundles,
	}
}

// signBundles signs doc (without "signature") with priv over marshalCanonical(doc), adds the signature object and returns the canonical bytes of the whole document.
func signBundles(t *testing.T, priv ed25519.PrivateKey, doc map[string]any) []byte {
	t.Helper()
	msg, err := marshalCanonical(doc)
	if err != nil {
		t.Fatalf("marshalCanonical: %v", err)
	}
	sig := ed25519.Sign(priv, msg)
	doc["signature"] = map[string]any{
		"algorithm":    "ed25519",
		"value_base64": base64.StdEncoding.EncodeToString(sig),
	}
	raw, err := marshalCanonical(doc)
	if err != nil {
		t.Fatalf("marshalCanonical: %v", err)
	}
	return raw
}

// bundlesPins is a pin for key_id "vm-bundles-test-1" with window 2026-01-01T00:00:00Z to 2030-01-01T00:00:00Z.
func bundlesPins(pub ed25519.PublicKey) map[string]signedMeasurementPin {
	return map[string]signedMeasurementPin{
		"vm-bundles-test-1": {
			PublicKeyHex: hex.EncodeToString(pub),
			NotBefore:    "2026-01-01T00:00:00Z",
			NotAfter:     "2030-01-01T00:00:00Z",
		},
	}
}

// newSignedBundleTest: like newBundleTest with the check on, but the source is the signed file <dir>/vm-bundles.signed.json (c.VMPoolBundlesFile) and c.SignedMeasurementsPins = bundlesPins(pub). Returns the test, the private key and the file path. The file is NOT written here.
func newSignedBundleTest(t *testing.T, count int) (*bundleTest, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	dir := t.TempDir()
	c := poolConfig(t, dir, count)
	c.VMPoolClaims = true
	c.VMPoolBundleCheck = true
	c.VMPoolBundlesFile = filepath.Join(dir, "vm-bundles.signed.json")
	c.SignedMeasurementsPins = bundlesPins(pub)
	ct := loadClaimTest(t, writeConfig(t, c), dir)
	bt := &bundleTest{claimTest: ct, bundleOf: sha("bundle a"), bundles: map[string]string{}}
	ct.status = func(id string) map[string]any {
		doc := claimWaiting(id)
		doc["bundle"] = sha("bundle a")
		return doc
	}
	return bt, priv, c.VMPoolBundlesFile
}

func TestVerifyVMBundles(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	pins := bundlesPins(pub)
	A := sha("bundle a")
	B := sha("bundle b")
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	_ = otherPub
	otherPins := bundlesPins(otherPub)

	goodDoc := bundlesDoc(now, A, B)
	goodRaw := signBundles(t, priv, goodDoc)

	t.Run("good", func(t *testing.T) {
		rel, err := verifyVMBundles(goodRaw, pins, now)
		if err != nil {
			t.Fatalf("verifyVMBundles: %v", err)
		}
		if rel.Release != 1 {
			t.Errorf("Release = %d, want 1", rel.Release)
		}
		wantIDs := []string{A, B}
		sort.Strings(wantIDs)
		if len(rel.IDs) != 2 || rel.IDs[0] != wantIDs[0] || rel.IDs[1] != wantIDs[1] {
			t.Errorf("IDs = %v, want %v", rel.IDs, wantIDs)
		}
		if rel.ValidUntil != now.Add(24*time.Hour).Unix() {
			t.Errorf("ValidUntil = %d, want %d", rel.ValidUntil, now.Add(24*time.Hour).Unix())
		}
		if rel.Digest != sha(string(goodRaw)) {
			t.Errorf("Digest = %s, want %s", rel.Digest, sha(string(goodRaw)))
		}
	})

	t.Run("expired", func(t *testing.T) {
		rel, err := verifyVMBundles(goodRaw, pins, now.Add(24*time.Hour))
		if err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("err = %v, want containing expired", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("not yet valid", func(t *testing.T) {
		doc := bundlesDoc(now, A, B)
		doc["valid_from"] = now.Add(time.Hour).UTC().Format(vmBundlesTime)
		raw := signBundles(t, priv, doc)
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil || !strings.Contains(err.Error(), "not yet valid") {
			t.Fatalf("err = %v, want containing not yet valid", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("bad signature", func(t *testing.T) {
		raw := []byte(strings.Replace(string(goodRaw), A, sha("bundle c"), 1))
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("err = %v, want containing signature", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("another key", func(t *testing.T) {
		raw := signBundles(t, otherPriv, bundlesDoc(now, A, B))
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("err = %v, want containing signature", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("key not pinned", func(t *testing.T) {
		doc := bundlesDoc(now, A, B)
		doc["key_id"] = "someone-else"
		raw := signBundles(t, priv, doc)
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil || !strings.Contains(err.Error(), "not pinned") {
			t.Fatalf("err = %v, want containing not pinned", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("empty", func(t *testing.T) {
		doc := bundlesDoc(now)
		doc["bundles"] = []any{}
		raw := signBundles(t, priv, doc)
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil || !strings.Contains(err.Error(), "no bundles") {
			t.Fatalf("err = %v, want containing no bundles", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("unsorted", func(t *testing.T) {
		doc := bundlesDoc(now, A, B)
		asc := doc["bundles"].([]any)
		doc["bundles"] = []any{asc[1], asc[0]} // descending
		raw := signBundles(t, priv, doc)
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil || !strings.Contains(err.Error(), "ascending") {
			t.Fatalf("err = %v, want containing ascending", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("duplicate", func(t *testing.T) {
		doc := bundlesDoc(now, A, A)
		raw := signBundles(t, priv, doc)
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil {
			t.Fatal("err = nil, want error")
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("malformed id", func(t *testing.T) {
		doc := bundlesDoc(now)
		doc["bundles"] = []any{"xyz"}
		raw := signBundles(t, priv, doc)
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil {
			t.Fatal("err = nil, want error")
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("extra field", func(t *testing.T) {
		doc := bundlesDoc(now, A, B)
		doc["hotels"] = map[string]any{}
		raw := signBundles(t, priv, doc)
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil || !strings.Contains(err.Error(), "fields wrong") {
			t.Fatalf("err = %v, want containing fields wrong", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("hotels schema", func(t *testing.T) {
		doc := bundlesDoc(now, A, B)
		doc["schema"] = "cathedral_sealed_hotels_v1"
		raw := signBundles(t, priv, doc)
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil || !strings.Contains(err.Error(), "schema") {
			t.Fatalf("err = %v, want containing schema", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("trailing newline", func(t *testing.T) {
		raw := append(append([]byte(nil), goodRaw...), '\n')
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil || !strings.Contains(err.Error(), "canonical") {
			t.Fatalf("err = %v, want containing canonical", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("lifetime too long", func(t *testing.T) {
		doc := bundlesDoc(now, A, B)
		doc["valid_until"] = now.Add(15 * 24 * time.Hour).UTC().Format(vmBundlesTime)
		raw := signBundles(t, priv, doc)
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil || !strings.Contains(err.Error(), "lifetime") {
			t.Fatalf("err = %v, want containing lifetime", err)
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("generated in the future", func(t *testing.T) {
		doc := bundlesDoc(now, A, B)
		doc["generated_at"] = now.Add(time.Hour).UTC().Format(vmBundlesTime)
		doc["valid_from"] = now.Add(time.Hour).UTC().Format(vmBundlesTime)
		raw := signBundles(t, priv, doc)
		rel, err := verifyVMBundles(raw, pins, now)
		if err == nil {
			t.Fatal("err = nil, want error")
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	t.Run("empty file", func(t *testing.T) {
		rel, err := verifyVMBundles(nil, pins, now)
		if err == nil {
			t.Fatal("err = nil, want error")
		}
		if len(rel.IDs) != 0 {
			t.Errorf("IDs = %v, want empty", rel.IDs)
		}
	})

	_ = otherPins
}

func TestVMPoolSignedBundlesClaim(t *testing.T) {
	t.Run("good file", func(t *testing.T) {
		bt, priv, path := newSignedBundleTest(t, 1)
		id := bt.fill(t, 1)[0]
		raw := signBundles(t, priv, bundlesDoc(bt.now.UTC(), sha("bundle a")))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		code, doc := bt.claim(t, map[string]any{"request_id": "req-good"})
		if code != 201 {
			t.Fatalf("claim code = %d, want 201; doc = %v", code, doc)
		}
		if doc["id"] != id {
			t.Errorf("id = %v, want %s", doc["id"], id)
		}
	})

	t.Run("unknown bundle", func(t *testing.T) {
		bt, priv, path := newSignedBundleTest(t, 1)
		id := bt.fill(t, 1)[0]
		raw := signBundles(t, priv, bundlesDoc(bt.now.UTC(), sha("another bundle")))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		code, doc := bt.claim(t, map[string]any{"request_id": "req-unknown"})
		if code != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %v, want 409 pool_empty", code, doc)
		}
		rec := bt.rec(id)
		if rec.State != vmPoolRetiring || rec.Reason != "bundle_not_listed" {
			t.Errorf("rec = %+v, want retiring bundle_not_listed", rec)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		bt, _, _ := newSignedBundleTest(t, 1)
		id := bt.fill(t, 1)[0]
		code, doc := bt.claim(t, map[string]any{"request_id": "req-missing"})
		if code != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %v, want 409 pool_empty", code, doc)
		}
		if bt.rec(id).State != vmPoolReady {
			t.Errorf("rec.State = %s, want ready", bt.rec(id).State)
		}
		st, _ := bt.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-9",
			"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-cold"})
		if st != 201 {
			t.Errorf("cold create = %d, want 201", st)
		}
	})

	t.Run("expired", func(t *testing.T) {
		bt, priv, path := newSignedBundleTest(t, 1)
		id := bt.fill(t, 1)[0]
		doc := bundlesDoc(bt.now.UTC(), sha("bundle a"))
		doc["generated_at"] = bt.now.Add(-48 * time.Hour).UTC().Format(vmBundlesTime)
		doc["valid_from"] = bt.now.Add(-48 * time.Hour).UTC().Format(vmBundlesTime)
		doc["valid_until"] = bt.now.Add(-time.Hour).UTC().Format(vmBundlesTime)
		raw := signBundles(t, priv, doc)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		code, doc2 := bt.claim(t, map[string]any{"request_id": "req-expired"})
		if code != 409 || vmErrCode(doc2) != "pool_empty" {
			t.Fatalf("claim = %d %v, want 409 pool_empty", code, doc2)
		}
		if bt.rec(id).State != vmPoolReady {
			t.Errorf("rec.State = %s, want ready", bt.rec(id).State)
		}
		st, _ := bt.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-9",
			"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-cold"})
		if st != 201 {
			t.Errorf("cold create = %d, want 201", st)
		}
	})

	t.Run("bad signature", func(t *testing.T) {
		bt, priv, path := newSignedBundleTest(t, 1)
		id := bt.fill(t, 1)[0]
		raw := signBundles(t, priv, bundlesDoc(bt.now.UTC(), sha("bundle a")))
		raw = []byte(strings.Replace(string(raw), sha("bundle a"), sha("bundle c"), 1))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		code, doc := bt.claim(t, map[string]any{"request_id": "req-badsig"})
		if code != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %v, want 409 pool_empty", code, doc)
		}
		if bt.rec(id).State != vmPoolReady {
			t.Errorf("rec.State = %s, want ready", bt.rec(id).State)
		}
		st, _ := bt.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-9",
			"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-cold"})
		if st != 201 {
			t.Errorf("cold create = %d, want 201", st)
		}
	})

	t.Run("empty list", func(t *testing.T) {
		bt, priv, path := newSignedBundleTest(t, 1)
		id := bt.fill(t, 1)[0]
		doc := bundlesDoc(bt.now.UTC())
		doc["bundles"] = []any{}
		raw := signBundles(t, priv, doc)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		code, doc2 := bt.claim(t, map[string]any{"request_id": "req-empty"})
		if code != 409 || vmErrCode(doc2) != "pool_empty" {
			t.Fatalf("claim = %d %v, want 409 pool_empty", code, doc2)
		}
		if bt.rec(id).State != vmPoolReady {
			t.Errorf("rec.State = %s, want ready", bt.rec(id).State)
		}
	})

	t.Run("release goes back", func(t *testing.T) {
		bt, priv, path := newSignedBundleTest(t, 2)
		ids := bt.fill(t, 2)
		doc2 := bundlesDoc(bt.now.UTC(), sha("bundle a"))
		doc2["release"] = json.Number("2")
		raw2 := signBundles(t, priv, doc2)
		if err := os.WriteFile(path, raw2, 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		code, doc := bt.claim(t, map[string]any{"request_id": "req-1"})
		if code != 201 {
			t.Fatalf("claim 1 = %d, want 201; doc = %v", code, doc)
		}
		doc1 := bundlesDoc(bt.now.UTC(), sha("bundle a"))
		doc1["release"] = json.Number("1")
		raw1 := signBundles(t, priv, doc1)
		if err := os.WriteFile(path, raw1, 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		code, doc = bt.claim(t, map[string]any{"request_id": "req-2"})
		if code != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim 2 = %d %v, want 409 pool_empty", code, doc)
		}
		remaining := ids[1] // the first claim took the oldest
		if got := bt.rec(ids[0]).State; got != vmPoolClaimed {
			t.Fatalf("first VM state = %s, want claimed", got)
		}
		if bt.rec(remaining).State != vmPoolReady {
			t.Errorf("remaining rec.State = %s, want ready", bt.rec(remaining).State)
		}
		if err := os.WriteFile(path, raw2, 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		code, doc = bt.claim(t, map[string]any{"request_id": "req-3"})
		if code != 201 {
			t.Fatalf("claim 3 = %d, want 201; doc = %v", code, doc)
		}
	})
}

func TestVMBundlesFixtureFromThePythonSigner(t *testing.T) {
	raw, err := os.ReadFile("../tests/fixtures/vm_bundles_v1.json")
	if err != nil {
		t.Fatalf("os.ReadFile: %v", err)
	}
	var fixture struct {
		KeyID             string   `json:"key_id"`
		PublicKeyHex      string   `json:"public_key_hex"`
		NotBefore         string   `json:"not_before"`
		NotAfter          string   `json:"not_after"`
		Now               string   `json:"now"`
		Envelope          string   `json:"envelope"`
		Bundles           []string `json:"bundles"`
		Release           int64    `json:"release"`
		SignedBytesSHA256 string   `json:"signed_bytes_sha256"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	now, err := time.Parse(vmBundlesTime, fixture.Now)
	if err != nil {
		t.Fatalf("time.Parse: %v", err)
	}
	pins := map[string]signedMeasurementPin{
		fixture.KeyID: {
			PublicKeyHex: fixture.PublicKeyHex,
			NotBefore:    fixture.NotBefore,
			NotAfter:     fixture.NotAfter,
		},
	}
	rel, err := verifyVMBundles([]byte(fixture.Envelope), pins, now)
	if err != nil {
		t.Fatalf("verifyVMBundles: %v", err)
	}
	if rel.Release != fixture.Release {
		t.Errorf("Release = %d, want %d", rel.Release, fixture.Release)
	}
	if len(rel.IDs) != len(fixture.Bundles) {
		t.Fatalf("len(IDs) = %d, want %d", len(rel.IDs), len(fixture.Bundles))
	}
	for i := range rel.IDs {
		if rel.IDs[i] != fixture.Bundles[i] {
			t.Errorf("IDs[%d] = %s, want %s", i, rel.IDs[i], fixture.Bundles[i])
		}
	}
	var env map[string]any
	dec := json.NewDecoder(strings.NewReader(fixture.Envelope))
	dec.UseNumber()
	if err := dec.Decode(&env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	delete(env, "signature")
	canon, err := marshalCanonical(env)
	if err != nil {
		t.Fatalf("marshalCanonical: %v", err)
	}
	if sha(string(canon)) != fixture.SignedBytesSHA256 {
		t.Errorf("signed bytes sha256 = %s, want %s", sha(string(canon)), fixture.SignedBytesSHA256)
	}
}
