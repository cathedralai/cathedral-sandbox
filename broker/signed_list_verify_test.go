package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"
)

// Wave 3A: list v2 (59-byte input, dual key), the v1 cutover flag, expiry,
// replay, no cross-hotel fallback, and the always-on VMPL / MIGRATE_MA rule.

var w3Now = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

type w3Key struct {
	id   string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newW3Key(t *testing.T, id string) w3Key {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return w3Key{id, pub, priv}
}

func w3Pins(keys ...struct {
	k      w3Key
	nb, na string
}) map[string]signedMeasurementPin {
	out := map[string]signedMeasurementPin{}
	for _, p := range keys {
		out[p.k.id] = signedMeasurementPin{PublicKeyHex: hex.EncodeToString(p.k.pub), NotBefore: p.nb, NotAfter: p.na}
	}
	return out
}

func pinOf(k w3Key, nb, na string) struct {
	k      w3Key
	nb, na string
} {
	return struct {
		k      w3Key
		nb, na string
	}{k, nb, na}
}

var genoaChip = strings.Repeat("ab", 64)

func w3Unsigned(release int, generated time.Time) map[string]any {
	caps := func(stream bool) map[string]any {
		return map[string]any{"guest_tls": true, "sealed_exec": true, "sealed_secrets": true, "sealed_stream": stream}
	}
	return map[string]any{
		"schema":       signedMeasurementsSchemaV2,
		"release":      json.Number(jsonInt(release)),
		"generated_at": generated.Format(time.RFC3339),
		"valid_from":   generated.Format(time.RFC3339),
		"valid_until":  generated.Add(24 * time.Hour).Format(time.RFC3339),
		"min_tcb": map[string]any{
			"genoa": map[string]any{"bl": json.Number("9"), "tee": json.Number("0"), "snp": json.Number("23"), "ucode": json.Number("72")},
			"turin": map[string]any{"fmc": json.Number("1"), "bl": json.Number("1"), "tee": json.Number("1"), "snp": json.Number("3"), "ucode": json.Number("72")},
		},
		"hotels": map[string]any{
			"nc-sealed": map[string]any{"chip_id": genoaChip, "generation": "genoa",
				"measurements": []any{strings.Repeat("11", 48)}, "capabilities": caps(false)},
			"tu-1": map[string]any{"chip_id": strings.Repeat("cd", 8) + strings.Repeat("00", 56), "generation": "turin",
				"measurements": []any{strings.Repeat("22", 48)}, "capabilities": caps(true)},
		},
	}
}

func jsonInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func w3Sign(t *testing.T, unsigned map[string]any, keys ...w3Key) []byte {
	t.Helper()
	body, err := marshalCanonical(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	msg := append([]byte(signedListV2Domain), sum[:]...)
	if len(msg) != 59 {
		t.Fatalf("signing input is %d bytes, want 59", len(msg))
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].id < keys[j].id })
	sigs := []any{}
	for _, k := range keys {
		sigs = append(sigs, map[string]any{"key_id": k.id, "algorithm": "ed25519",
			"value_base64": base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, msg))})
	}
	doc := map[string]any{}
	for k, v := range unsigned {
		doc[k] = v
	}
	doc["signatures"] = sigs
	raw, err := marshalCanonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("want error containing %q, got %v", sub, err)
	}
}

func TestSignedListV2DualKeyRotation(t *testing.T) {
	old, nw := newW3Key(t, "sealed-hotels-local-1"), newW3Key(t, "sealed-hotels-kms-2")
	oldPin := pinOf(old, "2026-11-17T15:59:33Z", "2027-02-15T00:00:00Z")
	newPin := pinOf(nw, "2027-01-01T00:00:00Z", "2027-12-31T00:00:00Z")
	raw := w3Sign(t, w3Unsigned(5, w3Now.Add(-time.Hour)), old, nw)

	for name, pins := range map[string]map[string]signedMeasurementPin{
		"old only": w3Pins(oldPin), "new only": w3Pins(newPin), "both": w3Pins(oldPin, newPin),
	} {
		info, err := verifySignedList(raw, pins, w3Now, false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if info.Schema != signedMeasurementsSchemaV2 || info.Release != 5 || info.Hotels["tu-1"].Capabilities["sealed_stream"] != true {
			t.Fatalf("%s: info %+v", name, info)
		}
		if info.MinTCB["genoa"]["snp"] != 23 {
			t.Fatalf("%s: floors %v", name, info.MinTCB)
		}
	}
	// After the old window closes, the new key alone carries the list.
	later := time.Date(2027, 2, 20, 12, 0, 0, 0, time.UTC)
	raw2 := w3Sign(t, w3Unsigned(6, later.Add(-time.Hour)), old, nw)
	info, err := verifySignedList(raw2, w3Pins(oldPin, newPin), later, true)
	if err != nil || len(info.KeyIDs) != 1 || info.KeyIDs[0] != nw.id {
		t.Fatalf("new key after old window: %v %+v", err, info)
	}
	_, err = verifySignedList(w3Sign(t, w3Unsigned(6, later.Add(-time.Hour)), old), w3Pins(oldPin, newPin), later, false)
	wantErr(t, err, "no signature by a pinned key")

	// A pinned key whose signature does not verify refuses, even with a good one.
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	sigs := doc["signatures"].([]any)
	sigs[0].(map[string]any)["value_base64"] = base64.StdEncoding.EncodeToString(ed25519.Sign(old.priv, []byte("other")))
	bad, _ := marshalCanonical(doc)
	_, err = verifySignedList(bad, w3Pins(oldPin, newPin), w3Now, false)
	wantErr(t, err, "does not verify")

	// An unpinned signer alone grants nothing.
	stranger := newW3Key(t, "attacker-1")
	_, err = verifySignedList(w3Sign(t, w3Unsigned(5, w3Now.Add(-time.Hour)), stranger), w3Pins(oldPin, newPin), w3Now, false)
	wantErr(t, err, "no signature by a pinned key")
}

func TestSignedListV2Refusals(t *testing.T) {
	k := newW3Key(t, "sealed-hotels-kms-2")
	pins := w3Pins(pinOf(k, "2027-01-01T00:00:00Z", "2027-12-31T00:00:00Z"))
	cases := map[string]struct {
		mutate func(map[string]any)
		want   string
	}{
		"expired":          {func(d map[string]any) { d["valid_until"] = "2027-01-10T11:30:00Z" }, "expired"},
		"not yet valid":    {func(d map[string]any) { d["valid_from"] = "2027-01-10T13:00:00Z" }, "not yet valid"},
		"future generated": {func(d map[string]any) { d["generated_at"] = "2027-01-10T12:30:00Z" }, "future"},
		"turin wide chip": {func(d map[string]any) {
			d["hotels"].(map[string]any)["tu-1"].(map[string]any)["chip_id"] = strings.Repeat("cd", 64)
		}, "8 bytes followed by zeros"},
		"no turin floor": {func(d map[string]any) { delete(d["min_tcb"].(map[string]any), "turin") }, "no floor"},
		"floor 256": {func(d map[string]any) {
			d["min_tcb"].(map[string]any)["genoa"].(map[string]any)["snp"] = json.Number("256")
		}, "0 to 255"},
		"missing component": {func(d map[string]any) { delete(d["min_tcb"].(map[string]any)["genoa"].(map[string]any), "ucode") }, "components"},
		"unknown capability": {func(d map[string]any) {
			d["hotels"].(map[string]any)["nc-sealed"].(map[string]any)["capabilities"].(map[string]any)["root_ssh"] = true
		}, "capabilities"},
		"capability not bool": {func(d map[string]any) {
			d["hotels"].(map[string]any)["nc-sealed"].(map[string]any)["capabilities"].(map[string]any)["sealed_exec"] = json.Number("1")
		}, "true or false"},
		"extra field":  {func(d map[string]any) { d["extra"] = "x" }, "fields wrong"},
		"zero release": {func(d map[string]any) { d["release"] = json.Number("0") }, "positive integer"},
	}
	for name, c := range cases {
		d := w3Unsigned(5, w3Now.Add(-time.Hour))
		c.mutate(d)
		_, err := verifySignedList(w3Sign(t, d, k), pins, w3Now, false)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, err)
		}
	}
	// Non-canonical bytes.
	raw := w3Sign(t, w3Unsigned(5, w3Now.Add(-time.Hour)), k)
	spaced := []byte(strings.Replace(string(raw), ":", ": ", 1))
	_, err := verifySignedList(spaced, pins, w3Now, false)
	wantErr(t, err, "canonical")
	// Unsorted signatures.
	k2 := newW3Key(t, "a-first")
	two := w3Sign(t, w3Unsigned(5, w3Now.Add(-time.Hour)), k, k2)
	var doc map[string]any
	_ = json.Unmarshal(two, &doc)
	s := doc["signatures"].([]any)
	s[0], s[1] = s[1], s[0]
	swapped, _ := marshalCanonical(doc)
	_, err = verifySignedList(swapped, pins, w3Now, false)
	wantErr(t, err, "sorted")
}

func w3V1(t *testing.T, k w3Key, release int, generated time.Time, hotels map[string]any) []byte {
	t.Helper()
	unsigned := map[string]any{
		"schema": signedMeasurementsSchema, "release": json.Number(jsonInt(release)),
		"generated_at": generated.Format(time.RFC3339), "valid_from": generated.Format(time.RFC3339),
		"valid_until": generated.Add(24 * time.Hour).Format(time.RFC3339), "key_id": k.id, "hotels": hotels,
	}
	msg, _ := marshalCanonical(unsigned)
	unsigned["signature"] = map[string]any{"algorithm": "ed25519", "value_base64": base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, msg))}
	raw, _ := marshalCanonical(unsigned)
	return raw
}

func TestSignedListV1FallbackFlagAndExpiry(t *testing.T) {
	k := newW3Key(t, "sealed-hotels-local-1")
	pins := w3Pins(pinOf(k, "2026-11-17T15:59:33Z", "2027-02-15T00:00:00Z"))
	hotels := map[string]any{"h1": map[string]any{"chip_id": genoaChip, "measurements": []any{strings.Repeat("11", 48)}}}
	raw := w3V1(t, k, 3, w3Now.Add(-time.Hour), hotels)
	if _, err := verifySignedList(raw, pins, w3Now, false); err != nil {
		t.Fatalf("v1 must stay readable before the cutover: %v", err)
	}
	_, err := verifySignedList(raw, pins, w3Now, true)
	wantErr(t, err, "refused after the v2 cutover")
	// verifySignedMeasurements used to skip valid_until: an expired v1 list is refused now.
	_, err = verifySignedList(raw, pins, w3Now.Add(30*time.Hour), false)
	wantErr(t, err, "expired")
	if err := verifySignedMeasurements(raw, pins, w3Now.Add(30*time.Hour)); err == nil {
		t.Fatal("verifySignedMeasurements must refuse an expired list")
	}
	// A pin with an open window is refused (it was skipped before).
	open := map[string]signedMeasurementPin{k.id: {PublicKeyHex: hex.EncodeToString(k.pub)}}
	_, err = verifySignedList(raw, open, w3Now, false)
	wantErr(t, err, "closed pin window")
	// An unknown schema is refused (it was allowed when empty).
	unsigned := map[string]any{"hotels": hotels}
	empty, _ := marshalCanonical(unsigned)
	_, err = verifySignedList(empty, pins, w3Now, false)
	wantErr(t, err, "unsupported")
}

func TestSignedMeasurementsCacheReplayAndNoCrossHotelFallback(t *testing.T) {
	k := newW3Key(t, "sealed-hotels-local-1")
	gen := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	hotels := func(m string) map[string]any {
		return map[string]any{"h1": map[string]any{"chip_id": genoaChip, "measurements": []any{m}}}
	}
	c := &signedMeasurementsCache{}
	if err := c.load(w3V1(t, k, 7, gen, hotels(strings.Repeat("11", 48))), "test"); err != nil {
		t.Fatal(err)
	}
	// Replayed older release.
	wantErr(t, c.load(w3V1(t, k, 6, gen, hotels(strings.Repeat("11", 48))), "test"), "rollback refused")
	// Same release, other bytes.
	wantErr(t, c.load(w3V1(t, k, 7, gen, hotels(strings.Repeat("33", 48))), "test"), "equivocation refused")
	// Same bytes again is fine; a newer release is fine.
	if err := c.load(w3V1(t, k, 7, gen, hotels(strings.Repeat("11", 48))), "test"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.allow("h1", strings.Repeat("11", 48)); !ok {
		t.Fatal("listed measurement must pass")
	}
	// A hotel id the list does not name never borrows another hotel's measurement.
	if ok, why := c.allow("other-hotel", strings.Repeat("11", 48)); ok || !strings.Contains(why, "not in the signed list") {
		t.Fatalf("cross-hotel fallback must be gone: ok=%v why=%q", ok, why)
	}
}

func TestSignedMeasurementsStaleListFallsBackToLocalPinsOnly(t *testing.T) {
	k := newW3Key(t, "sealed-hotels-local-1")
	gen := time.Now().UTC().Add(-30 * time.Hour).Truncate(time.Second) // valid_until passed 6 h ago
	prev := signedMeas
	defer func() { signedMeas = prev }()
	signedMeas = &signedMeasurementsCache{}
	listed := strings.Repeat("11", 48)
	raw := w3V1(t, k, 2, gen, map[string]any{"h1": map[string]any{"chip_id": genoaChip, "measurements": []any{listed}}})
	if err := signedMeas.load(raw, "test"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := signedMeas.allow("h1", listed); ok {
		t.Fatal("an expired list must not admit")
	}
	if ok, _ := measurementAllowed("h1", listed, nil, true); ok {
		t.Fatal("an expired list with no local pin must refuse")
	}
	local := []string{strings.Repeat("44", 48)}
	if ok, src := measurementAllowed("h1", local[0], local, true); !ok || src != "local_fallback" {
		t.Fatalf("an expired list falls back to the local pin: ok=%v src=%s", ok, src)
	}
}

func TestAdmissionRefusesVMPLAndMigrationAgentAlways(t *testing.T) {
	for name, o := range map[string]attestOpts{
		"vmpl 1":     {chip: 46, vmpl: 1},
		"vmpl 3":     {chip: 46, vmpl: 3},
		"migrate ma": {chip: 46, migrateMA: true},
	} {
		var att struct {
			Binding    json.RawMessage `json:"binding"`
			BindingSHA string          `json:"binding_sha256"`
			Report     string          `json:"report_b64"`
		}
		if err := json.Unmarshal(snpAttestation(t, o), &att); err != nil {
			t.Fatal(err)
		}
		_, err := verifyAttestation(att.Binding, att.BindingSHA, att.Report, nil, nil)
		want := "VMPL"
		if o.migrateMA {
			want = "MIGRATE_MA"
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want refusal naming %s, got %v", name, want, err)
		}
	}
	var att struct {
		Binding    json.RawMessage `json:"binding"`
		BindingSHA string          `json:"binding_sha256"`
		Report     string          `json:"report_b64"`
	}
	_ = json.Unmarshal(snpAttestation(t, attestOpts{chip: 46}), &att)
	if _, err := verifyAttestation(att.Binding, att.BindingSHA, att.Report, nil, nil); err != nil {
		t.Fatalf("VMPL 0 without a migration agent must pass: %v", err)
	}
}
