package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type attestedResealHarness struct {
	*snapStoreTest
	mu              sync.Mutex
	challenges      []map[string]any
	attestedReseals []map[string]any
	resealSeq       map[string][]int    // hotel -> sequence of forced HTTP statuses on /reseal
	resealCodes     map[string][]string // hotel -> error codes corresponding to resealSeq
	nonceByTarget   map[string]string
}

func makeSyntheticGenoaReport(chipHex string, tcbHex string) []byte {
	r := make([]byte, snpReportMinLen)
	binary.LittleEndian.PutUint32(r[0:4], 3) // version 3
	r[0x188] = 0x19                          // Genoa family
	r[0x189] = 0x11                          // Genoa model
	tcb, _ := hex.DecodeString(tcbHex)
	copy(r[0x180:0x188], tcb)
	chip, _ := hex.DecodeString(chipHex)
	copy(r[0x1A0:0x1E0], chip)
	return r
}

func makeSyntheticBootAttestation(hotelID, chipHex, tcbHex string) ([]byte, string, []byte) {
	rep := makeSyntheticGenoaReport(chipHex, tcbHex)
	binding := map[string]any{
		"schema":       "cathedral_sealed_hotel_binding_v1",
		"hotel":        hotelID,
		"measurement":  strings.Repeat("ab", 48),
		"chip_id":      chipHex,
		"reported_tcb": tcbHex,
		"policy":       "0x30000",
		"host_data":    strings.Repeat("cd", 32),
	}
	braw, _ := json.Marshal(binding)
	sum := sha256.Sum256(braw)
	bsha := hex.EncodeToString(sum[:])
	att, _ := json.Marshal(map[string]any{
		"binding":        json.RawMessage(braw),
		"binding_sha256": bsha,
		"report_b64":     base64.StdEncoding.EncodeToString(rep),
	})
	return att, bsha, rep
}

func seedApprovedListForTest(t *testing.T, validUntil time.Time) []byte {
	t.Helper()
	prevRaw, prevVU, prevAll, prevByHotel, prevByChip, prevLoaded, prevSrc := func() ([]byte, time.Time, []string, map[string][]string, map[string][]string, time.Time, string) {
		signedMeas.mu.Lock()
		defer signedMeas.mu.Unlock()
		return signedMeas.raw, signedMeas.validUntil, signedMeas.all, signedMeas.byHotel, signedMeas.byChip, signedMeas.loadedAt, signedMeas.source
	}()
	t.Cleanup(func() {
		signedMeas.mu.Lock()
		signedMeas.raw = prevRaw
		signedMeas.validUntil = prevVU
		signedMeas.all = prevAll
		signedMeas.byHotel = prevByHotel
		signedMeas.byChip = prevByChip
		signedMeas.loadedAt = prevLoaded
		signedMeas.source = prevSrc
		signedMeas.mu.Unlock()
	})
	doc := map[string]any{
		"schema":       signedMeasurementsSchema,
		"release":      9,
		"generated_at": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		"valid_from":   time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339),
		"valid_until":  validUntil.UTC().Format(time.RFC3339),
		"key_id":       "sealed-hotels-local-1",
		"hotels": map[string]any{
			"a": map[string]any{"chip_id": strings.Repeat("11", 64), "measurements": []string{strings.Repeat("ab", 48)}},
			"b": map[string]any{"chip_id": strings.Repeat("22", 64), "measurements": []string{strings.Repeat("ab", 48)}},
			"c": map[string]any{"chip_id": strings.Repeat("33", 64), "measurements": []string{strings.Repeat("ab", 48)}},
		},
	}
	raw, _ := json.Marshal(doc)
	if err := signedMeas.load(raw, "test"); err != nil {
		t.Fatalf("seed signedMeas: %v", err)
	}
	return raw
}

func clearApprovedListForTest(t *testing.T) {
	t.Helper()
	signedMeas.mu.Lock()
	prevRaw, prevVU, prevAll, prevByHotel, prevByChip, prevLoaded, prevSrc := signedMeas.raw, signedMeas.validUntil, signedMeas.all, signedMeas.byHotel, signedMeas.byChip, signedMeas.loadedAt, signedMeas.source
	signedMeas.raw = nil
	signedMeas.validUntil = time.Time{}
	signedMeas.all = nil
	signedMeas.byHotel = nil
	signedMeas.byChip = nil
	signedMeas.mu.Unlock()
	t.Cleanup(func() {
		signedMeas.mu.Lock()
		signedMeas.raw = prevRaw
		signedMeas.validUntil = prevVU
		signedMeas.all = prevAll
		signedMeas.byHotel = prevByHotel
		signedMeas.byChip = prevByChip
		signedMeas.loadedAt = prevLoaded
		signedMeas.source = prevSrc
		signedMeas.mu.Unlock()
	})
}

func newAttestedResealHarness(t *testing.T, attestedOn bool, withAuxblob bool) *attestedResealHarness {
	t.Helper()
	st := newSnapStoreTest(t, true, true, "g1")
	st.s.mu.Lock()
	st.s.st.snap.attestedResealOn = attestedOn
	st.s.mu.Unlock()

	h := &attestedResealHarness{
		snapStoreTest: st,
		resealSeq:     map[string][]int{},
		resealCodes:   map[string][]string{},
		nonceByTarget: map[string]string{},
	}

	chips := map[string]string{"a": strings.Repeat("11", 64), "b": strings.Repeat("22", 64), "c": strings.Repeat("33", 64)}
	tcbHex := "0c00000000001e58"
	kdsDir := t.TempDir()
	// Populate KDS cache files so kds_cache fallback works when auxblob is nil.
	askPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("fake-ask-der")})
	arkPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("fake-ark-der")})
	if err := os.WriteFile(filepath.Join(kdsDir, "Genoa-cert_chain.pem"), append(askPEM, arkPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	st.b.cfg.AMDVerifier = &amdVerifierConfig{KDSCache: kdsDir}

	for id, fh := range st.hotels {
		attRaw, bsha, _ := makeSyntheticBootAttestation(id, chips[id], tcbHex)
		if err := os.WriteFile(filepath.Join(kdsDir, "vcek-"+chips[id][:16]+"-"+tcbHex+".der"), []byte("fake-vcek-"+id), 0o600); err != nil {
			t.Fatal(err)
		}
		fh.mu.Lock()
		fh.attestation = attRaw
		if withAuxblob {
			fh.attestChain = map[string]string{
				"vcek": base64.StdEncoding.EncodeToString([]byte("aux-vcek-" + id)),
				"ask":  base64.StdEncoding.EncodeToString([]byte("aux-ask-" + id)),
				"ark":  base64.StdEncoding.EncodeToString([]byte("aux-ark-" + id)),
			}
		} else {
			fh.attestChain = nil
		}
		origSnap := fh.snapRoute
		hotelID := id
		fh.snapRoute = func(w http.ResponseWriter, r *http.Request, p string, req map[string]any) bool {
			if strings.HasPrefix(p, "/v1/snapshots/") && strings.HasSuffix(p, "/reseal-challenge") && r.Method == http.MethodPost {
				sid := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/snapshots/"), "/reseal-challenge")
				targetHotel, _ := req["target_hotel"].(string)
				nonceHex := strings.Repeat("5a", 32)
				h.mu.Lock()
				h.challenges = append(h.challenges, map[string]any{"hotel": hotelID, "sid": sid, "target_hotel": targetHotel})
				h.nonceByTarget[targetHotel] = nonceHex
				cid := strings.Repeat("7", 31) + string(rune('0'+(len(h.challenges)%10)))
				h.mu.Unlock()
				writeJSON(w, 200, map[string]any{
					"challenge_id":       cid,
					"nonce_hex":          nonceHex,
					"domain":             snapResealFreshDomain,
					"expires_in_seconds": 60,
				})
				return true
			}
			if strings.HasPrefix(p, "/v1/snapshots/") && strings.HasSuffix(p, "/reseal") && r.Method == http.MethodPost {
				if _, isAttested := req["challenge_id"]; isAttested {
					sid := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/snapshots/"), "/reseal")
					targetHotel, _ := req["target_hotel"].(string)
					h.mu.Lock()
					h.attestedReseals = append(h.attestedReseals, map[string]any{"hotel": hotelID, "sid": sid, "req": req})
					var forced int
					var code string
					if seq := h.resealSeq[targetHotel]; len(seq) > 0 {
						forced = seq[0]
						h.resealSeq[targetHotel] = seq[1:]
					}
					if codes := h.resealCodes[targetHotel]; len(codes) > 0 {
						code = codes[0]
						h.resealCodes[targetHotel] = codes[1:]
					}
					h.mu.Unlock()
					if forced != 0 {
						if code == "" {
							code = "snapshot_reseal_unapproved_target"
						}
						writeErr(w, forced, code, "forced attested reseal error")
						return true
					}
					writeJSON(w, 200, map[string]any{
						"snapshot_id":  sid,
						"target_hotel": targetHotel,
						"key_wrap": map[string]any{
							"schema":                "cathedral.snapshot.dek-wrap-x25519/v1",
							"source_hotel":          hotelID,
							"target_hotel":          targetHotel,
							"target_binding_sha256": strings.Repeat("e", 64),
							"ephemeral_public_b64":  base64.StdEncoding.EncodeToString(make([]byte, 32)),
							"nonce":                 strings.Repeat("11", 12),
							"ciphertext":            strings.Repeat("22", 48),
						},
					})
					return true
				}
			}
			return origSnap(w, r, p, req)
		}
		fh.mu.Unlock()

		// Cache raw boot attestation on broker admission state (matching checkAttestation).
		st.b.mu.Lock()
		bh := st.b.hotelByID(id)
		bh.adm.rawAttestation = attRaw
		bh.adm.bindingSHA = bsha
		bh.adm.chipFull = chips[id]
		st.b.mu.Unlock()
	}
	return h
}

func TestAttestedResealDefaultOffPreservesClusterKEKPath(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	// Default attested_reseal_on is false: admin GET shows false, PATCH toggles it, and OFF keeps legacy /reseal.
	h := newAttestedResealHarness(t, false, true)
	room := h.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := h.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "ckek-1"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	h.waitCatalogState(t, snapID, snapStateStored)

	v := (&snapshotHoldConfig{WaitSeconds: ip(1)}).resolve()
	h.b.snapHold.Store(&v)
	setFull(h.testChain, "c", 0)
	setFull(h.testChain, "a", 0)

	code, doc, _ := forkCallWithHeaders(context.Background(), t, h.testChain, map[string]any{"snapshot_id": snapID})
	if code != 202 || doc["hotel"] != "b" {
		t.Fatalf("expected legacy cluster-KEK fallback onto b, got %d %v", code, doc)
	}
	h.mu.Lock()
	chCount := len(h.challenges)
	attReseals := len(h.attestedReseals)
	h.mu.Unlock()
	if chCount != 0 || attReseals != 0 {
		t.Fatalf("expected 0 attested reseal calls when attested_reseal_on=false, got ch=%d att=%d", chCount, attReseals)
	}
	h.snapStoreTest.mu.Lock()
	legacyReseals := len(h.snapStoreTest.reseals)
	h.snapStoreTest.mu.Unlock()
	if legacyReseals != 1 {
		t.Fatalf("expected 1 legacy reseal call when attested_reseal_on=false, got %d", legacyReseals)
	}
}

func TestAttestedResealHappyPathAuxblobAndKDSFallback(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	for _, tc := range []struct {
		name        string
		withAuxblob bool
		wantVCEK    string
	}{
		{"auxblob_cert_chain", true, base64.StdEncoding.EncodeToString([]byte("aux-vcek-b"))},
		{"kds_cache_fallback", false, base64.StdEncoding.EncodeToString([]byte("fake-vcek-b"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			approvedRaw := seedApprovedListForTest(t, time.Now().UTC().Add(time.Hour))
			h := newAttestedResealHarness(t, true, tc.withAuxblob)

			room := h.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
			_, sDoc := h.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "att-" + tc.name})
			snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
			entry := h.waitCatalogState(t, snapID, snapStateStored)

			v := (&snapshotHoldConfig{WaitSeconds: ip(1)}).resolve()
			h.b.snapHold.Store(&v)
			setFull(h.testChain, "c", 0)
			setFull(h.testChain, "a", 0)

			code, doc, _ := forkCallWithHeaders(context.Background(), t, h.testChain, map[string]any{"snapshot_id": snapID})
			if code != 202 || doc["hotel"] != "b" {
				t.Fatalf("attested fallback fork failed: %d %v", code, doc)
			}

			// Verify 3-step relay payload & exact SHA-512 REPORT_DATA sent to target /room/attest.
			h.mu.Lock()
			chCount := len(h.challenges)
			attReseals := append([]map[string]any(nil), h.attestedReseals...)
			h.mu.Unlock()
			if chCount != 1 || len(attReseals) != 1 {
				t.Fatalf("expected 1 challenge and 1 attested reseal, got ch=%d reseals=%d", chCount, len(attReseals))
			}
			req := attReseals[0]["req"].(map[string]any)
			if req["approved_list_b64"] != base64.StdEncoding.EncodeToString(approvedRaw) {
				t.Fatalf("approved_list_b64 mismatch")
			}
			chain := req["target_cert_chain"].(map[string]any)
			if chain["vcek"] != tc.wantVCEK {
				t.Fatalf("unexpected vcek cert: got %v want %v", chain["vcek"], tc.wantVCEK)
			}

			// Verify target /room/attest received exact SHA-512 REPORT_DATA.
			h.hotels["b"].mu.Lock()
			attestBodies := append([][]byte(nil), h.hotels["b"].attestIn...)
			h.hotels["b"].mu.Unlock()
			if len(attestBodies) != 1 {
				t.Fatalf("expected 1 POST /room/attest on target b, got %d", len(attestBodies))
			}
			var attReq struct {
				ReportDataHex string `json:"report_data_hex"`
			}
			_ = json.Unmarshal(attestBodies[0], &attReq)
			h.b.mu.Lock()
			bshaBytes, _ := hex.DecodeString(h.b.hotelByID("b").adm.bindingSHA)
			h.b.mu.Unlock()
			nonceBytes, _ := hex.DecodeString(strings.Repeat("5a", 32))
			wantRD := snapResealReportData("c", "b", entry.HotelSnapID, bshaBytes, nonceBytes)
			if attReq.ReportDataHex != hex.EncodeToString(wantRD[:]) {
				t.Fatalf("report_data_hex mismatch: got %s want %s", attReq.ReportDataHex, hex.EncodeToString(wantRD[:]))
			}

			// Verify transient X25519 key_wrap was NEVER persisted to snapshot-store.json!
			rawDisk, err := os.ReadFile(filepath.Join(h.s.dir, snapStoreFile))
			if err != nil {
				t.Fatalf("read %s: %v", snapStoreFile, err)
			}
			if strings.Contains(string(rawDisk), "cathedral.snapshot.dek-wrap-x25519/v1") {
				t.Fatalf("transient X25519 key_wrap must NEVER be persisted to %s", snapStoreFile)
			}
		})
	}
}

func TestAttestedResealFailsClosedWithoutApprovedList(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	clearApprovedListForTest(t)
	h := newAttestedResealHarness(t, true, true)
	room := h.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := h.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "no-list"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	h.waitCatalogState(t, snapID, snapStateStored)

	v := (&snapshotHoldConfig{WaitSeconds: ip(1)}).resolve()
	h.b.snapHold.Store(&v)
	setFull(h.testChain, "c", 0)
	setFull(h.testChain, "a", 0)

	code, _, _ := forkCallWithHeaders(context.Background(), t, h.testChain, map[string]any{"snapshot_id": snapID})
	if code == 202 {
		t.Fatalf("expected fail-closed refusal when signed approved list is not loaded")
	}
	h.mu.Lock()
	chCount := len(h.challenges)
	h.mu.Unlock()
	if chCount != 0 {
		t.Fatalf("expected 0 reseal-challenge calls without approved list, got %d", chCount)
	}
	// Only the 1 initial upload token should exist; ZERO read tokens minted!
	h.api.mu.Lock()
	tokCount := len(h.api.tokens)
	h.api.mu.Unlock()
	if tokCount != 1 {
		t.Fatalf("expected 0 Hippius read tokens minted without approved list (total tokens=%d)", tokCount)
	}
}

func TestAttestedResealSource422FailFastTriesNextHotelNeverRestsSource(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	seedApprovedListForTest(t, time.Now().UTC().Add(time.Hour))
	h := newAttestedResealHarness(t, true, true)
	room := h.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := h.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "skip-bad"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	h.waitCatalogState(t, snapID, snapStateStored)

	// Make hotel b fail TEE verification with 422; hotel a remains valid.
	h.mu.Lock()
	h.resealSeq["b"] = []int{422}
	h.resealCodes["b"] = []string{"snapshot_reseal_unapproved_target"}
	h.mu.Unlock()

	v := (&snapshotHoldConfig{WaitSeconds: ip(1)}).resolve()
	h.b.snapHold.Store(&v)
	setFull(h.testChain, "c", 0)

	code, doc, _ := forkCallWithHeaders(context.Background(), t, h.testChain, map[string]any{"snapshot_id": snapID})
	if code != 202 || doc["hotel"] != "a" {
		t.Fatalf("expected broker to skip 422 hotel b and succeed on hotel a, got %d %v", code, doc)
	}
	// Source hotel c must NEVER be rested on 422.
	h.b.mu.Lock()
	srcHotel := h.b.hotelByID("c")
	srcOK := srcHotel.ok
	srcBackoff := srcHotel.backoffUntil
	srcReason := srcHotel.restReason
	h.b.mu.Unlock()
	if !srcOK || !srcBackoff.IsZero() || srcReason != "" {
		t.Fatalf("source hotel c must not be rested on 422 (ok=%v backoffUntil=%v restReason=%q)", srcOK, srcBackoff, srcReason)
	}
	// Only 1 read token minted (for hotel a, never for refused hotel b).
	h.api.mu.Lock()
	tokens := append([]*fakeHippiusToken(nil), h.api.tokens...)
	h.api.mu.Unlock()
	if len(tokens) != 2 {
		t.Fatalf("expected 1 upload + 1 read token (none for 422 hotel b), got %d", len(tokens))
	}
	if len(tokens[1].IPs) != 1 || tokens[1].IPs[0] != "203.0.113.20" {
		t.Fatalf("read token should target hotel a (203.0.113.20), got %+v", tokens[1].IPs)
	}
}

func TestAttestedResealSource409RetriesExactlyOnce(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	seedApprovedListForTest(t, time.Now().UTC().Add(time.Hour))
	h := newAttestedResealHarness(t, true, true)
	room := h.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := h.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "retry-409"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	h.waitCatalogState(t, snapID, snapStateStored)

	// First /reseal returns 409 snapshot_reseal_challenge_invalid; second returns 200.
	h.mu.Lock()
	h.resealSeq["b"] = []int{409}
	h.resealCodes["b"] = []string{"snapshot_reseal_challenge_invalid"}
	h.mu.Unlock()

	v := (&snapshotHoldConfig{WaitSeconds: ip(1)}).resolve()
	h.b.snapHold.Store(&v)
	setFull(h.testChain, "c", 0)
	setFull(h.testChain, "a", 0)

	code, doc, _ := forkCallWithHeaders(context.Background(), t, h.testChain, map[string]any{"snapshot_id": snapID})
	if code != 202 || doc["hotel"] != "b" {
		t.Fatalf("expected 1 retry on 409 to succeed on b, got %d %v", code, doc)
	}
	h.mu.Lock()
	chCount := len(h.challenges)
	rCount := len(h.attestedReseals)
	h.mu.Unlock()
	if chCount != 2 || rCount != 2 {
		t.Fatalf("expected exactly 2 challenges and 2 reseals (1 retry on 409), got ch=%d reseals=%d", chCount, rCount)
	}
}

func TestAttestedResealSourceDownFailsClosedNoHippiusToken(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	seedApprovedListForTest(t, time.Now().UTC().Add(time.Hour))
	h := newAttestedResealHarness(t, true, true)
	room := h.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := h.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "src-down"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	h.waitCatalogState(t, snapID, snapStateStored)

	v := (&snapshotHoldConfig{WaitSeconds: ip(1)}).resolve()
	h.b.snapHold.Store(&v)
	setHotel(h.testChain, "c", func(ho *hotel) { ho.ok = false })
	setFull(h.testChain, "a", 0)

	code, _, _ := forkCallWithHeaders(context.Background(), t, h.testChain, map[string]any{"snapshot_id": snapID})
	if code == 202 {
		t.Fatalf("expected fail-closed refusal when source hotel is down under attested_reseal_on")
	}
	h.api.mu.Lock()
	tokCount := len(h.api.tokens)
	h.api.mu.Unlock()
	if tokCount != 1 {
		t.Fatalf("expected 0 Hippius read tokens when source hotel is down (total tokens=%d)", tokCount)
	}
}

func TestAttestedResealSameHotelForkZeroOverhead(t *testing.T) {
	seedApprovedListForTest(t, time.Now().UTC().Add(time.Hour))
	h := newAttestedResealHarness(t, true, true)
	room := h.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := h.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "same-hotel"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	h.waitCatalogState(t, snapID, snapStateStored)

	code, doc, _ := forkCallWithHeaders(context.Background(), t, h.testChain, map[string]any{"snapshot_id": snapID})
	if code != 202 || doc["hotel"] != "c" {
		t.Fatalf("same-hotel fork failed: %d %v", code, doc)
	}
	h.mu.Lock()
	chCount, rCount := len(h.challenges), len(h.attestedReseals)
	h.mu.Unlock()
	h.snapStoreTest.mu.Lock()
	impCount := len(h.snapStoreTest.imports)
	h.snapStoreTest.mu.Unlock()
	h.hotels["c"].mu.Lock()
	attCalls := len(h.hotels["c"].attestIn)
	h.hotels["c"].mu.Unlock()
	if chCount != 0 || rCount != 0 || impCount != 0 || attCalls != 0 {
		t.Fatalf("same-hotel fork must make 0 attested-reseal calls, got ch=%d reseal=%d import=%d attest=%d", chCount, rCount, impCount, attCalls)
	}
}

func TestAttestedResealConcurrentForksSingleFlightRace(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	seedApprovedListForTest(t, time.Now().UTC().Add(time.Hour))
	h := newAttestedResealHarness(t, true, true)
	room := h.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := h.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "race-1"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	h.waitCatalogState(t, snapID, snapStateStored)

	v := (&snapshotHoldConfig{WaitSeconds: ip(1)}).resolve()
	h.b.snapHold.Store(&v)
	setFull(h.testChain, "c", 0)
	setFull(h.testChain, "a", 0)

	const n = 6
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, doc, _ := forkCallWithHeaders(context.Background(), t, h.testChain, map[string]any{"snapshot_id": snapID})
			if code != 202 || doc["hotel"] != "b" {
				errs <- context.DeadlineExceeded
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent attested fallback fork failed: %v", err)
	}
	h.mu.Lock()
	chCount, rCount := len(h.challenges), len(h.attestedReseals)
	h.mu.Unlock()
	h.snapStoreTest.mu.Lock()
	impCount := len(h.snapStoreTest.imports)
	h.snapStoreTest.mu.Unlock()
	if chCount != 1 || rCount != 1 || impCount != 1 {
		t.Fatalf("single-flight broken under concurrency: ch=%d reseals=%d imports=%d", chCount, rCount, impCount)
	}
}

func TestAttestedResealAdminSwitchPersistsDefaultOff(t *testing.T) {
	st := newSnapStoreTest(t, false, false, "g1")
	code, doc := st.call(t, "operator-key", "GET", "/v1/broker/storage/snapshots", nil)
	if code != 200 || doc["attested_reseal_on"] != false {
		t.Fatalf("expected attested_reseal_on default false, got %d %v", code, doc)
	}
	code, doc = st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots", map[string]any{
		"attested_reseal_on": true,
	})
	if code != 200 || doc["attested_reseal_on"] != true {
		t.Fatalf("expected attested_reseal_on toggle true, got %d %v", code, doc)
	}
	raw, err := os.ReadFile(filepath.Join(st.s.dir, snapStoreFile))
	if err != nil {
		t.Fatalf("read %s: %v", snapStoreFile, err)
	}
	parsed, err := parseSnapshotStoreDoc(raw)
	if err != nil || !parsed.AttestedResealOn {
		t.Fatalf("expected persisted attested_reseal_on=true, got %+v err=%v", parsed, err)
	}
	// Instant rollback: flip back to false.
	code, doc = st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots", map[string]any{
		"attested_reseal_on": false,
	})
	if code != 200 || doc["attested_reseal_on"] != false {
		t.Fatalf("expected instant rollback to false, got %d %v", code, doc)
	}
}
