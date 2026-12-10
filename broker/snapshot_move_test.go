package main

import (
	"context"
	"testing"
	"time"
)

func TestSnapshotMoveOutAndBringBackDefaultOffAndDryRun(t *testing.T) {
	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "evac-1"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	st.waitCatalogState(t, snapID, snapStateStored)

	// Default OFF: both endpoints refuse with 403 snapshot_evacuate_disabled.
	code, doc := st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots/move-out", map[string]any{
		"from_hotel": "c",
		"to_hotel":   "b",
	})
	if code != 403 || errCode(doc) != "snapshot_evacuate_disabled" {
		t.Fatalf("expected 403 snapshot_evacuate_disabled on move-out, got %d %v", code, doc)
	}
	code, doc = st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots/bring-back", map[string]any{
		"from_hotel": "b",
		"to_hotel":   "c",
	})
	if code != 403 || errCode(doc) != "snapshot_evacuate_disabled" {
		t.Fatalf("expected 403 snapshot_evacuate_disabled on bring-back, got %d %v", code, doc)
	}

	// Non-operator key is refused with 401.
	code, _ = st.call(t, "key1", "POST", "/v1/broker/storage/snapshots/move-out", map[string]any{
		"from_hotel": "c",
		"to_hotel":   "b",
	})
	if code != 401 {
		t.Fatalf("expected 401 for non-operator, got %d", code)
	}

	// Enable evacuate_on via admin switch (no restart) and verify GET reflects it.
	code, swDoc := st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots", map[string]any{"evacuate_on": true})
	if code != 200 || swDoc["evacuate_on"] != true {
		t.Fatalf("enable evacuate_on: %d %v", code, swDoc)
	}

	// dry_run defaults to true when omitted: returns plan and imports nothing.
	code, planDoc := st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots/move-out", map[string]any{
		"from_hotel": "c",
		"to_hotel":   "b",
	})
	if code != 200 || planDoc["dry_run"] != true || int(planDoc["total"].(float64)) != 1 {
		t.Fatalf("move-out default dry_run: %d %v", code, planDoc)
	}
	st.mu.Lock()
	imports := len(st.imports)
	st.mu.Unlock()
	if imports != 0 {
		t.Fatalf("dry_run must not import any snapshot, got %d", imports)
	}
}

func TestSnapshotMoveOutRefusesUnreadySnapshot(t *testing.T) {
	// Offload OFF so live snapshot on c is NOT in Hippius catalog yet.
	st := newSnapStoreTest(t, false, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, _ = st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "local-only"})

	code, _ := st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots", map[string]any{"evacuate_on": true})
	if code != 200 {
		t.Fatalf("enable evacuate_on: %d", code)
	}

	code, doc := st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots/move-out", map[string]any{
		"from_hotel": "c",
		"to_hotel":   "b",
		"dry_run":    false,
	})
	if code != 409 || errCode(doc) != "snapshots_not_ready" {
		t.Fatalf("expected 409 snapshots_not_ready for unoffloaded snapshot, got %d %v", code, doc)
	}
}

func TestSnapshotWay1MoveOutRestartBringBackAndFork(t *testing.T) {
	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "way1-snap"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	entry := st.waitCatalogState(t, snapID, snapStateStored)

	code, _ := st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots", map[string]any{"evacuate_on": true})
	if code != 200 {
		t.Fatalf("enable evacuate_on: %d", code)
	}

	// Step 1: Move out from c -> holding hotel b before c restarts.
	code, moveDoc := st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots/move-out", map[string]any{
		"from_hotel": "c",
		"to_hotel":   "b",
		"dry_run":    false,
	})
	if code != 200 || int(moveDoc["moved_count"].(float64)) != 1 || int(moveDoc["failed_count"].(float64)) != 0 {
		t.Fatalf("move-out c -> b: %d %v", code, moveDoc)
	}

	// Verify holding hotel b holds the snapshot and catalog records b in ImportedHotels.
	st.hotels["b"].mu.Lock()
	_, onB := st.hotels["b"].snaps[entry.HotelSnapID]
	st.hotels["b"].mu.Unlock()
	if !onB {
		t.Fatalf("expected snapshot %s on holding hotel b after move-out", entry.HotelSnapID)
	}

	// Step 2: Simulate hotel c full restart (local snapshots wiped, fresh boot identity).
	st.hotels["c"].mu.Lock()
	delete(st.hotels["c"].snaps, entry.HotelSnapID)
	st.hotels["c"].mu.Unlock()
	st.b.mu.Lock()
	st.b.hotelByID("c").adm.reportID = "new-boot-report-after-restart"
	st.b.mu.Unlock()

	// Step 3: Bring back from holding hotel b -> restarted hotel c with cleanup_holding=true.
	code, backDoc := st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots/bring-back", map[string]any{
		"from_hotel":      "b",
		"to_hotel":        "c",
		"cleanup_holding": true,
		"dry_run":         false,
	})
	if code != 200 || int(backDoc["restored_count"].(float64)) != 1 || int(backDoc["cleaned_count"].(float64)) != 1 {
		t.Fatalf("bring-back b -> c: %d %v", code, backDoc)
	}

	// Verify reseal during bring-back went to holding hotel b (not restarted c),
	// c now holds the snapshot, and temporary holding copy on b was deleted.
	st.mu.Lock()
	if len(st.reseals) != 2 || st.reseals[0]["hotel"] != "c" || st.reseals[1]["hotel"] != "b" {
		st.mu.Unlock()
		t.Fatalf("expected reseals [c (move-out), b (bring-back)], got %+v", st.reseals)
	}
	st.mu.Unlock()
	st.hotels["c"].mu.Lock()
	_, backOnC := st.hotels["c"].snaps[entry.HotelSnapID]
	st.hotels["c"].mu.Unlock()
	st.hotels["b"].mu.Lock()
	_, stillOnB := st.hotels["b"].snaps[entry.HotelSnapID]
	st.hotels["b"].mu.Unlock()
	if !backOnC || stillOnB {
		t.Fatalf("expected snapshot back on c (%v) and cleaned from b (%v)", backOnC, stillOnB)
	}

	// Step 4: Customer forks snapshot on restarted hotel c -> local fast path 202!
	code, fDoc, hdr := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": snapID})
	if code != 202 || fDoc["hotel"] != "c" {
		t.Fatalf("fork on c after bring-back: %d %v", code, fDoc)
	}
	if hdr.Get("X-Broker-Snapshot-Restored") != "" {
		t.Fatalf("expected local fast path on c after bring-back, got restored header %q", hdr.Get("X-Broker-Snapshot-Restored"))
	}
}

func TestSnapshotWay1MoveOutAndBringBackWithAttestedResealOn(t *testing.T) {
	h := newAttestedResealHarness(t, true, true)
	seedApprovedListForTest(t, time.Now().Add(2*time.Hour))

	room := h.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := h.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "way1-attested"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	entry := h.waitCatalogState(t, snapID, snapStateStored)

	code, _ := h.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots", map[string]any{"evacuate_on": true})
	if code != 200 {
		t.Fatalf("enable evacuate_on: %d", code)
	}

	// Move out c -> b using Spec 068 3-step attested X25519 reseal.
	code, moveDoc := h.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots/move-out", map[string]any{
		"from_hotel": "c",
		"to_hotel":   "b",
		"dry_run":    false,
	})
	if code != 200 || int(moveDoc["moved_count"].(float64)) != 1 {
		t.Fatalf("attested move-out c -> b: %d %v", code, moveDoc)
	}

	// Restart c: wipe local snapshots and give c a fresh boot attestation.
	h.hotels["c"].mu.Lock()
	delete(h.hotels["c"].snaps, entry.HotelSnapID)
	h.hotels["c"].mu.Unlock()
	newAtt, newBsha, _ := makeSyntheticBootAttestation("c", "03030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303", "0000000000000001")
	h.b.mu.Lock()
	hc := h.b.hotelByID("c")
	hc.adm.rawAttestation = newAtt
	hc.adm.bindingSHA = newBsha
	hc.adm.reportID = "fresh-boot-c-2"
	h.b.mu.Unlock()

	// Bring back b -> c: holding hotel b runs attested reseal to c's NEW boot key!
	code, backDoc := h.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots/bring-back", map[string]any{
		"from_hotel":      "b",
		"to_hotel":        "c",
		"cleanup_holding": true,
		"dry_run":         false,
	})
	if code != 200 || int(backDoc["restored_count"].(float64)) != 1 || int(backDoc["cleaned_count"].(float64)) != 1 {
		t.Fatalf("attested bring-back b -> c: %d %v", code, backDoc)
	}

	// Verify 2 attested challenges: first on c (target b), second on holding hotel b (target c).
	h.mu.Lock()
	chLen := len(h.challenges)
	var firstSrc, firstDst, secondSrc, secondDst any
	if chLen == 2 {
		firstSrc, firstDst = h.challenges[0]["hotel"], h.challenges[0]["target_hotel"]
		secondSrc, secondDst = h.challenges[1]["hotel"], h.challenges[1]["target_hotel"]
	}
	h.mu.Unlock()
	if chLen != 2 || firstSrc != "c" || firstDst != "b" || secondSrc != "b" || secondDst != "c" {
		t.Fatalf("expected attested challenges [c->b, b->c], got len=%d [%v->%v, %v->%v]", chLen, firstSrc, firstDst, secondSrc, secondDst)
	}
}
