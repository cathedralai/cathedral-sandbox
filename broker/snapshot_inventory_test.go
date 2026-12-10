package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func toStringSlice(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestSnapshotListIncludesAnsweredHotelsAndEpochs(t *testing.T) {
	tc := newChain(t)
	id := snapshotOnB(t, tc, "keep")

	// Seed per-hotel restart epochs (apiStartedAt + bindingSHA) and fail hotel a's snapshot list.
	tc.b.mu.Lock()
	hb := tc.b.hotelByID("b")
	hb.apiStartedAt = "2026-12-09T04:00:00+00:00"
	hb.adm.bindingSHA = strings.Repeat("b", 64)
	hc := tc.b.hotelByID("c")
	hc.apiStartedAt = "2026-12-09T04:05:00+00:00"
	hc.adm.bindingSHA = strings.Repeat("c", 64)
	tc.b.mu.Unlock()

	tc.hotels["a"].mu.Lock()
	tc.hotels["a"].snapListFail = true
	tc.hotels["a"].mu.Unlock()

	status, doc := tc.call(t, "key1", "GET", "/v1/snapshots", nil)
	if status != 200 {
		t.Fatalf("GET /v1/snapshots: %d %v", status, doc)
	}
	answered := toStringSlice(doc["answered_hotels"])
	if !slices.Equal(answered, []string{"b", "c"}) {
		t.Fatalf("answered_hotels = %v, want [b c]", answered)
	}
	errs, _ := doc["hotel_errors"].(map[string]any)
	if errs["a"] != "unavailable" || errs["b"] != nil || errs["c"] != nil {
		t.Fatalf("hotel_errors = %v", errs)
	}
	epochs, _ := doc["hotel_epochs"].(map[string]any)
	if epochs["a"] != nil {
		t.Fatalf("failed hotel a should not appear in hotel_epochs: %v", epochs)
	}
	epB, _ := epochs["b"].(map[string]any)
	if epB["api_started_at"] != "2026-12-09T04:00:00+00:00" || epB["binding_sha256"] != strings.Repeat("b", 64) {
		t.Fatalf("hotel b epoch = %v", epB)
	}
	epC, _ := epochs["c"].(map[string]any)
	if epC["api_started_at"] != "2026-12-09T04:05:00+00:00" || epC["binding_sha256"] != strings.Repeat("c", 64) {
		t.Fatalf("hotel c epoch = %v", epC)
	}
	snaps, _ := doc["snapshots"].([]any)
	if len(snaps) != 1 || snaps[0].(map[string]any)["snapshot_id"] != id {
		t.Fatalf("snapshots = %v", snaps)
	}
	restorable := toStringSlice(doc["restorable_snapshot_ids"])
	if len(restorable) != 0 {
		t.Fatalf("expected empty restorable_snapshot_ids when store off, got %v", restorable)
	}
	if doc["restorable_known"] != true {
		t.Fatalf("restore off: an empty restorable list is known, got restorable_known=%v", doc["restorable_known"])
	}

	// GET /v1/broker/hotels also exposes api_started_at and binding_sha256 for guest fallback.
	status, hdoc := tc.call(t, "key1", "GET", "/v1/broker/hotels", nil)
	if status != 200 {
		t.Fatalf("GET /v1/broker/hotels: %d %v", status, hdoc)
	}
	var seenB bool
	for _, raw := range hdoc["hotels"].([]any) {
		row := raw.(map[string]any)
		if row["id"] == "b" {
			seenB = true
			if row["api_started_at"] != "2026-12-09T04:00:00+00:00" || row["binding_sha256"] != strings.Repeat("b", 64) {
				t.Fatalf("handleHotels row b = %v", row)
			}
		}
	}
	if !seenB {
		t.Fatalf("hotel b missing from /v1/broker/hotels")
	}
}

func TestSnapshotListIncludesRestorableSnapshotIDs(t *testing.T) {
	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "shared-inv"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	st.waitCatalogState(t, snapID, snapStateStored)

	// Simulate source hotel losing its local snapshot copy (e.g. reboot):
	// restorable_snapshot_ids still reports the Hippius-backed snapshot for g1, not g2.
	st.hotels["c"].mu.Lock()
	st.hotels["c"].snaps = map[string]map[string]any{}
	st.hotels["c"].mu.Unlock()

	status, doc := st.call(t, "key1", "GET", "/v1/snapshots", nil)
	if status != 200 {
		t.Fatalf("GET /v1/snapshots g1: %d %v", status, doc)
	}
	if len(doc["snapshots"].([]any)) != 0 {
		t.Fatalf("expected 0 local snapshots after wipe, got %v", doc["snapshots"])
	}
	restorable := toStringSlice(doc["restorable_snapshot_ids"])
	if !slices.Equal(restorable, []string{snapID}) {
		t.Fatalf("restorable_snapshot_ids for g1 = %v, want [%s]", restorable, snapID)
	}

	// Another guest (g2) must never see g1's restorable snapshot.
	status, doc2 := st.call(t, "key2", "GET", "/v1/snapshots", nil)
	if status != 200 {
		t.Fatalf("GET /v1/snapshots g2: %d %v", status, doc2)
	}
	if rest2 := toStringSlice(doc2["restorable_snapshot_ids"]); len(rest2) != 0 {
		t.Fatalf("restorable_snapshot_ids for g2 = %v, want empty", rest2)
	}
	if doc["restorable_known"] != true || doc2["restorable_known"] != true {
		t.Fatalf("healthy store: restorable_known g1=%v g2=%v, want true", doc["restorable_known"], doc2["restorable_known"])
	}

	// Storage turns unhealthy (signer late): the list is empty but NOT known, so the
	// API's reconciler (polaris#2579) must not read it as "no Hippius copy".
	st.s.mu.Lock()
	st.s.st.signerOK = false
	st.s.mu.Unlock()
	status, doc3 := st.call(t, "key1", "GET", "/v1/snapshots", nil)
	if status != 200 {
		t.Fatalf("GET /v1/snapshots g1 unhealthy: %d %v", status, doc3)
	}
	if rest3 := toStringSlice(doc3["restorable_snapshot_ids"]); len(rest3) != 0 || doc3["restorable_known"] != false {
		t.Fatalf("unhealthy store: restorable=%v known=%v, want [] false", rest3, doc3["restorable_known"])
	}

	// A catalog that cannot be read is fenced (restore flag left false): its contents are
	// unknown, so the list must not read as known-empty either.
	st.s.mu.Lock()
	st.s.st.signerOK = true
	st.s.st.snap.err = errors.New("snapshot-store.json: not a version 1 snapshot-store document")
	st.s.st.snapRestoreOn.Store(false)
	st.s.mu.Unlock()
	_, doc4 := st.call(t, "key1", "GET", "/v1/snapshots", nil)
	if rest4 := toStringSlice(doc4["restorable_snapshot_ids"]); len(rest4) != 0 || doc4["restorable_known"] != false {
		t.Fatalf("fenced catalog: restorable=%v known=%v, want [] false", rest4, doc4["restorable_known"])
	}

	// Balance under floor (storageHealthLocked false) -> restorable_known=false.
	st.s.mu.Lock()
	st.s.st.snap.err = nil
	st.s.st.snapRestoreOn.Store(true)
	st.s.st.balanceOK = false
	st.s.mu.Unlock()
	_, doc5 := st.call(t, "key1", "GET", "/v1/snapshots", nil)
	if rest5 := toStringSlice(doc5["restorable_snapshot_ids"]); len(rest5) != 0 || doc5["restorable_known"] != false {
		t.Fatalf("balance unhealthy: restorable=%v known=%v, want [] false", rest5, doc5["restorable_known"])
	}

	// Storage not live (client nil) -> restorable_known=false.
	st.s.mu.Lock()
	st.s.st.balanceOK = true
	savedClient := st.s.st.client
	st.s.st.client = nil
	st.s.mu.Unlock()
	_, doc6 := st.call(t, "key1", "GET", "/v1/snapshots", nil)
	if rest6 := toStringSlice(doc6["restorable_snapshot_ids"]); len(rest6) != 0 || doc6["restorable_known"] != false {
		t.Fatalf("storage not live: restorable=%v known=%v, want [] false", rest6, doc6["restorable_known"])
	}

	// Fenced VM storage (st.err != nil) -> restorable_known=false even with restore off.
	st.s.mu.Lock()
	st.s.st.client = savedClient
	st.s.st.err = errors.New("storage.json corrupt")
	st.s.st.snapRestoreOn.Store(false)
	st.s.mu.Unlock()
	_, doc7 := st.call(t, "key1", "GET", "/v1/snapshots", nil)
	if rest7 := toStringSlice(doc7["restorable_snapshot_ids"]); len(rest7) != 0 || doc7["restorable_known"] != false {
		t.Fatalf("fenced VM storage: restorable=%v known=%v, want [] false", rest7, doc7["restorable_known"])
	}

	// Snapshot catalog not loaded (ss == nil) -> restorable_known=false.
	st.s.mu.Lock()
	st.s.st.err = nil
	savedSnap := st.s.st.snap
	st.s.st.snap = nil
	st.s.mu.Unlock()
	_, doc8 := st.call(t, "key1", "GET", "/v1/snapshots", nil)
	if rest8 := toStringSlice(doc8["restorable_snapshot_ids"]); len(rest8) != 0 || doc8["restorable_known"] != false {
		t.Fatalf("catalog nil: restorable=%v known=%v, want [] false", rest8, doc8["restorable_known"])
	}

	// Restore intentionally off (healthy catalog, no errors) -> restorable_known=true, empty list.
	st.s.mu.Lock()
	st.s.st.snap = savedSnap
	st.s.st.snap.restoreOn = false
	st.s.st.snapRestoreOn.Store(false)
	st.s.mu.Unlock()
	_, doc9 := st.call(t, "key1", "GET", "/v1/snapshots", nil)
	if rest9 := toStringSlice(doc9["restorable_snapshot_ids"]); len(rest9) != 0 || doc9["restorable_known"] != true {
		t.Fatalf("restore intentionally off: restorable=%v known=%v, want [] true", rest9, doc9["restorable_known"])
	}
}
