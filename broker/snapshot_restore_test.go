package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func forkCallWithHeaders(ctx context.Context, t *testing.T, tc *testChain, body any) (int, map[string]any, http.Header) {
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", tc.srv.URL+"/v1/sandboxes", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer key1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("fork request: %v", err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	return resp.StatusCode, doc, resp.Header
}

func TestForkFallbackNoSharedCopyBehavesAsToday(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	// Copy-on-save OFF, restore_on ON: no shared copy exists in catalog.
	st := newSnapStoreTest(t, false, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "local-only"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)

	v := (&snapshotHoldConfig{WaitSeconds: ip(1)}).resolve()
	st.b.snapHold.Store(&v)
	setFull(st.testChain, "c", 0)

	t0 := time.Now()
	code, doc, hdr := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": snapID})
	if code != 503 || errCode(doc) != "snapshot_hotel_unavailable" || hdr.Get("Retry-After") != "30" {
		t.Fatalf("expected 503 snapshot_hotel_unavailable Retry-After=30, got %d %v ra=%q", code, doc, hdr.Get("Retry-After"))
	}
	if time.Since(t0) < 900*time.Millisecond {
		t.Fatalf("answered before hold elapsed: %v", time.Since(t0))
	}
	st.api.mu.Lock()
	calls := st.api.calls
	st.api.mu.Unlock()
	if calls != 0 {
		t.Fatalf("expected 0 Hippius calls without shared copy, got %d", calls)
	}
}

func TestForkFallbackOnFullHotelRestoresToAnotherAdmissibleHotel(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "shared-1"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	entry := st.waitCatalogState(t, snapID, snapStateStored)

	// Mark c full, hold = 1 s (test keeps hold short).
	v := (&snapshotHoldConfig{WaitSeconds: ip(1)}).resolve()
	st.b.snapHold.Store(&v)
	setFull(st.testChain, "c", 0)
	// Restrict fallback candidates to "b" by making "a" full too, so assertions are deterministic.
	setFull(st.testChain, "a", 0)

	code, doc, hdr := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": snapID})
	if code != 202 {
		t.Fatalf("fallback fork: %d %v", code, doc)
	}
	if doc["hotel"] != "b" {
		t.Fatalf("expected fallback onto hotel b, got %v", doc["hotel"])
	}
	if doc["snapshot_id"] != snapID {
		t.Fatalf("snapshot_id should remain %q, got %v", snapID, doc["snapshot_id"])
	}
	if doc["snapshot_restored"] != true || doc["placement_fallback"] != true {
		t.Fatalf("expected snapshot_restored & placement_fallback true: %v", doc)
	}
	if hdr.Get("X-Broker-Snapshot-Restored") != "true" || hdr.Get("X-Broker-Fallback") != "true" {
		t.Fatalf("missing fallback headers: %v", hdr)
	}

	// Verify source reseal + target import + read-only Hippius token minted and revoked.
	st.mu.Lock()
	reseals := len(st.reseals)
	imports := len(st.imports)
	st.mu.Unlock()
	if reseals != 1 || imports != 1 {
		t.Fatalf("expected 1 reseal and 1 import, got reseals=%d imports=%d", reseals, imports)
	}
	st.api.mu.Lock()
	if len(st.api.tokens) != 2 {
		st.api.mu.Unlock()
		t.Fatalf("expected 2 tokens (1 upload + 1 read), got %d", len(st.api.tokens))
	}
	readTok := st.api.tokens[1]
	st.api.mu.Unlock()
	if readTok.Prefix != entry.Prefix || readTok.Status != "revoked" || len(readTok.IPs) != 1 || readTok.IPs[0] != "203.0.113.21" {
		t.Fatalf("unexpected read token: %+v", readTok)
	}

	// Second fallback fork onto b reuses the cached import (no second reseal/import/token).
	code2, doc2, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": snapID})
	if code2 != 202 || doc2["hotel"] != "b" {
		t.Fatalf("second fallback fork: %d %v", code2, doc2)
	}
	st.mu.Lock()
	imports2 := len(st.imports)
	st.mu.Unlock()
	if imports2 != 1 {
		t.Fatalf("expected cached import reuse on b, got %d imports", imports2)
	}
}

func TestForkFallbackOnDrainingHotelSkipsHoldAndRestores(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "drain-1"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	st.waitCatalogState(t, snapID, snapStateStored)

	// Long hold (30 s), but c is draining -> must NOT wait 30 s, falls back right away.
	v := (&snapshotHoldConfig{WaitSeconds: ip(30)}).resolve()
	st.b.snapHold.Store(&v)
	st.b.mu.Lock()
	st.b.hotelByID("c").cfg.Drain = true
	st.b.mu.Unlock()

	t0 := time.Now()
	code, doc, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": snapID})
	if code != 202 || doc["hotel"] == "c" || time.Since(t0) > 2*time.Second {
		t.Fatalf("draining fallback fork: code=%d hotel=%v dur=%v", code, doc["hotel"], time.Since(t0))
	}
}

func TestForkFallbackRespectsOwnHostsOnlyAndImportFailure(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	st := newSnapStoreTest(t, true, true, "g1")
	// Mark hotel a as a miner hotel (own_hosts_only excludes it).
	setHotel(st.testChain, "a", func(h *hotel) {
		h.cfgMu.Lock()
		l := map[string]string{}
		for k, v := range h.cfg.Labels {
			l[k] = v
		}
		l["miner"] = "true"
		h.cfg.Labels = l
		h.cfgMu.Unlock()
	})
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "own-only"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	st.waitCatalogState(t, snapID, snapStateStored)

	v := (&snapshotHoldConfig{WaitSeconds: ip(0)}).resolve()
	st.b.snapHold.Store(&v)
	setFull(st.testChain, "c", 0)

	// If b cannot import (old image 404), fork with own_hosts_only must NOT land on miner hotel a,
	// and must return honest 503 snapshot_hotel_unavailable.
	st.mu.Lock()
	st.importStatus["b"] = 404
	st.mu.Unlock()
	code, doc, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{
		"snapshot_id":    snapID,
		"own_hosts_only": true,
	})
	if code != 503 || errCode(doc) != "snapshot_hotel_unavailable" {
		t.Fatalf("expected 503 snapshot_hotel_unavailable when only eligible target fails import, got %d %v", code, doc)
	}
	if after := createsOn(st.testChain); after["a"] != 0 {
		t.Fatalf("own_hosts_only fork touched miner hotel a: %v", after)
	}

	// Once b supports import, own_hosts_only fork lands on b (still never a).
	st.mu.Lock()
	delete(st.importStatus, "b")
	st.mu.Unlock()
	code, doc, _ = forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{
		"snapshot_id":    snapID,
		"own_hosts_only": true,
	})
	if code != 202 || doc["hotel"] != "b" {
		t.Fatalf("expected own_hosts_only fallback on b, got %d %v", code, doc)
	}
}

func TestForkSameHotelNormalPathLatencyBeforeAfter(t *testing.T) {
	const iters = 30
	measure := func(on, restoreOn bool) (med, p95 time.Duration, hipCalls int) {
		st := newSnapStoreTest(t, on, restoreOn, "g1")
		room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
		_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "fast-fork"})
		snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
		if on {
			st.waitCatalogState(t, snapID, snapStateStored)
		}
		// Give c plenty of free slots so normal same-hotel path runs every iteration.
		setFull(st.testChain, "c", iters+10)
		st.api.mu.Lock()
		beforeAPI := st.api.calls
		st.api.mu.Unlock()

		durs := make([]time.Duration, 0, iters)
		for i := 0; i < iters; i++ {
			t0 := time.Now()
			code, doc, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": snapID})
			d := time.Since(t0)
			if code != 202 || doc["hotel"] != "c" {
				t.Fatalf("same-hotel fork %d: code=%d hotel=%v", i, code, doc["hotel"])
			}
			if doc["snapshot_restored"] != nil {
				t.Fatalf("normal same-hotel fork set snapshot_restored: %v", doc)
			}
			durs = append(durs, d)
		}
		st.api.mu.Lock()
		deltaAPI := st.api.calls - beforeAPI
		st.api.mu.Unlock()
		return percentile(durs, 0.50), percentile(durs, 0.95), deltaAPI
	}

	bMed, bP95, bCalls := measure(false, false)
	aMed, aP95, aCalls := measure(true, true)
	t.Logf("SAME_HOTEL_FORK_LATENCY before(off): median=%v p95=%v hipCalls=%d | after(on+stored): median=%v p95=%v hipCalls=%d",
		bMed, bP95, bCalls, aMed, aP95, aCalls)
	if aCalls != 0 {
		t.Fatalf("same-hotel fork made %d Hippius calls (want 0)", aCalls)
	}
	// Allow modest jitter on virtualized Windows/WSL host, while catching any real regression.
	if aMed > bMed+10*time.Millisecond && aMed > 20*time.Millisecond {
		t.Fatalf("same-hotel fork median regressed: before=%v after=%v", bMed, aMed)
	}
	_ = fmt.Sprintf("ok")
}

func TestForkBareNameAndBareIDAfterCrossHotelRestore(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "reliquary-ckpt"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	entry := st.waitCatalogState(t, snapID, snapStateStored)

	v := (&snapshotHoldConfig{WaitSeconds: ip(0)}).resolve()
	st.b.snapHold.Store(&v)
	setFull(st.testChain, "c", 0)
	setFull(st.testChain, "a", 0)

	// 1. First bare-name fork falls back to b and imports snap onto b.
	code, doc, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": "reliquary-ckpt"})
	if code != 202 || doc["hotel"] != "b" {
		t.Fatalf("first bare-name fallback fork: %d %v", code, doc)
	}

	// Both c and b now hold the same hotelSnapID and name.
	// 2. Subsequent bare-name fork must NOT return 409 snapshot_ambiguous.
	code2, doc2, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": "reliquary-ckpt"})
	if code2 != 202 || doc2["hotel"] != "b" {
		t.Fatalf("second bare-name fork after restore: %d %v", code2, doc2)
	}

	// 3. Subsequent bare-id fork must NOT return 409 snapshot_ambiguous.
	code3, doc3, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": entry.HotelSnapID})
	if code3 != 202 || doc3["hotel"] != "b" {
		t.Fatalf("bare-id fork after restore: %d %v", code3, doc3)
	}

	// 4. When canonical source c has room again, bare-name fork lands on c.
	setFull(st.testChain, "c", 5)
	code4, doc4, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": "reliquary-ckpt"})
	if code4 != 202 || doc4["hotel"] != "c" {
		t.Fatalf("bare-name fork after c recovered: %d %v", code4, doc4)
	}

	// 5. Two genuinely distinct snapshots with the same bare name still return 409 snapshot_ambiguous.
	setFull(st.testChain, "a", 5)
	roomA := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}})
	_, _ = st.call(t, "key1", "POST", "/v1/sandboxes/"+roomA+"/snapshot", map[string]any{"name": "dup-name"})
	_, _ = st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "dup-name"})
	codeDup, docDup, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": "dup-name"})
	if codeDup != 409 || errCode(docDup) != "snapshot_ambiguous" {
		t.Fatalf("distinct same-name snapshots should remain 409 snapshot_ambiguous, got %d %v", codeDup, docDup)
	}
}

func TestSnapshotDeleteRemovesRestoredCopiesOnOtherHotels(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "delete-replica"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	entry := st.waitCatalogState(t, snapID, snapStateStored)

	v := (&snapshotHoldConfig{WaitSeconds: ip(0)}).resolve()
	st.b.snapHold.Store(&v)
	setFull(st.testChain, "c", 0)
	setFull(st.testChain, "a", 0)

	// Restore onto b via cross-hotel fallback.
	code, doc, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": "delete-replica"})
	if code != 202 || doc["hotel"] != "b" {
		t.Fatalf("fallback fork: %d %v", code, doc)
	}

	// Verify imported_hotels is persisted on the catalog entry and b holds the copy.
	st.s.mu.Lock()
	imp := append([]string(nil), st.s.st.snap.entries[snapID].ImportedHotels...)
	st.s.mu.Unlock()
	if len(imp) != 1 || imp[0] != "b" {
		t.Fatalf("expected imported_hotels=[b], got %v", imp)
	}
	st.hotels["b"].mu.Lock()
	_, onB := st.hotels["b"].snaps[entry.HotelSnapID]
	st.hotels["b"].mu.Unlock()
	if !onB {
		t.Fatalf("expected replica %s on hotel b before delete", entry.HotelSnapID)
	}

	// Customer deletes by bare name: both source c and restored replica b must be gone immediately.
	dCode, dDoc := st.call(t, "key1", "DELETE", "/v1/snapshots/delete-replica", nil)
	if dCode != 200 {
		t.Fatalf("delete snapshot: %d %v", dCode, dDoc)
	}
	st.hotels["b"].mu.Lock()
	_, stillOnB := st.hotels["b"].snaps[entry.HotelSnapID]
	st.hotels["b"].mu.Unlock()
	if stillOnB {
		t.Fatalf("restored replica %s left behind on hotel b after customer delete", entry.HotelSnapID)
	}
	st.hotels["c"].mu.Lock()
	_, stillOnC := st.hotels["c"].snaps[entry.HotelSnapID]
	st.hotels["c"].mu.Unlock()
	if stillOnC {
		t.Fatalf("source snapshot %s still on hotel c after delete", entry.HotelSnapID)
	}
	// Follow-up fork must return 404 snapshot_not_found.
	fCode, fDoc, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": "delete-replica"})
	if fCode != 404 || errCode(fDoc) != "snapshot_not_found" {
		t.Fatalf("fork after delete should be 404 snapshot_not_found, got %d %v", fCode, fDoc)
	}

	// Catalog entry and Hippius prefix tear down cleanly.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st.s.mu.Lock()
		_, exists := st.s.st.snap.entries[snapID]
		st.s.mu.Unlock()
		if !exists {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st.s.mu.Lock()
	_, exists := st.s.st.snap.entries[snapID]
	st.s.mu.Unlock()
	if exists {
		t.Fatalf("catalog entry %s still present after teardown", snapID)
	}
}

func TestSnapshotDeleteRetriesUnreachableReplicaHotelOnTeardown(t *testing.T) {
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })

	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "del-retry"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	entry := st.waitCatalogState(t, snapID, snapStateStored)

	v := (&snapshotHoldConfig{WaitSeconds: ip(0)}).resolve()
	st.b.snapHold.Store(&v)
	setFull(st.testChain, "c", 0)
	setFull(st.testChain, "a", 0)

	code, doc, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": snapID})
	if code != 202 || doc["hotel"] != "b" {
		t.Fatalf("fallback fork: %d %v", code, doc)
	}

	// Simulate b temporarily returning 503 on DELETE during customer delete.
	st.hotels["b"].mu.Lock()
	origRoute := st.hotels["b"].snapRoute
	blockDel := true
	st.hotels["b"].snapRoute = func(w http.ResponseWriter, r *http.Request, p string, req map[string]any) bool {
		if blockDel && r.Method == http.MethodDelete && p == "/v1/snapshots/"+entry.HotelSnapID {
			writeErr(w, 503, "busy", "temporarily unavailable")
			return true
		}
		return origRoute(w, r, p, req)
	}
	st.hotels["b"].mu.Unlock()

	dCode, _ := st.call(t, "key1", "DELETE", "/v1/snapshots/"+snapID, nil)
	if dCode != 200 {
		t.Fatalf("delete on c: %d", dCode)
	}

	// Wait for any in-flight wake teardown triggered by DELETE to settle, then verify
	// catalog entry stays in deleting with pending_hotel_deletes=[b] while b returns 503.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st.s.mu.Lock()
		inFl := st.s.st.snap.inFlight[snapID]
		st.s.mu.Unlock()
		if !inFl {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st.b.snapshotStoreTick(context.Background())
	st.s.mu.Lock()
	cur := st.s.st.snap.entries[snapID]
	var pend []string
	if cur != nil {
		pend = append([]string(nil), cur.PendingHotelDeletes...)
	}
	st.s.mu.Unlock()
	if cur == nil || len(pend) != 1 || pend[0] != "b" {
		t.Fatalf("expected pending_hotel_deletes=[b] while b fails DELETE, got cur=%+v pend=%v", cur, pend)
	}

	// Once b recovers, teardown tick deletes the replica on b and removes the catalog entry.
	st.hotels["b"].mu.Lock()
	blockDel = false
	st.hotels["b"].mu.Unlock()

	st.b.snapshotStoreTick(context.Background())
	st.hotels["b"].mu.Lock()
	_, stillOnB := st.hotels["b"].snaps[entry.HotelSnapID]
	st.hotels["b"].mu.Unlock()
	if stillOnB {
		t.Fatalf("replica %s still on b after teardown retry", entry.HotelSnapID)
	}
	st.s.mu.Lock()
	_, stillEntry := st.s.st.snap.entries[snapID]
	st.s.mu.Unlock()
	if stillEntry {
		t.Fatalf("catalog entry %s not removed after replica delete succeeded", snapID)
	}
}

func TestForkAfterSourceHotelRestartRestoresBackOntoSameHotel(t *testing.T) {
	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "survive-reboot"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	entry := st.waitCatalogState(t, snapID, snapStateStored)

	// Simulate hotel c restarting: local snapshot list is now empty, while c is UP and empty.
	// Also mark a and b full so c is the ONLY hotel able to take the fork (single-hotel / dedicated case).
	st.hotels["c"].mu.Lock()
	delete(st.hotels["c"].snaps, entry.HotelSnapID)
	st.hotels["c"].mu.Unlock()
	setFull(st.testChain, "a", 0)
	setFull(st.testChain, "b", 0)

	code, doc, hdr := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": snapID})
	if code != 202 {
		t.Fatalf("fork after source hotel restart: %d %v", code, doc)
	}
	if doc["hotel"] != "c" {
		t.Fatalf("expected restore back onto restarted hotel c, got %v", doc["hotel"])
	}
	if doc["snapshot_id"] != snapID {
		t.Fatalf("expected snapshot_id %q, got %v", snapID, doc["snapshot_id"])
	}
	if doc["snapshot_restored"] != true || hdr.Get("X-Broker-Snapshot-Restored") != "true" {
		t.Fatalf("expected snapshot_restored true after restart restore: doc=%v hdr=%v", doc, hdr)
	}
	// Same-hotel restore uses stored K1 key_wraps directly without calling cross-hotel /reseal.
	st.mu.Lock()
	reseals := len(st.reseals)
	imports := len(st.imports)
	st.mu.Unlock()
	if reseals != 0 || imports != 1 {
		t.Fatalf("expected 0 reseals and 1 import onto restarted source hotel, got reseals=%d imports=%d", reseals, imports)
	}

	// Second fork after c has the imported copy hits the local fast path (no second import).
	code2, doc2, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": snapID})
	if code2 != 202 || doc2["hotel"] != "c" {
		t.Fatalf("second fork on c after restore: %d %v", code2, doc2)
	}
	st.mu.Lock()
	imports2 := len(st.imports)
	st.mu.Unlock()
	if imports2 != 1 {
		t.Fatalf("expected second fork to hit local fast path (1 total import), got %d", imports2)
	}
}

func TestForkAfterSourceHotelRestartBareNameAndAttestedResealOn(t *testing.T) {
	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "bare-reboot"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	entry := st.waitCatalogState(t, snapID, snapStateStored)

	// Enable attested_reseal_on AND wipe c's local snapshots (hotel restart).
	// Same-hotel restore must still unwrap K1 via entry.KeyWraps instead of calling
	// /reseal-challenge on the restarted hotel (which no longer has the snapshot locally).
	st.s.mu.Lock()
	st.s.st.snap.attestedResealOn = true
	st.s.mu.Unlock()
	st.hotels["c"].mu.Lock()
	delete(st.hotels["c"].snaps, entry.HotelSnapID)
	st.hotels["c"].mu.Unlock()
	setFull(st.testChain, "a", 0)
	setFull(st.testChain, "b", 0)

	// Fork using bare snapshot name (without "c." prefix).
	code, doc, _ := forkCallWithHeaders(context.Background(), t, st.testChain, map[string]any{"snapshot_id": "bare-reboot"})
	if code != 202 || doc["hotel"] != "c" || doc["snapshot_restored"] != true {
		t.Fatalf("bare-name fork after restart with attested_reseal_on: %d %v", code, doc)
	}
	st.mu.Lock()
	reseals := len(st.reseals)
	imports := len(st.imports)
	st.mu.Unlock()
	if reseals != 0 || imports != 1 {
		t.Fatalf("expected 0 reseals and 1 import, got reseals=%d imports=%d", reseals, imports)
	}
}

func TestDeleteAfterSourceHotelRestartCleansUpHippiusCopy(t *testing.T) {
	st := newSnapStoreTest(t, true, true, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "del-reboot"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	entry := st.waitCatalogState(t, snapID, snapStateStored)

	// Simulate hotel c restarting (local snapshot missing, Hippius copy still stored).
	st.hotels["c"].mu.Lock()
	delete(st.hotels["c"].snaps, entry.HotelSnapID)
	st.hotels["c"].mu.Unlock()

	dCode, dDoc := st.call(t, "key1", "DELETE", "/v1/snapshots/"+snapID, nil)
	if dCode != 200 || dDoc["deleted"] != true {
		t.Fatalf("delete after restart: %d %v", dCode, dDoc)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st.b.snapshotStoreTick(context.Background())
		st.s.mu.Lock()
		_, exists := st.s.st.snap.entries[snapID]
		st.s.mu.Unlock()
		if !exists {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("catalog entry %s not cleaned up after delete on restarted hotel", snapID)
}
