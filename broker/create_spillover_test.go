package main

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

func addSpilloverHotel(t *testing.T, tc *testChain, id string, failStatus int) *fakeHotel {
	t.Helper()
	f := &fakeHotel{t: t, snaps: map[string]map[string]any{}, createFail: failStatus}
	hs := httptest.NewServer(f)
	t.Cleanup(hs.Close)
	h := newHotel(hotelConfig{
		ID: id, Name: id, API: hs.URL, Health: hs.URL,
		Concurrency: 4, Sealed: true, SealedAdmission: sealedAdmissionOff,
	}, "hotel-key")
	h.ok, h.slots = true, 100
	if err := tc.b.addHotel(h); err != nil {
		t.Fatal(err)
	}
	tc.hotels[id] = f
	return f
}

func TestCreateOneTriesAllAdmissibleHotelsOnce(t *testing.T) {
	tc := newChain(t)
	tc.hotels["a"].createFail = 507
	tc.hotels["b"].createFail = 503
	tc.hotels["c"].createFail = 429
	addSpilloverHotel(t, tc, "d", 502)
	addSpilloverHotel(t, tc, "e", 500)
	addSpilloverHotel(t, tc, "f", 0)

	tc.b.mu.Lock()
	tc.b.guests["g1"].limits.Policy = &guestPolicy{
		Prefer: []selector{{Hotel: "a"}, {Hotel: "b"}, {Hotel: "c"}, {Hotel: "d"}, {Hotel: "e"}},
		Allow:  []selector{{Hotel: "f"}},
	}
	tc.b.mu.Unlock()

	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 202 || doc["hotel"] != "f" {
		t.Fatalf("6-hotel spillover: got %d %v, want 202 on f", status, doc)
	}
	on := createsOn(tc)
	for _, id := range []string{"a", "b", "c", "d", "e", "f"} {
		if on[id] != 1 {
			t.Fatalf("hotel %s attempts = %d, want 1 (all=%v)", id, on[id], on)
		}
	}
	// Every failed hotel must be resting so concurrent creates skip it.
	now := time.Now()
	tc.b.mu.Lock()
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		if !now.Before(tc.b.hotelByID(id).backoffUntil) {
			tc.b.mu.Unlock()
			t.Fatalf("failed hotel %s was not rested", id)
		}
	}
	tc.b.mu.Unlock()
}

func TestCreateOneRespectsDeadlineAcrossManyHotels(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		tc.hotels[id].createFail = 503
		tc.hotels[id].createDelay = 450 * time.Millisecond
	}
	d := addSpilloverHotel(t, tc, "d", 503)
	d.createDelay = 450 * time.Millisecond
	e := addSpilloverHotel(t, tc, "e", 0)
	e.createDelay = 450 * time.Millisecond

	tc.b.mu.Lock()
	tc.b.guests["g1"].limits.Policy = &guestPolicy{
		Prefer: []selector{{Hotel: "a"}, {Hotel: "b"}, {Hotel: "c"}, {Hotel: "d"}},
		Allow:  []selector{{Hotel: "e"}},
	}
	tc.b.mu.Unlock()

	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{
		"image":                  "alpine:3.20",
		"create_timeout_seconds": 1,
	})
	if status != 503 || errCode(doc) != "create_timeout" {
		t.Fatalf("deadline across slow failing hotels: got %d %v, want 503 create_timeout", status, doc)
	}
	on := createsOn(tc)
	if on["e"] != 0 {
		t.Fatalf("deadline passed yet hotel e was attempted: %v", on)
	}
}

func TestCreateOneStopsWhenClientGone(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		tc.hotels[id].createFail = 503
		tc.hotels[id].createDelay = 150 * time.Millisecond
	}
	addSpilloverHotel(t, tc, "d", 0)

	tc.b.mu.Lock()
	tc.b.guests["g1"].limits.Policy = &guestPolicy{
		Prefer: []selector{{Hotel: "a"}, {Hotel: "b"}, {Hotel: "c"}},
		Allow:  []selector{{Hotel: "d"}},
	}
	tc.b.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	_, _, _ = holdCall(ctx, t, tc, map[string]any{"image": "alpine:3.20"})
	// Wait briefly for the in-flight first attempt to finish and observe ctx.Err().
	time.Sleep(250 * time.Millisecond)
	on := createsOn(tc)
	total := on["a"] + on["b"] + on["c"] + on["d"]
	if total != 1 || on["d"] != 0 {
		t.Fatalf("client cancelled during attempt 1: creates=%v, want exactly 1 attempt and 0 on d", on)
	}
}

func TestCreateOneSnapshotPinStillSingleAttempt(t *testing.T) {
	tc := newChain(t)
	addSpilloverHotel(t, tc, "d", 0)
	room := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{})
	snapID := doc["result"].(map[string]any)["snapshot_id"].(string)

	tc.hotels["c"].mu.Lock()
	tc.hotels["c"].createFail = 503
	tc.hotels["c"].mu.Unlock()
	before := createsOn(tc)

	status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"snapshot_id": snapID})
	if status != 503 {
		t.Fatalf("pinned snapshot create on failing hotel c: got %d, want 503", status)
	}
	after := createsOn(tc)
	if after["c"]-before["c"] != 1 || after["a"] != before["a"] || after["b"] != before["b"] || after["d"] != before["d"] {
		t.Fatalf("snapshot fork spilled or retried: before=%v after=%v", before, after)
	}
}

func TestCreateOnePreferFallbackExhaustsAllPreferThenAllow(t *testing.T) {
	tc := newChain(t)
	tc.hotels["a"].createFail = 503
	tc.hotels["b"].createFail = 507
	tc.hotels["c"].createFail = 500
	addSpilloverHotel(t, tc, "d", 502)
	addSpilloverHotel(t, tc, "e", 0)

	tc.b.mu.Lock()
	tc.b.guests["g1"].limits.Policy = &guestPolicy{
		Allow: []selector{{Class: classSealed}},
	}
	tc.b.mu.Unlock()

	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{
		"image":     "alpine:3.20",
		"hotels":    []string{"a", "b", "c", "d"},
		"placement": "prefer",
	})
	if status != 202 || doc["hotel"] != "e" || doc["placement_fallback"] != true {
		t.Fatalf("prefer fallback across 4 failing hotels: got %d %v, want 202 fallback on e", status, doc)
	}
	on := createsOn(tc)
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		if on[id] != 1 {
			t.Fatalf("hotel %s attempts = %d, want 1 (all=%v)", id, on[id], on)
		}
	}
}

func TestNewUnreservedSealedHotelAutoJoinsCustomerPlacement(t *testing.T) {
	tc := newChain(t)
	tc.b.mu.Lock()
	tc.b.guests["g1"].limits.Policy = &guestPolicy{
		Allow: []selector{{Class: classSealed}},
	}
	tc.b.mu.Unlock()
	for _, id := range []string{"a", "b", "c"} {
		setHotel(tc, id, func(h *hotel) { h.slots = 0 })
	}

	// Add a reserved hotel for g2: must stay out of g1's placement.
	addSpilloverHotel(t, tc, "res-g2", 0)
	setHotel(tc, "res-g2", func(h *hotel) { h.cfg.ReservedFor = "g2" })

	// Add a new unreserved sealed hotel with no guest/config edit: g1 must land on it.
	addSpilloverHotel(t, tc, "pool-new", 0)

	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 202 || doc["hotel"] != "pool-new" {
		t.Fatalf("new unreserved sealed hotel auto-join: got %d %v, want 202 on pool-new", status, doc)
	}
}
