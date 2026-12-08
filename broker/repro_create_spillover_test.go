package main

// Reproduction of the 3-attempt create ceiling in createOne: with 5 admissible
// hotels where the first 4 fail and the 5th is healthy, the 3-attempt cap stops
// before reaching hotel 5. Uses only helpers present at e592880, so the same
// file runs on origin/main (positive control: fails) and on the fix (passes).

import (
	"net/http/httptest"
	"testing"
)

func TestReproCreateOneReachesFifthAdmissibleHotel(t *testing.T) {
	tc := newChain(t)
	addFake := func(id string, failStatus int) *fakeHotel {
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
	tc.hotels["a"].createFail = 507
	tc.hotels["b"].createFail = 503
	tc.hotels["c"].createFail = 500
	addFake("d", 502)
	addFake("e", 0)

	// Prefer a..d and allow e so all four failing hotels are tried before e.
	tc.b.mu.Lock()
	tc.b.guests["g1"].limits.Policy = &guestPolicy{
		Prefer: []selector{{Hotel: "a"}, {Hotel: "b"}, {Hotel: "c"}, {Hotel: "d"}},
		Allow:  []selector{{Hotel: "e"}},
	}
	tc.b.mu.Unlock()

	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 202 || doc["hotel"] != "e" {
		t.Fatalf("create with 4 failing hotels and 1 healthy hotel: got %d %v, want 202 on e", status, doc)
	}
	on := createsOn(tc)
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		if on[id] != 1 {
			t.Fatalf("hotel %s create attempts = %d, want 1 (all=%v)", id, on[id], on)
		}
	}
}
