package main

import (
	"strings"
	"testing"
)

// Yield rules (yield.go): labeled creates (our CI) yield disk and rooms to
// the guest's other creates.

var ciLabels = map[string]any{"labels": map[string]any{"purpose": "ci", "repo": "x"}}

func setYield(tc *testChain, rules ...yieldRule) {
	tc.b.mu.Lock()
	tc.b.guests["g1"].limits.Yield = rules
	tc.b.mu.Unlock()
}

func TestYieldDiskLineKeepsCIOffAFillingHotelCustomersStillPlace(t *testing.T) {
	tc := newChain(t)
	setAdmitByUse(tc, "a", 86, pctp(75)) // over CI's line, under the hotel's
	setAdmitByUse(tc, "b", 86, pctp(90)) // over both
	setAdmitByUse(tc, "c", 86, pctp(90))
	setYield(tc, yieldRule{Labels: map[string]string{"purpose": "ci"}, DiskUsedPct: pctp(70)})

	// CI: no hotel is under 70%, so it is sold out of disk.
	wantDiskRefused(t, tc, diskBody(50, ciLabels))
	// A customer create (no CI label) still finds a's disk.
	if id := tc.room(t, "key1", diskBody(50, nil)); !strings.HasPrefix(id, "a.") {
		t.Fatalf("customer room %q, want one on a", id)
	}
	// Another label value is not CI.
	if id := tc.room(t, "key1", diskBody(50, map[string]any{"labels": map[string]any{"purpose": "desktop"}})); !strings.HasPrefix(id, "a.") {
		t.Fatalf("purpose=desktop room %q, want one on a", id)
	}
	// Once a hotel drops under CI's line, CI goes there.
	setHotel(tc, "c", func(h *hotel) { h.roomDataPct = pctp(60) })
	if id := tc.room(t, "key1", diskBody(50, ciLabels)); !strings.HasPrefix(id, "c.") {
		t.Fatalf("CI room %q, want one on c (the only hotel under 70%%)", id)
	}
}

func TestYieldDiskLineNeedsAReading(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setAdmitByUse(tc, id, 86, nil)
	}
	setYield(tc, yieldRule{Labels: map[string]string{"purpose": "ci"}, DiskUsedPct: pctp(70)})
	// The hotel takes base rooms without a reading; CI's line is unknown, so CI waits.
	wantDiskRefused(t, tc, diskBody(10, ciLabels))
	tc.room(t, "key1", diskBody(10, nil))
}

func TestYieldMinFreeRoomsLeavesRoomsForCustomers(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setHotel(tc, id, func(h *hotel) { h.slots = 0 })
	}
	setHotel(tc, "a", func(h *hotel) { h.slots = 3 })
	setYield(tc, yieldRule{Labels: map[string]string{"purpose": "ci"}, MinFreeRooms: 2})
	onA := map[string]any{"labels": map[string]any{"purpose": "ci"}}
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "labels": onA["labels"]}) // 3 free, keeps 2
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "labels": onA["labels"]})
	if status != 429 || errCode(doc) != "no_free_rooms" {
		t.Fatalf("second CI room with 2 free and min_free_rooms 2: %d %v, want 429 no_free_rooms", status, doc)
	}
	// Customers take the two kept rooms.
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
}

func TestYieldHotelsPinCIToItsHotels(t *testing.T) {
	tc := newChain(t)
	setYield(tc, yieldRule{Labels: map[string]string{"purpose": "ci"}, Hotels: []string{"b"}})
	for i := 0; i < 5; i++ {
		if id := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "labels": ciLabels["labels"]}); !strings.HasPrefix(id, "b.") {
			t.Fatalf("CI room %q, want b only", id)
		}
	}
}

func TestYieldCompatCreateYieldsToo(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setAdmitByUse(tc, id, 86, pctp(80))
	}
	setYield(tc, yieldRule{Labels: map[string]string{"purpose": "ci"}, DiskUsedPct: pctp(70)})
	status, hdr, doc := diskCall(t, tc, "key1", "POST", "/v1/sandboxes",
		diskBody(50, map[string]any{"lifetime_seconds": 600, "labels": map[string]any{"purpose": "ci"}}), "cathedral-harbor/0.1.5")
	if detail, _ := doc["detail"].(map[string]any); status != 429 || detail["error"] != "disk_sold_out" || hdr.Get("Retry-After") != "60" {
		t.Fatalf("compat CI create over its line: %d %q %v, want 429 disk_sold_out", status, hdr.Get("Retry-After"), doc)
	}
	// The same compat create without the CI label is placed.
	status, _, doc = diskCall(t, tc, "key1", "POST", "/v1/sandboxes", diskBody(50, map[string]any{"lifetime_seconds": 600}), "cathedral-harbor/0.1.5")
	if status >= 300 {
		t.Fatalf("compat customer create: %d %v", status, doc)
	}
}

func TestYieldConfigChecked(t *testing.T) {
	for _, bad := range [][]yieldRule{
		{{DiskUsedPct: pctp(70)}},
		{{Labels: map[string]string{"purpose": "ci"}}},
		{{Labels: map[string]string{"purpose": "ci"}, DiskUsedPct: pctp(0)}},
		{{Labels: map[string]string{"purpose": "ci"}, DiskUsedPct: pctp(100)}},
		{{Labels: map[string]string{"purpose": "ci"}, MinFreeRooms: -1}},
		{{Labels: map[string]string{"": "ci"}, MinFreeRooms: 1}},
	} {
		if validateYield(bad) == nil {
			t.Fatalf("validateYield(%+v) passed, want an error", bad)
		}
	}
	if err := validateYield([]yieldRule{{Labels: map[string]string{"purpose": "ci"}, DiskUsedPct: pctp(70), MinFreeRooms: 4}}); err != nil {
		t.Fatal(err)
	}
}

func TestReloadAppliesYieldWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	rg := newReloadRig(t, c)
	c.Guests[0].Yield = []yieldRule{{Labels: map[string]string{"purpose": "ci"}, DiskUsedPct: pctp(70)}}
	code, doc := rg.reload(c, "operator-key")
	if code != 200 {
		t.Fatalf("reload: %d %v", code, doc)
	}
	if ch, _ := doc["guest_limits_changed"].([]any); len(ch) != 1 || ch[0] != "g1" {
		t.Fatalf("guest_limits_changed %v, want [g1]", doc["guest_limits_changed"])
	}
	rg.b.mu.Lock()
	got := rg.b.guests["g1"].limits.Yield
	rg.b.mu.Unlock()
	if len(got) != 1 || *got[0].DiskUsedPct != 70 {
		t.Fatalf("yield after reload %+v", got)
	}
	rg.b.mu.Lock()
	view := rg.b.guestView(rg.b.guests["g1"])
	rg.b.mu.Unlock()
	if y, ok := view["yield"].([]yieldRule); !ok || len(y) != 1 {
		t.Fatalf("operator guest view yield %v, want the rule", view["yield"])
	}
	// A bad rule refuses the whole reload, as a start would.
	c.Guests[0].Yield = []yieldRule{{Labels: map[string]string{"purpose": "ci"}}}
	if code, doc := rg.reload(c, "operator-key"); code == 200 {
		t.Fatalf("reload of a rule with no limit: 200 %v, want a refusal", doc)
	}
}
