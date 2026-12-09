package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func putReadyRoomsSpillover(t *testing.T, pc *poolChain, perHotel map[string]int, spillover bool) {
	t.Helper()
	body := map[string]any{
		"per_hotel":            perHotel,
		"refill_per_second":    4,
		"refill_during_claims": 1,
		"reserve_share":        0.25,
	}
	if spillover {
		body["spillover_stopped_hotels"] = true
	}
	st, doc := pc.operator("PUT", "/v1/broker/ready-rooms", body)
	if st != 200 {
		t.Fatalf("PUT /v1/broker/ready-rooms: %d %v", st, doc)
	}
}

// Default OFF: a disk-stopped shared hotel's share is NOT refilled on other
// hotels, and ready-rooms.json stays byte-equal to main's format.
func TestPoolSpilloverDefaultOffNoBehaviorChange(t *testing.T) {
	pc := newPoolChain(t, []string{"a", "b"}, nil)
	pc.up("a")
	pc.up("b")
	pc.setDisk("a", 12)
	pc.setDisk("b", 85) // over default 80% pool stop line
	pc.target(2)
	pc.steps("a", 8)
	pc.steps("b", 4)
	if gotA, gotB := pc.counts("a").ready, pc.counts("b").ready; gotA != 2 || gotB != 0 {
		t.Fatalf("default off: ready a=%d b=%d, want a=2 b=0", gotA, gotB)
	}
	raw, err := os.ReadFile(filepath.Join(pc.stateDir, readyRoomsFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != readyRoomsFileOfMain {
		t.Fatalf("default off ready-rooms.json changed:\n%s", raw)
	}
	_, view := pc.operator("GET", "/v1/broker/ready-rooms", nil)
	settings, _ := view["settings"].(map[string]any)
	if _, present := settings["spillover_stopped_hotels"]; present {
		t.Fatalf("default off GET ready-rooms exposed spillover_stopped_hotels: %v", settings)
	}
}

// With spillover_stopped_hotels ON, a disk-stopped hotel and a drained/full
// hotel have their shares refilled on the healthy shared hotel.
func TestPoolSpilloverRefillsStoppedHotelShares(t *testing.T) {
	pc := newPoolChain(t, []string{"h2", "h3", "h4"}, nil)
	for _, id := range []string{"h2", "h3", "h4"} {
		pc.up(id)
	}
	pc.setDisk("h2", 84.4) // disk-stopped (>= 80%)
	pc.setDisk("h3", 12.4) // healthy shared hotel
	pc.setDisk("h4", 20.0)
	// Drain h4 so it takes no new rooms either.
	pc.b.mu.Lock()
	pc.b.hotelByID("h4").cfg.Drain = true
	pc.b.mu.Unlock()

	putReadyRoomsSpillover(t, pc, map[string]int{"node-22": 2}, true)
	for i := 0; i < 12; i++ {
		pc.steps("h2", 1)
		pc.steps("h4", 1)
		pc.steps("h3", 1)
	}
	// Fleet target across 3 shared hotels is 6 (2+2+2); h2 and h4 are stopped,
	// so h3 picks up all 6 (well inside its 20% slot bound of 20 on 100 slots).
	if a, b, c := pc.counts("h2").ready, pc.counts("h3").ready, pc.counts("h4").ready; a != 0 || b != 6 || c != 0 {
		t.Fatalf("spillover on: ready h2=%d h3=%d h4=%d, want 0, 6, 0", a, b, c)
	}

	// Turning spillover OFF immediately trims h3 back to its own per_hotel target (2).
	putReadyRoomsSpillover(t, pc, map[string]int{"node-22": 2}, false)
	pc.steps("h3", 4)
	if got := pc.counts("h3").ready; got != 2 {
		t.Fatalf("after spillover off: h3 ready=%d, want 2", got)
	}
}

// Reserved hotels (reserved_for) and Const-lent hotels (lent_from) NEVER donate
// stopped shares and NEVER receive spillover rooms.
func TestPoolSpilloverExcludesReservedAndLentHotels(t *testing.T) {
	pc := newPoolChain(t, []string{"shared-ok", "shared-stop", "const-reserved", "const-lent"}, func(c *config) {
		c.Hotels[2].ReservedFor = "g1"
	})
	for _, id := range []string{"shared-ok", "shared-stop", "const-reserved", "const-lent"} {
		pc.up(id)
	}
	// Mark const-lent as lent from Const (in production, set via PATCH {"lend": true}).
	pc.b.mu.Lock()
	hLent := pc.b.hotelByID("const-lent")
	hLent.cfgMu.Lock()
	hLent.cfg.LentFrom = "g1"
	hLent.cfg.LentReportID = "rep-const-1"
	hLent.cfgMu.Unlock()
	pc.b.mu.Unlock()
	pc.setDisk("shared-ok", 30)
	pc.setDisk("shared-stop", 85)    // stopped shared hotel -> donates 2
	pc.setDisk("const-reserved", 85) // reserved -> excluded from donating & receiving
	pc.setDisk("const-lent", 5)      // lowest disk (5%!), but lent from Const -> excluded from receiving!

	putReadyRoomsSpillover(t, pc, map[string]int{"node-22": 2}, true)
	for i := 0; i < 12; i++ {
		for _, id := range []string{"shared-ok", "shared-stop", "const-reserved", "const-lent"} {
			pc.steps(id, 1)
		}
	}
	// shared-ok gets its own 2 + shared-stop's 2 = 4 (NOT const-reserved's 2).
	// const-lent gets ONLY its own 2 (NEVER receives spillover despite having 5% disk).
	// const-reserved gets 0.
	gotOK := pc.counts("shared-ok").ready
	gotStop := pc.counts("shared-stop").ready
	gotRes := pc.counts("const-reserved").ready
	gotLent := pc.counts("const-lent").ready
	if gotOK != 4 || gotStop != 0 || gotRes != 0 || gotLent != 2 {
		t.Fatalf("ready shared-ok=%d shared-stop=%d const-reserved=%d const-lent=%d, want 4, 0, 0, 2",
			gotOK, gotStop, gotRes, gotLent)
	}

	// If const-lent is stopped too, it must NOT donate its share to shared-ok.
	pc.setDisk("const-lent", 85)
	pc.b.mu.Lock()
	for _, pr := range pc.b.pool.hotel("const-lent").rooms {
		pr.state, pr.why = poolStale, "test"
	}
	pc.b.mu.Unlock()
	pc.steps("const-lent", 4)
	pc.steps("shared-ok", 6)
	if got := pc.counts("shared-ok").ready; got != 4 {
		t.Fatalf("after const-lent stopped: shared-ok ready=%d, want 4 (const-lent must not donate)", got)
	}
}

// Spillover picks lowest room_data_used_pct first, obeys ready_rooms_cap as a
// hard ceiling, overflows remaining share to the next healthiest shared hotel,
// does not thrash when disk readings swap slightly, and trims cleanly once the
// stopped hotel recovers.
func TestPoolSpilloverLowestDiskCapAntiThrashAndRecovery(t *testing.T) {
	pc := newPoolChain(t, []string{"low", "high", "stopped"}, func(c *config) {
		c.Hotels[0].ReadyRoomsCap = map[string]int{"node-22": 3} // low caps at 3 (base 2 + 1 spillover)
		c.Hotels[2].PoolStopUsedPct = tierPct(80)
	})
	for _, id := range []string{"low", "high", "stopped"} {
		pc.up(id)
	}
	pc.setDisk("low", 15)
	pc.setDisk("high", 45)
	pc.setDisk("stopped", 85) // stopped -> donates 2

	putReadyRoomsSpillover(t, pc, map[string]int{"node-22": 2}, true)
	// First let both healthy hotels reach their own base (2 each), then step spillover.
	for i := 0; i < 10; i++ {
		pc.steps("low", 1)
		pc.steps("high", 1)
		pc.steps("stopped", 1)
	}
	// low has lowest disk (15%) so it takes spillover up to its ready_rooms_cap=3 (+1).
	// The remaining +1 overflows to high (total 3).
	if l, h, s := pc.counts("low").ready, pc.counts("high").ready, pc.counts("stopped").ready; l != 3 || h != 3 || s != 0 {
		t.Fatalf("after spillover: low=%d high=%d stopped=%d, want 3, 3, 0", l, h, s)
	}

	// Anti-thrash: raise low's disk slightly above high's (46% vs 45%).
	// Neither hotel should delete or recreate rooms while stopped is still stopped.
	deletesLowBefore := len(pc.hotels["low"].roomDeletes())
	createsHighBefore := len(pc.hotels["high"].creates())
	pc.setDisk("low", 46)
	for i := 0; i < 5; i++ {
		pc.steps("low", 1)
		pc.steps("high", 1)
	}
	if len(pc.hotels["low"].roomDeletes()) != deletesLowBefore || len(pc.hotels["high"].creates()) != createsHighBefore {
		t.Fatalf("thrashing detected on minor disk swap: low deletes %d->%d, high creates %d->%d",
			deletesLowBefore, len(pc.hotels["low"].roomDeletes()), createsHighBefore, len(pc.hotels["high"].creates()))
	}

	// Recovery: stopped hotel's disk drops under 75% (5 pts under 80%).
	// Stopped hotel refills its own 2 rooms, then low and high trim back to 2 each.
	pc.setDisk("stopped", 60)
	for i := 0; i < 10; i++ {
		pc.steps("stopped", 1)
		pc.steps("low", 1)
		pc.steps("high", 1)
	}
	if l, h, s := pc.counts("low").ready, pc.counts("high").ready, pc.counts("stopped").ready; l != 2 || h != 2 || s != 2 {
		t.Fatalf("after recovery: low=%d high=%d stopped=%d, want 2, 2, 2", l, h, s)
	}
}

// spillover_stopped_hotels persists in ready-rooms.json across broker restarts
// and appears in GET /v1/broker/ready-rooms when true.
func TestPoolSpilloverPersistsAcrossRestart(t *testing.T) {
	pc := newPoolChain(t, []string{"a"}, nil)
	pc.up("a")
	putReadyRoomsSpillover(t, pc, map[string]int{"node-22": 1}, true)
	raw, err := os.ReadFile(filepath.Join(pc.stateDir, readyRoomsFile))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["spillover_stopped_hotels"] != true {
		t.Fatalf("ready-rooms.json missing spillover_stopped_hotels=true: %s", raw)
	}
	pc.start()
	_, view := pc.operator("GET", "/v1/broker/ready-rooms", nil)
	settings, _ := view["settings"].(map[string]any)
	if settings["spillover_stopped_hotels"] != true {
		t.Fatalf("after restart GET ready-rooms settings=%v, want spillover_stopped_hotels=true", settings)
	}
}
