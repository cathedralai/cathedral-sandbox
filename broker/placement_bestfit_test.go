package main

import "testing"

// Best fit by real memory (placement_bestfit.go, AB#1185).

func shareMem(tc *testChain, n, memGiB int) map[string]int {
	out := map[string]int{}
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	for i := 0; i < n; i++ {
		if h := tc.b.pick(nil, placement{memGiB: memGiB}); h != nil {
			out[h.cfg.ID]++
		}
	}
	return out
}

func holdLimits(tc *testChain, id string, gib int) {
	setHotel(tc, id, func(h *hotel) { h.memPending = gib })
}

// Positive control: "spread" keeps the old pick, over every hotel that
// fits, whatever memory each has left.
func TestSpreadKeepsTheOldPick(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.PlacementMemStrategy = memStrategySpread
	for _, id := range []string{"a", "b", "c"} {
		limitRuleOn(tc, id, 128, 13)
	}
	holdLimits(tc, "b", 90) // b has 25 GiB left, a and c 115
	got := shareMem(tc, 3000, 8)
	for _, id := range []string{"a", "b", "c"} {
		if got[id] <= 150 { // b's weight is its 3 rooms of 8 GiB left: about 290
			t.Fatalf("hotel %s got %d of 3000, want more than 150 (%v)", id, got[id], got)
		}
	}
}

// On, every pick goes to the hotel with the least memory left after the room.
func TestBestFitSendsTheRoomToTheTightestHotel(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.PlacementMemStrategy = memStrategyBestFit
	for _, id := range []string{"a", "b", "c"} {
		limitRuleOn(tc, id, 128, 13)
	}
	holdLimits(tc, "a", 40) // 75 left
	holdLimits(tc, "b", 90) // 25 left
	if got := shareMem(tc, 2000, 8); got["b"] != 2000 {
		t.Fatalf("8 GiB rooms: %v, want all 2000 on b", got)
	}
	// A room b cannot hold goes to the next tightest that can.
	if got := shareMem(tc, 2000, 32); got["a"] != 2000 {
		t.Fatalf("32 GiB rooms: %v, want all 2000 on a", got)
	}
}

// Hotels without the limit rule keep their share: only the share of the
// rule hotels moves, to the best fit.
func TestBestFitLeavesHotelsWithoutTheRuleAsToday(t *testing.T) {
	tc := newChain(t)
	limitRuleOn(tc, "a", 128, 13)
	limitRuleOn(tc, "b", 128, 13)
	holdLimits(tc, "b", 90)
	tc.b.cfg.PlacementMemStrategy = memStrategySpread
	off := shareMem(tc, 4000, 8)
	tc.b.cfg.PlacementMemStrategy = memStrategyBestFit
	on := shareMem(tc, 4000, 8)
	if on["a"] != 0 || on["b"] == 0 {
		t.Fatalf("on: %v, want a (loose fit) 0 and b (tight fit) the rule hotels' share", on)
	}
	// c has no rule: its share is the same with best fit on or off.
	if d := on["c"] - off["c"]; d < -300 || d > 300 {
		t.Fatalf("c got %d of 4000 off and %d on, want the same share", off["c"], on["c"])
	}
	if on["b"] < off["a"]+off["b"]-300 {
		t.Fatalf("b got %d on, want about the %d a and b had off", on["b"], off["a"]+off["b"])
	}
}

// Equal memory left: the pick is shared, not stuck on one hotel.
func TestBestFitSharesATie(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.PlacementMemStrategy = memStrategyBestFit
	for _, id := range []string{"a", "b", "c"} {
		limitRuleOn(tc, id, 128, 13)
	}
	holdLimits(tc, "a", 40)
	holdLimits(tc, "b", 40)
	got := shareMem(tc, 2000, 8)
	if got["c"] != 0 || got["a"] <= 700 || got["b"] <= 700 {
		t.Fatalf("shares %v, want a and b both over 700 and c 0", got)
	}
}

// A CPU-busy hotel is not a best-fit target; it keeps its own weight.
func TestBestFitSkipsACPUBusyHotel(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.PlacementMemStrategy = memStrategyBestFit
	for _, id := range []string{"a", "b", "c"} {
		limitRuleOn(tc, id, 128, 13)
	}
	holdLimits(tc, "b", 90)
	setHotel(tc, "b", func(h *hotel) { h.cpuPct = 95 })
	holdLimits(tc, "a", 40)
	got := shareMem(tc, 2000, 8)
	if got["c"] != 0 || got["a"] < 1800 {
		t.Fatalf("shares %v, want most on a, a little on busy b, none on c", got)
	}
}

// nc-sealed-2 on 4 Dec 2026: 35 rooms with 228 GiB of limits landed on one
// 128 GiB guest. Three 128 GiB guests with a 10% headroom (13 GiB) and best
// fit: the burst fits under every guest's line, the rooms pack onto the
// fewest guests, and a 16 GiB room and a 64 GiB room still find a hotel.
func TestBestFitPacksThe4DecBurstAndKeepsRoomForBigRooms(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.PlacementMemStrategy = memStrategyBestFit
	for _, id := range []string{"a", "b", "c"} {
		limitRuleOn(tc, id, 128, 13) // 115 GiB for limits on each
	}
	sizes := []int{}
	for i := 0; i < 22; i++ {
		sizes = append(sizes, 8)
	}
	for i := 0; i < 13; i++ {
		sizes = append(sizes, 4) // 8 of 4 GiB and 5 with the 4 GiB default
	}
	for i, s := range sizes {
		if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", memBody(s)); status != 202 {
			t.Fatalf("room %d of %d GiB: %d %v", i+1, s, status, doc)
		}
	}
	held := map[string]int{}
	total := 0
	for _, id := range []string{"a", "b", "c"} {
		held[id] = limitsHeld(tc, id)
		total += held[id]
		if held[id] > 115 {
			t.Fatalf("hotel %s holds %d GiB of limits, over its 115 GiB line (%v)", id, held[id], held)
		}
	}
	if total != 228 {
		t.Fatalf("limits held %v, total %d, want 228", held, total)
	}
	// Best fit fills one guest before the next, so the third guest holds
	// only the rooms the first two could not: 14 rooms of 8 GiB (112) on the
	// first, 8 of 8 GiB and 12 of 4 GiB (112) on the second, one 4 GiB room
	// on the third.
	small, big := 0, 0
	for _, id := range []string{"a", "b", "c"} {
		switch held[id] {
		case 4:
			small++
		case 112:
			big++
		}
	}
	if small != 1 || big != 2 {
		t.Fatalf("limits held %v, want 112, 112 and 4", held)
	}
	// A 16 GiB room and a 64 GiB room still find a hotel; the 64 GiB room
	// lands on the guest that kept its memory.
	tc.room(t, "key1", memBody(16))
	tc.room(t, "key1", memBody(64))
}

func TestBestFitReadbackShowsMemoryLeft(t *testing.T) {
	tc := newChain(t)
	d := map[string]any{}
	setHotel(tc, "b", func(h *hotel) { bestFitDoc(h, d) })
	if v, ok := d["mem_limit_free_gib"]; !ok || v != nil {
		t.Fatalf("no rule: mem_limit_free_gib %v %v, want null", v, ok)
	}
	limitRuleOn(tc, "b", 128, 13)
	holdLimits(tc, "b", 90)
	setHotel(tc, "b", func(h *hotel) { bestFitDoc(h, d) })
	if d["mem_limit_free_gib"] != 25.0 {
		t.Fatalf("mem_limit_free_gib %v, want 25", d["mem_limit_free_gib"])
	}
}

// most_free: every pick goes to the hotel with the most memory left.
func TestMostFreeSendsTheRoomToTheLoosestHotel(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.PlacementMemStrategy = memStrategyMostFree
	for _, id := range []string{"a", "b", "c"} {
		limitRuleOn(tc, id, 128, 13)
	}
	holdLimits(tc, "a", 40)
	holdLimits(tc, "b", 90)
	if got := shareMem(tc, 2000, 8); got["c"] != 2000 {
		t.Fatalf("8 GiB rooms: %v, want all 2000 on c", got)
	}
}

func TestMemStrategyConfigChecked(t *testing.T) {
	for s, want := range map[string]bool{"": true, "best_fit": true, "most_free": true, "spread": true, "bestfit": false, "BEST_FIT": false, "random": false} {
		if got := checkMemStrategy(s) == nil; got != want {
			t.Errorf("%q: accepted %v, want %v", s, got, want)
		}
	}
}

// placement_mem_strategy changes on a config reload: best_fit, spread, then
// absent again (most_free), each in force for the next pick.
func TestReloadChangesTheMemStrategy(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	if got := rg.b.memStrategyNow(); got != memStrategyMostFree {
		t.Fatalf("absent at start: %q, want most_free", got)
	}
	for _, c2 := range []struct{ set, want string }{
		{memStrategyBestFit, memStrategyBestFit}, {memStrategySpread, memStrategySpread}, {"", memStrategyMostFree},
	} {
		c.PlacementMemStrategy = c2.set
		code, doc := rg.reload(c, "operator-key")
		if code != 200 || doc["placement_mem_strategy_changed"] != true || rg.b.memStrategyNow() != c2.want {
			t.Fatalf("reload to %q: %d %v, live %q", c2.set, code, doc, rg.b.memStrategyNow())
		}
	}
	c.PlacementMemStrategy = "random"
	if code, _ := rg.reload(c, "operator-key"); code != 400 || rg.b.memStrategyNow() != memStrategyMostFree {
		t.Fatalf("bad strategy: %d, live %q; want 400 and no change", code, rg.b.memStrategyNow())
	}
}

// Toby's default (Core 22646, 7 Dec): with placement_mem_strategy absent the
// emptiest hotel comes first.
func TestMemStrategyDefaultIsMostFree(t *testing.T) {
	tc := newChain(t)
	if tc.b.cfg.PlacementMemStrategy != "" || tc.b.memStrategyNow() != memStrategyMostFree {
		t.Fatalf("absent: cfg %q, in force %q, want most_free", tc.b.cfg.PlacementMemStrategy, tc.b.memStrategyNow())
	}
	for _, id := range []string{"a", "b", "c"} {
		limitRuleOn(tc, id, 128, 13)
	}
	holdLimits(tc, "a", 40)
	holdLimits(tc, "b", 90)
	if got := shareMem(tc, 2000, 8); got["c"] != 2000 {
		t.Fatalf("absent strategy: %v, want all 2000 on c (the emptiest)", got)
	}
}

// Hotels without the limit rule (every hotel today) place exactly as before
// under the default: the spread over all three.
func TestMemStrategyDefaultLeavesHotelsWithoutTheRuleAsBefore(t *testing.T) {
	tc := newChain(t)
	setHotel(tc, "b", func(h *hotel) { h.creating = 5 })
	got := shareMem(tc, 3000, 8)
	for _, id := range []string{"a", "b", "c"} {
		if got[id] <= 300 {
			t.Fatalf("hotel %s got %d of 3000, want more than 300 (%v)", id, got[id], got)
		}
	}
}
