package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestComputeSlotLimit128GiB(t *testing.T) {
	h := &hotel{cfg: hotelConfig{
		ID: "h1", RAMGiB: 128,
		AutoSlots: &autoSlotsConfig{Mode: autoSlotsModeShadow},
	}}
	// 128 GiB total, 4 GiB kernel-held → usable = 128 - 4 - max(8, 7.68) = 116
	// byRAM = floor(116 * 2 / 2) = 116
	raw, _ := json.Marshal(map[string]any{
		"memory": map[string]any{
			"total_bytes":            128 * float64(1<<30),
			"kernel_held_free_bytes": 4 * float64(1<<30),
		},
		// No disk: by_disk stays -1 so RAM/hotel slots alone bind.
	})
	h.resources = raw
	h.resourcesAt = time.Now()
	lim := computeSlotLimit(h, 40, time.Now())
	if lim.Limit != 40 { // hotel slots bind below byRAM
		t.Fatalf("limit %d want 40 (hotel slots); full=%+v", lim.Limit, lim)
	}
	if lim.ByRAM < 100 || lim.ByDisk != -1 {
		t.Fatalf("by_ram %d by_disk %d: %+v", lim.ByRAM, lim.ByDisk, lim)
	}
	// Higher hotel slots: RAM/factor binds.
	lim = computeSlotLimit(h, 200, time.Now())
	if lim.Limit != lim.ByRAM || lim.ByRAM < 100 {
		t.Fatalf("expected by_ram bind: %+v", lim)
	}
}

func TestComputeSlotLimitNoReportStays(t *testing.T) {
	h := &hotel{cfg: hotelConfig{AutoSlots: &autoSlotsConfig{Mode: autoSlotsModeEnforce}}}
	lim := computeSlotLimit(h, 32, time.Now())
	if lim.Limit != 32 || lim.Reported.Fresh {
		t.Fatalf("no report should keep hotel slots: %+v", lim)
	}
}

func TestMemLimitBudgetUsesFactorOnlyInEnforce(t *testing.T) {
	reserve := 8.0
	now := time.Now()
	raw, _ := json.Marshal(map[string]any{
		"memory": map[string]any{
			"total_bytes":            128 * float64(1<<30),
			"kernel_held_free_bytes": 4 * float64(1<<30),
		},
	})
	h := &hotel{
		cfg: hotelConfig{
			RAMGiB: 128, MemLimitReserveGiB: &reserve,
			AutoSlots: &autoSlotsConfig{Mode: autoSlotsModeOff},
		},
		resources:   raw,
		resourcesAt: now,
	}
	// Off: byte-identical to main (128 - 8 = 120), ignoring reported memory.
	free, ok := h.memLimitsFree()
	if !ok || free != 120 {
		t.Fatalf("off memLimitsFree = (%v, %v), want (120, true)", free, ok)
	}
	// Off with ram_gib 0: closed (ok == false), even with fresh resources.
	hZero := &hotel{
		cfg:         hotelConfig{RAMGiB: 0, MemLimitReserveGiB: &reserve},
		resources:   raw,
		resourcesAt: now,
	}
	if _, ok := hZero.memLimitsFree(); ok {
		t.Fatalf("ram_gib 0 with auto_slots off must stay closed")
	}
	// Shadow: MUST NOT change admission (still 120, not 224/232/248).
	h.cfg.AutoSlots = &autoSlotsConfig{Mode: autoSlotsModeShadow}
	free, ok = h.memLimitsFree()
	if !ok || free != 120 {
		t.Fatalf("shadow memLimitsFree = (%v, %v), want (120, true)", free, ok)
	}
	// Shadow still computes and exposes factor-2 budget on autoSlotLimit.
	lim := computeSlotLimit(h, 40, now)
	if lim.ShadowBudgetGiB < 200 {
		t.Fatalf("shadow budget %v want >= 200", lim.ShadowBudgetGiB)
	}
	// Enforce: uses factor 2 over usable RAM without double-subtracting reserve.
	// usable = 128 - 4 - 8 = 116; factor 2 => 232 (extraReserve = max(0, 8-8) = 0).
	h.cfg.AutoSlots = &autoSlotsConfig{Mode: autoSlotsModeEnforce}
	got := h.memLimitBudgetGiB(now)
	if got != 232 {
		t.Fatalf("enforce budget with fresh report = %v want 232", got)
	}
}

func TestAutoSlotsEnforceZeroFloorAndStale(t *testing.T) {
	now := time.Now()
	// 1. Freshness honors autoSlotsReportMaxAge.
	raw128, _ := json.Marshal(map[string]any{
		"memory": map[string]any{
			"total_bytes":            128 * float64(1<<30),
			"kernel_held_free_bytes": 4 * float64(1<<30),
		},
		"disk": map[string]any{
			"total_bytes": 500 * float64(1<<30), // freeFrac 0.2 -> 100 GiB / 10 = 10 slots
		},
	})
	h := &hotel{
		cfg: hotelConfig{
			ID: "h1", RAMGiB: 128,
			AutoSlots: &autoSlotsConfig{Mode: autoSlotsModeEnforce},
		},
		slots:       40,
		rooms:       map[string]*room{},
		resources:   raw128,
		resourcesAt: now.Add(-autoSlotsReportMaxAge - time.Second),
	}
	if rep := reportedCapacityOf(h, now); rep.Fresh {
		t.Fatalf("stale report must not be fresh: %+v", rep)
	}

	// 2. Enforce lowers from 40 to ByDisk (9), then stale report keeps 9.
	h.resourcesAt = now
	lim, applied := h.applyAutoSlotsLocked(40, now)
	if !applied || lim.Limit != 9 || h.slots != 9 {
		t.Fatalf("enforce lower: applied=%v lim=%+v slots=%d", applied, lim, h.slots)
	}
	// Next tick: report is stale; hotel offers 40; last limit (9) must stay!
	h.resize(40)
	lim, applied = h.applyAutoSlotsLocked(40, now.Add(autoSlotsReportMaxAge+time.Second))
	if !applied || lim.Limit != 9 || h.slots != 9 {
		t.Fatalf("stale tick must keep last limit 9: applied=%v lim=%+v slots=%d", applied, lim, h.slots)
	}

	// 3. Floor at rooms in use (15 active rooms > computed 10 => floor at 15).
	for i := 0; i < 15; i++ {
		h.rooms[string(rune('a'+i))] = &room{}
	}
	h.resourcesAt = now
	lim, applied = h.applyAutoSlotsLocked(40, now)
	if !applied || lim.Limit != 15 || h.slots != 15 {
		t.Fatalf("enforce floor at in-use 15: applied=%v lim=%+v slots=%d", applied, lim, h.slots)
	}

	// 4. Computed 0 is treated as no change (does not resize to 0 or set Applied).
	rawTiny, _ := json.Marshal(map[string]any{
		"memory": map[string]any{
			"total_bytes": 4 * float64(1<<30), // usable = 0 -> limit = 0
		},
	})
	hZero := &hotel{
		cfg: hotelConfig{
			ID: "h2", RAMGiB: 4,
			AutoSlots: &autoSlotsConfig{Mode: autoSlotsModeEnforce},
		},
		slots:       20,
		rooms:       map[string]*room{},
		resources:   rawTiny,
		resourcesAt: now,
	}
	lim, applied = hZero.applyAutoSlotsLocked(20, now)
	if applied || lim.Applied || hZero.slots != 20 {
		t.Fatalf("computed 0 must be no-op: applied=%v lim=%+v slots=%d", applied, lim, hZero.slots)
	}
}

func TestReplay4DecWithFactor(t *testing.T) {
	// 35 creates of 8 GiB on 128 GiB with factor 2 and reserve 8 → budget 248,
	// so 31 rooms of 8 GiB fit (248/8=31), not 15 under strict 1×.
	reserve := 8.0
	h := &hotel{cfg: hotelConfig{
		RAMGiB: 128, MemLimitReserveGiB: &reserve,
		AutoSlots: &autoSlotsConfig{Mode: autoSlotsModeEnforce},
	}}
	budget := h.memLimitBudgetGiB(time.Now())
	maxRooms := int(budget / 8)
	if maxRooms < 30 || maxRooms > 31 {
		t.Fatalf("factor-2 8GiB rooms: %d (budget %v)", maxRooms, budget)
	}
	h.cfg.AutoSlots = &autoSlotsConfig{Mode: autoSlotsModeOff}
	strict := int(h.memLimitBudgetGiB(time.Now()) / 8)
	if strict != 15 {
		t.Fatalf("strict 1× should allow 15 of 8GiB, got %d", strict)
	}
}

func TestCheckAutoSlotsConfig(t *testing.T) {
	if err := checkAutoSlotsConfig(hotelConfig{}); err != nil {
		t.Fatal(err)
	}
	bad := 9.0
	if err := checkAutoSlotsConfig(hotelConfig{AutoSlots: &autoSlotsConfig{Mode: "enforce", LimitFactor: &bad}}); err == nil {
		t.Fatal("factor 9 should fail")
	}
	if err := checkAutoSlotsConfig(hotelConfig{AutoSlots: &autoSlotsConfig{Mode: "nope"}}); err == nil {
		t.Fatal("bad mode should fail")
	}
}
