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

func TestMemLimitBudgetUsesFactor(t *testing.T) {
	reserve := 8.0
	h := &hotel{cfg: hotelConfig{
		RAMGiB: 128, MemLimitReserveGiB: &reserve,
		AutoSlots: &autoSlotsConfig{Mode: autoSlotsModeShadow},
	}}
	// factor 2 → 2*128 - 8 = 248
	got := h.memLimitBudgetGiB(time.Now())
	if got != 248 {
		t.Fatalf("budget %v want 248", got)
	}
	h.cfg.AutoSlots = nil
	got = h.memLimitBudgetGiB(time.Now())
	if got != 120 { // 1*128 - 8
		t.Fatalf("off factor budget %v want 120", got)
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
