package main

import (
	"encoding/json"
	"math"
	"testing"
)

func f64ptr(v float64) *float64 { return &v }

func TestCheckFairSharePlacement(t *testing.T) {
	for _, good := range []config{
		{},
		{PlacementWeightMode: placementWeightModeSlots},
		{PlacementWeightMode: placementWeightModeFreeShare},
		{PlacementWeightMode: placementWeightModeFreeShare, PlacementLentWeight: f64ptr(0.2)},
		{PlacementWeightMode: placementWeightModeFreeShare, PlacementLentWeight: f64ptr(1.0)},
	} {
		if err := checkFairSharePlacement(good); err != nil {
			t.Fatalf("unexpected error for %+v: %v", good, err)
		}
	}
	for _, bad := range []config{
		{PlacementWeightMode: "bogus"},
		{PlacementWeightMode: "free_share", PlacementLentWeight: f64ptr(0)},
		{PlacementWeightMode: "free_share", PlacementLentWeight: f64ptr(-0.1)},
		{PlacementWeightMode: "free_share", PlacementLentWeight: f64ptr(1.1)},
		{PlacementWeightMode: "free_share", PlacementLentWeight: f64ptr(math.NaN())},
	} {
		if err := checkFairSharePlacement(bad); err == nil {
			t.Fatalf("expected error for %+v, got nil", bad)
		}
	}
}

func TestFairShareOffIsIdenticalToSlots(t *testing.T) {
	b := &broker{cfg: config{}} // absent => default "slots"
	big := &hotel{
		cfg:         hotelConfig{ID: "chi-sealed", LentFrom: "const"},
		slots:       1122,
		memPct:      4,
		roomDataPct: f64ptr(10),
		sem:         make(chan struct{}, 4),
	}
	small := &hotel{
		cfg:         hotelConfig{ID: "nc-sealed-5"},
		slots:       16,
		memPct:      2,
		roomDataPct: f64ptr(5),
		sem:         make(chan struct{}, 4),
	}
	if got, want := b.placementWeight(big, 1122), big.weight(1122); got != want {
		t.Fatalf("default mode weight %v != legacy weight %v", got, want)
	}
	if got, want := b.placementWeight(small, 16), small.weight(16); got != want {
		t.Fatalf("default mode weight %v != legacy weight %v", got, want)
	}
}

func TestFairShareRealFleetNewBoxVsLentChicago(t *testing.T) {
	b := &broker{cfg: config{PlacementWeightMode: placementWeightModeFreeShare}}
	chiLent := &hotel{
		cfg:         hotelConfig{ID: "chi-sealed", LentFrom: "const"},
		slots:       1122,
		memPct:      4,
		roomDataPct: f64ptr(10),
		sem:         make(chan struct{}, 4),
	}
	newBox := &hotel{
		cfg:         hotelConfig{ID: "nc-sealed-5"},
		slots:       16,
		memPct:      2,
		roomDataPct: f64ptr(5),
		sem:         make(chan struct{}, 4),
	}
	// Owned 16-slot new box (~0.95) must strongly outweigh 1,122-slot lent Chicago (~0.90 * 0.2 = 0.18).
	wChi := b.placementWeight(chiLent, 1122)
	wNew := b.placementWeight(newBox, 16)
	if wNew <= 4*wChi {
		t.Fatalf("expected owned new box weight (%v) >> lent chi-sealed (%v)", wNew, wChi)
	}

	// As newBox fills on RAM (85% used => 0.15 free share), its weight drops smoothly.
	newBox.memPct = 85
	wHot := b.placementWeight(newBox, 16)
	if wHot >= 0.25*wNew {
		t.Fatalf("hot RAM weight (%v) did not drop smoothly from empty (%v)", wHot, wNew)
	}

	// As newBox takes in-flight slots during a burst (4/16 free => 0.25 share), weight drops immediately.
	newBox.memPct = 2
	wBurst := b.placementWeight(newBox, 4)
	if wBurst >= 0.35*wNew {
		t.Fatalf("in-flight slot burst weight (%v) did not drop from empty (%v)", wBurst, wNew)
	}
}

func TestFairShareResourcesFallbackAndOverflowToLent(t *testing.T) {
	b := &broker{cfg: config{PlacementWeightMode: placementWeightModeFreeShare}}
	raw, _ := json.Marshal(map[string]any{
		"memory": map[string]any{"total_bytes": 100.0, "available_bytes": 40.0},
		"disk":   map[string]any{"used_pct": 70.0},
	})
	h := &hotel{
		cfg:       hotelConfig{ID: "h1"},
		slots:     16,
		resources: raw, // disk free 0.30 < mem free 0.40 < slot free 1.0 => share = 0.30
		sem:       make(chan struct{}, 4),
	}
	w := b.placementWeight(h, 16)
	if math.Abs(w-0.30) > 1e-6 {
		t.Fatalf("expected weight 0.30 from resources.disk.used_pct, got %v", w)
	}

	// When owned hotel has 0 free rooms, pickIn still spills 100% onto lent hotel.
	owned := &hotel{cfg: hotelConfig{ID: "owned", Sealed: true, SealedAdmission: sealedAdmissionOff}, ok: true, slots: 16, rooms: map[string]*room{}, sem: make(chan struct{}, 4)}
	for i := 0; i < 16; i++ {
		owned.rooms[string(rune('a'+i))] = &room{}
	}
	lent := &hotel{cfg: hotelConfig{ID: "lent", Sealed: true, SealedAdmission: sealedAdmissionOff, LentFrom: "const"}, ok: true, slots: 100, rooms: map[string]*room{}, memPct: 5, roomDataPct: f64ptr(5), sem: make(chan struct{}, 4)}
	b.hset.Store(&hotelSet{
		list: []*hotel{owned, lent},
		byID: map[string]*hotel{"owned": owned, "lent": lent},
	})
	pl := placement{ids: map[string]bool{"owned": true, "lent": true}}
	for i := 0; i < 20; i++ {
		got := b.pick(nil, pl)
		if got != lent {
			t.Fatalf("expected overflow pick to land on lent hotel, got %v", got)
		}
	}
}

func TestFairShareBurstSpreadsAcrossTwoHotelsAndSpillsAt100(t *testing.T) {
	// Toby's scenario: Hotel A has 100 free, Hotel C has 150 free, 200 creates arrive.
	// In free_share mode: weighted random spreads the burst (not all 100 on one first),
	// never exceeds A's 100 slots, and places all 200 cleanly across A and C.
	b := &broker{cfg: config{PlacementWeightMode: placementWeightModeFreeShare}}
	hA := &hotel{cfg: hotelConfig{ID: "A", Sealed: true, SealedAdmission: sealedAdmissionOff}, ok: true, slots: 100, rooms: map[string]*room{}, memPct: 5, roomDataPct: f64ptr(5), sem: make(chan struct{}, 8)}
	hC := &hotel{cfg: hotelConfig{ID: "C", Sealed: true, SealedAdmission: sealedAdmissionOff}, ok: true, slots: 150, rooms: map[string]*room{}, memPct: 5, roomDataPct: f64ptr(5), sem: make(chan struct{}, 8)}
	b.hset.Store(&hotelSet{
		list: []*hotel{hA, hC},
		byID: map[string]*hotel{"A": hA, "C": hC},
	})
	pl := placement{ids: map[string]bool{"A": true, "C": true}}

	onA, onC := 0, 0
	for i := 0; i < 200; i++ {
		got := b.pick(nil, pl)
		if got == nil {
			t.Fatalf("create %d got nil with capacity remaining (onA=%d onC=%d)", i, onA, onC)
		}
		got.queued++
		if got == hA {
			onA++
		} else {
			onC++
		}
	}
	if onA > 100 || onC > 150 || onA+onC != 200 {
		t.Fatalf("bad burst placement: onA=%d onC=%d", onA, onC)
	}
	if onA < 30 || onC < 30 {
		t.Fatalf("expected weighted spread across both A and C, got onA=%d onC=%d", onA, onC)
	}
}

func TestPickReadyCandidateFairShareReachesSmallerNewBox(t *testing.T) {
	// nc-sealed-3 has 6 ready desktops; nc-sealed-5 has 3 ready desktops.
	// Legacy mode picks nc-sealed-3 100% of the time; free_share spreads across both.
	n3 := &hotel{cfg: hotelConfig{ID: "nc-sealed-3"}, slots: 40, memPct: 8, roomDataPct: f64ptr(20), sem: make(chan struct{}, 4)}
	n5 := &hotel{cfg: hotelConfig{ID: "nc-sealed-5"}, slots: 16, memPct: 2, roomDataPct: f64ptr(5), sem: make(chan struct{}, 4)}
	fs := fairShareSettings{mode: placementWeightModeFreeShare, lentWeight: defaultPlacementLentWeight}
	cands := []readyCandidate{
		{h: n3, free: 30, avail: 6},
		{h: n5, free: 13, avail: 3},
	}
	hits3, hits5 := 0, 0
	for i := 0; i < 400; i++ {
		if pickReadyCandidateFairShare(cands, fs) == n5 {
			hits5++
		} else {
			hits3++
		}
	}
	if hits5 < 100 || hits3 < 100 {
		t.Fatalf("expected fair-share ready picks across both n3 and n5, got hits3=%d hits5=%d", hits3, hits5)
	}

	// Uncontested ready rooms (avail > 0) always win over fully-queued ready rooms (avail <= 0).
	candsContested := []readyCandidate{
		{h: n3, free: 30, avail: 0},
		{h: n5, free: 13, avail: 1},
	}
	for i := 0; i < 50; i++ {
		if got := pickReadyCandidateFairShare(candsContested, fs); got != n5 {
			t.Fatalf("expected uncontested n5 to win, got %s", got.cfg.ID)
		}
	}
}

func TestReloadFairSharePlacementSwitch(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	rg := newReloadRig(t, c)
	if got := rg.b.fairShareNow(); got.mode != placementWeightModeSlots || got.lentWeight != defaultPlacementLentWeight {
		t.Fatalf("initial fairShareNow = %+v, want slots / 0.2", got)
	}

	// Reload to free_share + custom lent weight 0.15.
	c.PlacementWeightMode = placementWeightModeFreeShare
	c.PlacementLentWeight = f64ptr(0.15)
	code, doc := rg.reload(c, "operator-key")
	if code != 200 || doc["placement_fair_share_changed"] != true {
		t.Fatalf("reload on: code=%d doc=%v", code, doc)
	}
	if got := rg.b.fairShareNow(); got.mode != placementWeightModeFreeShare || got.lentWeight != 0.15 {
		t.Fatalf("after reload on: %+v", got)
	}

	// Invalid reload rejected cleanly with no state change.
	c.PlacementWeightMode = "invalid"
	if code, _ := rg.reload(c, "operator-key"); code != 400 {
		t.Fatalf("bad mode want 400, got %d", code)
	}
	if got := rg.b.fairShareNow(); got.mode != placementWeightModeFreeShare {
		t.Fatalf("invalid reload mutated live mode: %+v", got)
	}

	// Instant rollback to default ("slots") via reload.
	c.PlacementWeightMode = ""
	c.PlacementLentWeight = nil
	code, doc = rg.reload(c, "operator-key")
	if code != 200 || doc["placement_fair_share_changed"] != true {
		t.Fatalf("reload rollback: code=%d doc=%v", code, doc)
	}
	if got := rg.b.fairShareNow(); got.mode != placementWeightModeSlots || got.lentWeight != defaultPlacementLentWeight {
		t.Fatalf("after rollback: %+v", got)
	}
}
