package main

import (
	"testing"
	"time"
)

// packWatch is a host watch whose guests are hotel id -> {touched GiB, declared GiB}.
func packWatch(now time.Time, over, usable float64, guests map[string][2]float64) map[string]any {
	w := watchAt(now, over, usable, 0)
	gs := []any{}
	for id, td := range guests {
		gs = append(gs, map[string]any{"cgroup": "/system.slice/room-sealed-" + id + ".service", "touched": td[0] * gib, "declared": td[1] * gib})
	}
	w["guests"] = gs
	return w
}

func TestPackOffByDefaultKeepsTheSpread(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostProbeSeconds = 30
	setHostRead(tc, "fra", time.Now(), []string{"a", "b"}, packWatch(time.Now(), 0, 100, map[string][2]float64{"a": {95, 100}}))
	setHotel(tc, "b", func(h *hotel) { h.creating = 5 })
	got := share(tc, 3000)
	for _, id := range []string{"a", "b", "c"} {
		if got[id] <= 300 {
			t.Fatalf("hotel %s got %d, want more than 300", id, got[id])
		}
	}
}

func TestPackSendsRoomsToTheSunkHotel(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostProbeSeconds = 30
	tc.b.cfg.PlacementPack = true
	setHostRead(tc, "fra", time.Now(), []string{"a", "b"}, packWatch(time.Now(), 0, 100, map[string][2]float64{"a": {95, 100}, "b": {10, 100}}))
	setHotel(tc, "b", func(h *hotel) { h.creating = 5 })
	if got := share(tc, 2000)["a"]; got != 2000 {
		t.Fatalf("sunk hotel a got %d, want 2000", got)
	}
}

func TestPackDemotesASunkHotelOnAnAtRiskHost(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostProbeSeconds = 30
	tc.b.cfg.PlacementPack = true
	w := packWatch(time.Now(), 27.3, 10, map[string][2]float64{"a": {95, 100}, "b": {10, 100}})
	w["rate"] = 18.8 * gib / 60
	setHostRead(tc, "fra", time.Now(), []string{"a", "b"}, w)
	setHotel(tc, "b", func(h *hotel) { h.creating = 5 })
	if got := share(tc, 2000)["b"]; got != 2000 {
		t.Fatalf("hotel b got %d, want 2000", got)
	}
}

func TestPackStaleReadingIsTierB(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostProbeSeconds = 30
	tc.b.cfg.PlacementPack = true
	setHostRead(tc, "fra", time.Now().Add(-10*time.Minute), []string{"a", "b"}, packWatch(time.Now().Add(-10*time.Minute), 0, 100, map[string][2]float64{"a": {95, 100}}))
	setHotel(tc, "b", func(h *hotel) { h.creating = 5 })
	if got := share(tc, 2000)["b"]; got != 2000 {
		t.Fatalf("hotel b got %d, want 2000", got)
	}
}

func TestPackFillsTheFullestFirstWithoutAReading(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostProbeSeconds = 30
	tc.b.cfg.PlacementPack = true
	setHotel(tc, "b", func(h *hotel) { h.creating = 3 })
	if got := share(tc, 2000)["b"]; got != 2000 {
		t.Fatalf("hotel b got %d, want 2000", got)
	}
}

func TestPackPicksAtRandomAmongNearEqualHotels(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostProbeSeconds = 30
	tc.b.cfg.PlacementPack = true
	setHotel(tc, "a", func(h *hotel) { h.creating = 10 })
	setHotel(tc, "b", func(h *hotel) { h.creating = 10 })
	got := share(tc, 2000)
	if got["c"] != 0 {
		t.Fatalf("hotel c got %d, want 0", got["c"])
	}
	if got["a"] <= 700 || got["b"] <= 700 {
		t.Fatalf("a got %d, b got %d, want both more than 700", got["a"], got["b"])
	}
}

func TestPackWeighsCPUHeadroom(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostProbeSeconds = 30
	tc.b.cfg.PlacementPack = true
	setHotel(tc, "a", func(h *hotel) { h.creating = 10; h.cpuPct = 95 })
	setHotel(tc, "b", func(h *hotel) { h.creating = 10 })
	if got := share(tc, 2000)["b"]; got != 2000 {
		t.Fatalf("hotel b got %d, want 2000", got)
	}
}

func TestPackEveryCreateLandsOnTheSunkHotel(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostProbeSeconds = 30
	tc.b.cfg.PlacementPack = true
	setHostRead(tc, "fra", time.Now(), []string{"a", "b"}, packWatch(time.Now(), 0, 100, map[string][2]float64{"a": {95, 100}, "b": {10, 100}}))
	status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "count": 6})
	if status != 202 {
		t.Fatalf("status %d, want 202", status)
	}
	got := createsOn(tc)
	if got["a"] != 6 {
		t.Fatalf("hotel a got %d creates, want 6", got["a"])
	}
	if got["b"]+got["c"] != 0 {
		t.Fatalf("b and c got %d and %d creates, want 0", got["b"], got["c"])
	}
}

func TestGuestSunkReadsTheHotelsOwnGuest(t *testing.T) {
	cases := []struct {
		name    string
		watch   map[string]any
		hotelID string
		want    bool
	}{
		{"at the share", packWatch(time.Now(), 0, 100, map[string][2]float64{"a": {90, 100}}), "a", true},
		{"below the share", packWatch(time.Now(), 0, 100, map[string][2]float64{"a": {89, 100}}), "a", false},
		{"declared zero", packWatch(time.Now(), 0, 100, map[string][2]float64{"a": {90, 0}}), "a", false},
		{"other hotel", packWatch(time.Now(), 0, 100, map[string][2]float64{"ab": {95, 100}}), "a", false},
		{"trailing slash", func() map[string]any {
			w := watchAt(time.Now(), 0, 100, 0)
			w["guests"] = []any{map[string]any{"cgroup": "/system.slice/room-sealed-a.service/", "touched": 95 * gib, "declared": 100 * gib}}
			return w
		}(), "a", true},
		{"nil watch", nil, "a", false},
	}
	for _, c := range cases {
		if got := guestSunk(c.watch, c.hotelID); got != c.want {
			t.Errorf("%s: guestSunk = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPackSkipsACPUBusyHotel(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostProbeSeconds, tc.b.cfg.PlacementPack = 30, true
	setHotel(tc, "a", func(h *hotel) { h.creating, h.cpuPct = 30, 95 })
	setHotel(tc, "c", func(h *hotel) { h.ok = false })
	// a is fuller but CPU busy: the idle, empty b takes every room.
	if s := share(tc, 2000); s["b"] != 2000 {
		t.Fatalf("share %v, want every room on b", s)
	}
}

func TestPackKeepsTheNormalPickWhenEveryHotelIsBusy(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostProbeSeconds, tc.b.cfg.PlacementPack = 30, true
	for _, id := range []string{"a", "b", "c"} {
		setHotel(tc, id, func(h *hotel) { h.cpuPct = 90 })
	}
	s := share(tc, 3000)
	for _, id := range []string{"a", "b", "c"} {
		if s[id] < 300 {
			t.Fatalf("share %v, want the normal spread when every hotel is busy", s)
		}
	}
}
