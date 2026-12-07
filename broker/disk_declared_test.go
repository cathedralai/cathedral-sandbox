package main

import (
	"strings"
	"testing"
)

// Admission by declared disk (disk.go disk_declared_admit, AB#1185).

func setDeclaredAdmit(tc *testChain, id string, on bool) {
	setHotel(tc, id, func(h *hotel) { h.cfg.DiskDeclaredAdmit = on })
}

// nc-sealed-2 on 3 Dec: 300 GiB scratch at 70.2%, line 86: 47 GiB left.
// Off (positive control), a 50 GiB room is admitted by use; on, only a room
// whose whole declared disk fits the 47 GiB is.
func TestDeclaredDiskMustFitUnderTheLine(t *testing.T) {
	onB := map[string]any{"hotels": []string{"b"}}
	tc := newChain(t)
	setAdmitByUse(tc, "b", 86, pctp(70.2))
	setScratch(tc, "b", 300)
	tc.room(t, "key1", diskBody(50, onB)) // off: admitted by use, as before

	setDeclaredAdmit(tc, "b", true)
	wantDiskRefused(t, tc, diskBody(50, onB))
	wantDiskRefused(t, tc, diskBody(48, onB))
	tc.room(t, "key1", diskBody(47, onB))
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}}) // no disk_gib: the base 10 GiB
}

// A small room counts the big rooms beside it: nc-sealed-4 on 3 Dec, 150 GiB
// scratch at 10.6%, line 86, one 100 GiB room: 13 GiB left.
func TestDeclaredDiskCountsTheBigRoomsBesideIt(t *testing.T) {
	onB := map[string]any{"hotels": []string{"b"}}
	tc := newChain(t)
	setAdmitByUse(tc, "b", 86, pctp(10.6))
	setScratch(tc, "b", 150)
	setDeclaredAdmit(tc, "b", true)
	tc.room(t, "key1", diskBody(100, onB))
	wantDiskRefused(t, tc, diskBody(20, onB))
	tc.room(t, "key1", diskBody(13, onB))
}

// A room that does not fit one hotel goes to one where it does.
func TestDeclaredDiskGoesToTheHotelThatFitsIt(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b"} {
		setAdmitByUse(tc, id, 86, pctp(70.2))
		setScratch(tc, id, 300)
		setDeclaredAdmit(tc, id, true)
	}
	setAdmitByUse(tc, "c", 86, pctp(10.6))
	setScratch(tc, "c", 150)
	setDeclaredAdmit(tc, "c", true)
	// The pick itself, not a create: a create's warm image would steer
	// the next ones to the same hotel whatever the disk rule says.
	got := map[string]int{}
	tc.b.mu.Lock()
	for i := 0; i < 600; i++ {
		if h := tc.b.pick(nil, placement{diskGiB: 50}); h != nil {
			got[h.cfg.ID]++
		}
	}
	tc.b.mu.Unlock()
	if got["c"] != 600 {
		t.Fatalf("50 GiB picks %v, want all 600 on c (the only hotel with 50 GiB under its line)", got)
	}
	if id := tc.room(t, "key1", diskBody(50, nil)); !strings.HasPrefix(id, "c.") {
		t.Fatalf("50 GiB room %q, want it on c", id)
	}
}

// After a start, until the first room list answers, the big rooms already
// there are unknown, so the hotel cannot count them beside a new room: it
// takes no room until the list answers.
func TestDeclaredDiskWaitsForTheFirstRoomList(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setAdmitByUse(tc, "b", 86, pctp(10.6))
	setScratch(tc, "b", 150)
	setDeclaredAdmit(tc, "b", true)
	setHotel(tc, "b", func(h *hotel) { h.roomsUnchecked = true })
	wantDiskRefused(t, tc, diskBody(20, onB))
	setHotel(tc, "b", func(h *hotel) { h.roomsUnchecked = false })
	tc.room(t, "key1", diskBody(20, onB))
}

func TestDeclaredDiskConfigChecked(t *testing.T) {
	line, scratch := 86.0, 300
	for name, c := range map[string]struct {
		hc   hotelConfig
		want bool
	}{
		"off":           {hotelConfig{}, true},
		"on":            {hotelConfig{DiskDeclaredAdmit: true, DiskAdmitUsedPct: &line, ScratchGiB: &scratch}, true},
		"no line":       {hotelConfig{DiskDeclaredAdmit: true, ScratchGiB: &scratch}, false},
		"no scratch":    {hotelConfig{DiskDeclaredAdmit: true, DiskAdmitUsedPct: &line}, false},
		"neither":       {hotelConfig{DiskDeclaredAdmit: true}, false},
		"line, scratch": {hotelConfig{DiskAdmitUsedPct: &line, ScratchGiB: &scratch}, true},
	} {
		if got := checkDiskConfig(c.hc) == nil; got != c.want {
			t.Errorf("%s: accepted %v, want %v", name, got, c.want)
		}
	}
}
