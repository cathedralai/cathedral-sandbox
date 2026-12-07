package main

import (
	"strings"
	"sync"
	"testing"
	"time"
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

func declPending(tc *testChain, id string) (n int) {
	setHotel(tc, id, func(h *hotel) { n = h.declPending })
	return
}

// Two creates race for the last 47 GiB: each declares 40 GiB. The first
// holds its disk from pick until its create ends, so the second is refused
// as disk_sold_out, and the hold is given back when the create ends.
func TestDeclaredDiskTwoCreatesRaceForTheLastSpace(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setAdmitByUse(tc, "b", 86, pctp(70.2)) // 300 GiB scratch: 47 GiB left
	setScratch(tc, "b", 300)
	setDeclaredAdmit(tc, "b", true)
	tc.hotels["b"].createDelay = 400 * time.Millisecond
	type res struct {
		status int
		doc    map[string]any
	}
	out := make(chan res, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _, doc := diskCall(t, tc, "key1", "POST", "/v1/sandboxes", diskBody(40, onB), "")
			out <- res{status, doc}
		}()
		time.Sleep(50 * time.Millisecond) // the first is picked and in flight
	}
	wg.Wait()
	close(out)
	won, lost := 0, 0
	for r := range out {
		switch {
		case r.status == 202:
			won++
		case r.status == 429 && errCode(r.doc) == "disk_sold_out":
			lost++
		default:
			t.Fatalf("create: %d %v", r.status, r.doc)
		}
	}
	if won != 1 || lost != 1 {
		t.Fatalf("won %d lost %d, want exactly one of each", won, lost)
	}
	if n := declPending(tc, "b"); n != 0 {
		t.Fatalf("declared disk held after both creates ended: %d, want 0", n)
	}
}

// A failed create gives its declared disk back.
func TestDeclaredDiskFailedCreateGivesItsHoldBack(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setAdmitByUse(tc, "b", 86, pctp(70.2))
	setScratch(tc, "b", 300)
	setDeclaredAdmit(tc, "b", true)
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].createFail = 503
	tc.hotels["b"].mu.Unlock()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(40, onB)); status != 503 {
		t.Fatalf("failing hotel: got %d %v", status, doc)
	}
	if n := declPending(tc, "b"); n != 0 {
		t.Fatalf("after a failed create: held %d, want 0", n)
	}
}

// disk_declared_admit changes on a config reload, no restart.
func TestReloadSetsAndClearsDiskDeclaredAdmit(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	line, scratch := 86.0, 300
	c.Hotels[0].DiskAdmitUsedPct, c.Hotels[0].ScratchGiB = &line, &scratch
	rg := newReloadRig(t, c)
	on := func() bool {
		rg.b.mu.Lock()
		defer rg.b.mu.Unlock()
		return rg.b.hotelByID("h1").cfg.DiskDeclaredAdmit
	}
	for _, want := range []bool{true, false} {
		c.Hotels[0].DiskDeclaredAdmit = want
		code, doc := rg.reload(c, "operator-key")
		got, _ := doc["hotels_disk_declared_admit_changed"].([]any)
		if code != 200 || len(got) != 1 || got[0] != "h1" || on() != want {
			t.Fatalf("reload to %v: %d %v, live %v", want, code, doc, on())
		}
	}
}
