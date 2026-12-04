package main

import (
	"context"
	"math"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Memory limit rule (mem_admit.go).

func memBody(memGiB int, more map[string]any) map[string]any {
	body := map[string]any{"image": "alpine:3.20", "resources": map[string]any{"vcpu": 1, "memory_gib": memGiB, "disk_gib": 10}}
	for k, v := range more {
		body[k] = v
	}
	return body
}

// setMemRule turns the rule on for id with a MemTotal reading and marks its
// room list as read, as the sync loop does on its first good list.
func setMemRule(tc *testChain, id string, totalGiB, headroomGiB float64) {
	setHotel(tc, id, func(h *hotel) {
		h.cfg.MemAdmitHeadroomGiB, h.memTotalGiB, h.roomsUnchecked = &headroomGiB, totalGiB, false
	})
}

func memHeld(tc *testChain, id string) (held, pending int) {
	setHotel(tc, id, func(h *hotel) { held, pending = h.memLimitsHeld(), h.memPending })
	return
}

// wantNoRoom creates body and wants the full answer, with no create sent.
func wantNoRoom(t *testing.T, tc *testChain, body map[string]any) {
	t.Helper()
	before := createsOn(tc)
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", body)
	if status != 429 || errCode(doc) != "no_free_rooms" {
		t.Fatalf("want 429 no_free_rooms, got %d %v", status, doc)
	}
	if after := createsOn(tc); after["a"]+after["b"]+after["c"] != before["a"]+before["b"]+before["c"] {
		t.Fatalf("a refused create reached a hotel: %v -> %v", before, after)
	}
}

// nc-sealed-2 on 4 Dec 2026 took 228 GiB of limits on a 128 GiB guest. With
// the rule, 8 GiB CI rooms stop where the guest's memory less headroom ends.
func TestMemRuleStopsCIRoomsAtTheGuestMemory(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setMemRule(tc, "b", 125.7, 8) // 117.7 GiB for limits: 14 rooms of 8 GiB
	for i := 0; i < 14; i++ {
		if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", memBody(8, onB)); status != 202 {
			t.Fatalf("room %d of 8 GiB on b: %d %v", i+1, status, doc)
		}
	}
	wantNoRoom(t, tc, memBody(8, onB))
	tc.room(t, "key1", memBody(4, onB)) // 5.7 GiB left: a 4 GiB room fits
	wantNoRoom(t, tc, memBody(4, onB))
	if held, pending := memHeld(tc, "b"); held != 116 || pending != 0 {
		t.Fatalf("b held %d pending %d, want 116 and 0", held, pending)
	}
	// The other hotels have no rule: an unpinned room goes there.
	if id := tc.room(t, "key1", memBody(8, nil)); strings.HasPrefix(id, "b.") {
		t.Fatalf("room %q placed on b past its memory", id)
	}
}

func TestMemRuleOffKeepsTheOldPlacement(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setHotel(tc, "b", func(h *hotel) { h.memTotalGiB, h.roomsUnchecked = 125.7, false })
	for i := 0; i < 20; i++ { // 160 GiB of limits: only the slots bound them
		if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", memBody(8, onB)); status != 202 {
			t.Fatalf("room %d with no rule: %d %v", i+1, status, doc)
		}
	}
}

func TestMemRuleCountsTheHotelDefaultForARoomWithoutMemory(t *testing.T) {
	tc := newChain(t)
	setMemRule(tc, "b", 20, 8) // 12 GiB: three rooms of the 4 GiB default
	for i := 0; i < 3; i++ {
		tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	}
	wantNoRoom(t, tc, map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	if held, _ := memHeld(tc, "b"); held != 12 {
		t.Fatalf("held %d, want 12", held)
	}
}

// A rule an operator turned on never turns itself off: no MemTotal reading,
// or a room list not read since a start, takes no room.
func TestMemRuleWithoutReadingOrRoomListTakesNoRoom(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setMemRule(tc, "b", 0, 8)
	wantNoRoom(t, tc, memBody(4, onB))
	setHotel(tc, "b", func(h *hotel) { h.memTotalGiB = 64 })
	tc.room(t, "key1", memBody(4, onB))
	setHotel(tc, "b", func(h *hotel) { h.roomsUnchecked = true })
	wantNoRoom(t, tc, memBody(4, onB))
}

func TestMemHoldReleasedOnFailedCreateAndDelete(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setMemRule(tc, "b", 40, 8) // 32 GiB
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].createFail = 503
	tc.hotels["b"].mu.Unlock()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", memBody(32, onB)); status != 503 {
		t.Fatalf("failing hotel: got %d %v", status, doc)
	}
	if held, pending := memHeld(tc, "b"); held != 0 || pending != 0 {
		t.Fatalf("after a failed create: held %d pending %d", held, pending)
	}
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].createFail = 0
	tc.hotels["b"].mu.Unlock()
	setHotel(tc, "b", func(h *hotel) { h.backoffUntil = time.Time{} })

	id := tc.room(t, "key1", memBody(32, onB))
	wantNoRoom(t, tc, memBody(4, onB))
	if status, doc := tc.call(t, "key1", "DELETE", "/v1/sandboxes/"+id, nil); status != 204 {
		t.Fatalf("delete: %d %v", status, doc)
	}
	// Deleting: the room holds its memory until the hotel lists it gone.
	if held, _ := memHeld(tc, "b"); held != 32 {
		t.Fatalf("deleting room: held %d, want 32", held)
	}
	setHotel(tc, "b", func(h *hotel) {
		for _, rm := range h.rooms {
			rm.vanished = time.Now().Add(-time.Minute)
		}
	})
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	if held, _ := memHeld(tc, "b"); held != 0 {
		t.Fatalf("after delete: held %d, want 0", held)
	}
	tc.room(t, "key1", memBody(32, onB)) // the fake's health sends no machine block: the reading stays
}

func TestConcurrentCreatesCannotShareTheLastMemory(t *testing.T) {
	tc := newChain(t)
	setMemRule(tc, "b", 24, 8) // 16 GiB: one 16 GiB room
	tc.hotels["b"].createDelay = 300 * time.Millisecond
	onB := map[string]any{"hotels": []string{"b"}}
	codes := make(chan string, 4)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", memBody(16, onB))
			codes <- strconv.Itoa(status) + " " + errCode(doc)
		}()
	}
	wg.Wait()
	close(codes)
	got := map[string]int{}
	for c := range codes {
		got[c]++
	}
	if got["202 "] != 1 || got["429 no_free_rooms"] != 3 {
		t.Fatalf("want one room and three no_free_rooms, got %v", got)
	}
	if held, pending := memHeld(tc, "b"); held != 16 || pending != 0 {
		t.Fatalf("held %d pending %d, want 16 and 0", held, pending)
	}
}

// After a broker start the rooms already on the hotel count again from the
// hotel's room list, with their own memory_gib.
func TestSyncRelearnsRoomMemoryAfterRestart(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	tc.room(t, "key1", memBody(16, onB))
	tc.room(t, "key1", memBody(8, onB))
	tc.start(t) // a new broker: it knows no room until the list answers
	setHotel(tc, "b", func(h *hotel) { h.cfg.MemAdmitHeadroomGiB, h.memTotalGiB = pctp(8), 40 })
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].listFail = true
	tc.hotels["b"].mu.Unlock()
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	setHotel(tc, "b", func(h *hotel) { h.ok = true })
	wantNoRoom(t, tc, memBody(4, onB))
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].listFail = false
	tc.hotels["b"].mu.Unlock()
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	if held, _ := memHeld(tc, "b"); held != 24 {
		t.Fatalf("after the list: held %d, want 24", held)
	}
	tc.room(t, "key1", memBody(8, onB)) // exactly fills 32
	wantNoRoom(t, tc, memBody(4, onB))
}

func TestHealthMachineRAMIsTheMemTotal(t *testing.T) {
	tc := newChain(t)
	f := tc.hotels["b"]
	f.mu.Lock()
	f.healthMachine = map[string]any{"ram_gib": 125.7}
	f.mu.Unlock()
	h := tc.b.hotelByID("b")
	tc.b.syncHotel(context.Background(), h)
	setHotel(tc, "b", func(h *hotel) {
		if h.memTotalGiB != 125.7 {
			t.Fatalf("memTotalGiB %v, want 125.7", h.memTotalGiB)
		}
	})
	// An answer without the block keeps the last reading.
	f.mu.Lock()
	f.healthMachine = nil
	f.mu.Unlock()
	tc.b.syncHotel(context.Background(), h)
	setHotel(tc, "b", func(h *hotel) {
		if h.memTotalGiB != 125.7 {
			t.Fatalf("after an answer without machine: memTotalGiB %v, want 125.7", h.memTotalGiB)
		}
	})
}

func TestCapacityFreeRoomsFollowTheMemoryRule(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setMemRule(tc, "b", 40, 8) // 32 GiB: 8 rooms of the 4 GiB default
	free := func() (reported, admissible int) {
		setHotel(tc, "b", func(h *hotel) {
			now := time.Now()
			reported, admissible = tc.b.reportedFree(h, now), tc.b.admissibleFree(h, now)
		})
		return
	}
	if r, a := free(); r != min(a, 8) || a == 0 {
		t.Fatalf("free_rooms %d (slots free %d), want min(slots, 8)", r, a)
	}
	tc.room(t, "key1", memBody(16, onB))
	tc.room(t, "key1", memBody(16, onB))
	if r, a := free(); r != 0 || a == 0 {
		t.Fatalf("memory full: free_rooms %d (slots free %d), want 0", r, a)
	}
}

func TestMemAdmitConfigChecked(t *testing.T) {
	for _, bad := range []float64{-1, math.NaN(), 1025} {
		if checkMemAdmitConfig(&bad) == nil {
			t.Fatalf("mem_admit_headroom_gib %v accepted", bad)
		}
	}
	for _, ok := range []float64{0, 8, 1024} {
		if err := checkMemAdmitConfig(&ok); err != nil {
			t.Fatal(err)
		}
	}
	if checkMemAdmitConfig(nil) != nil {
		t.Fatal("absent refused")
	}
}

func TestReloadSetsAndRemovesTheMemHeadroom(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	live := func() *float64 {
		rg.b.mu.Lock()
		defer rg.b.mu.Unlock()
		return rg.b.hotelByID("h1").cfg.MemAdmitHeadroomGiB
	}
	c.Hotels[0].MemAdmitHeadroomGiB = pctp(8)
	code, doc := rg.reload(c, "operator-key")
	if code != 200 {
		t.Fatalf("reload code = %d %v, want 200", code, doc)
	}
	if got, _ := doc["hotels_mem_admit_changed"].([]any); len(got) != 1 || got[0] != "h1" {
		t.Fatalf("hotels_mem_admit_changed = %v, want [h1]", doc["hotels_mem_admit_changed"])
	}
	if p := live(); p == nil || *p != 8 {
		t.Fatalf("live headroom %v, want 8", p)
	}
	c.Hotels[0].MemAdmitHeadroomGiB = nil
	if code, doc := rg.reload(c, "operator-key"); code != 200 {
		t.Fatalf("removal reload = %d %v", code, doc)
	}
	if p := live(); p != nil {
		t.Fatalf("live headroom %v after removal, want nil", *p)
	}
}
