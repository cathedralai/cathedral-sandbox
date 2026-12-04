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

// The hotel's memory quota (mem_admit.go).

// setQuota makes hotel id answer /v1/quota with a memory limit and use, and
// runs one sync pass so the broker reads it.
func setQuota(tc *testChain, id string, limitGiB, usedGiB float64) {
	f := tc.hotels[id]
	f.mu.Lock()
	f.quotaDoc = map[string]any{
		"limits": map[string]any{"running_sandboxes": 16, "vcpu": 96, "memory_gib": limitGiB},
		"usage":  map[string]any{"running_sandboxes": 0, "vcpu": 0, "memory_gib": usedGiB},
	}
	f.mu.Unlock()
	tc.b.syncHotel(context.Background(), tc.b.hotelByID(id))
}

// chi-ur on 4 Dec 2026: a 64 GiB quota (16 slots x 4 GiB) holds 8 desktops of
// 8 GiB. The ninth went to the hotel and came back 429 while the broker
// counted 8 free slots; now no create is sent and the capacity shows 0.
func TestQuotaRuleStopsDesktopsWhereTheHotelQuotaIsFull(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setQuota(tc, "b", 64, 0)
	for i := 0; i < 8; i++ {
		if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", memBody(8, onB)); status != 202 {
			t.Fatalf("desktop %d of 8 GiB on b: %d %v", i+1, status, doc)
		}
	}
	wantNoRoom(t, tc, memBody(8, onB))
	wantNoRoom(t, tc, memBody(4, onB))
	setHotel(tc, "b", func(h *hotel) {
		now := time.Now()
		if sf := tc.b.slotFreeIn(h, now, nil); sf == 0 {
			t.Fatalf("slots free %d: the test needs free slots", sf)
		}
		if f := tc.b.reportedFree(h, now); f != 0 {
			t.Fatalf("free_rooms %d with the quota full, want 0", f)
		}
		for size, n := range tc.b.memFreeRoomsBySize(h, tc.b.slotFreeIn(h, now, nil)) {
			if n != 0 {
				t.Fatalf("free_rooms_by_size[%s] = %d with the quota full, want 0", size, n)
			}
		}
	})
	// The next read, with the hotel's own count, keeps the hotel full.
	setQuota(tc, "b", 64, 64)
	wantNoRoom(t, tc, memBody(8, onB))
	// Other hotels have no quota reading: an unpinned desktop goes there.
	if id := tc.room(t, "key1", memBody(8, nil)); strings.HasPrefix(id, "b.") {
		t.Fatalf("desktop %q placed on b past its quota", id)
	}
}

// Use the broker does not list (another key's rooms, a room made after the
// list) counts from the quota's own usage.
func TestQuotaRuleCountsTheHotelsUsage(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setQuota(tc, "b", 64, 56)
	tc.room(t, "key1", memBody(8, onB)) // 56 + 8 = 64
	wantNoRoom(t, tc, memBody(2, onB))
	setHotel(tc, "b", func(h *hotel) {
		if free, ok := h.quotaMemFree(); !ok || free != 0 {
			t.Fatalf("quota free %v ok %v, want 0 true", free, ok)
		}
	})
}

// No reading, a failed read or an answer without the memory limit: the rule
// is off and only the slots bind, as before.
func TestQuotaRuleOffWithoutAReading(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	for i := 0; i < 10; i++ { // 80 GiB, no quota read: placed
		if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", memBody(8, onB)); status != 202 {
			t.Fatalf("room %d with no quota reading: %d %v", i+1, status, doc)
		}
	}
	setQuota(tc, "b", 64, 80) // the hotel's count of those rooms
	wantNoRoom(t, tc, memBody(8, onB))
	setHotel(tc, "b", func(h *hotel) { h.noteQuotaMem(nil, nil, false) }) // a failed read
	tc.room(t, "key1", memBody(8, onB))
	setHotel(tc, "b", func(h *hotel) {
		h.noteQuotaMem(map[string]float64{"vcpu": 96}, map[string]float64{"memory_gib": 1}, true) // no memory limit
		if _, ok := h.quotaMemFree(); ok {
			t.Fatal("an answer without limits.memory_gib turned the rule on")
		}
		h.noteQuotaMem(map[string]float64{"memory_gib": math.Inf(1)}, nil, true)
		if _, ok := h.quotaMemFree(); ok {
			t.Fatal("an infinite limit turned the rule on")
		}
	})
}

// free_rooms_by_size counts each size against the smaller of the slots and
// the memory; with the limit rule on too, the smaller free memory wins.
func TestCapacityFreeRoomsBySize(t *testing.T) {
	tc := newChain(t)
	setQuota(tc, "b", 64, 40) // 24 GiB left
	var sf int
	var got map[string]int
	var reported int
	read := func() {
		setHotel(tc, "b", func(h *hotel) {
			now := time.Now()
			sf = tc.b.slotFreeIn(h, now, nil)
			got = tc.b.memFreeRoomsBySize(h, sf)
			reported = tc.b.reportedFree(h, now)
		})
	}
	read()
	want := map[string]int{"2": min(sf, 12), "4": min(sf, 6), "8": min(sf, 3), "16": min(sf, 1)}
	for k, n := range want {
		if got[k] != n {
			t.Fatalf("by size %v, want %v (slots free %d)", got, want, sf)
		}
	}
	if reported != got["4"] {
		t.Fatalf("free_rooms %d, want the 4 GiB count %d", reported, got["4"])
	}
	setMemRule(tc, "b", 20, 4) // 16 GiB under the limit rule: smaller than the quota's 24
	read()
	if got["8"] != min(sf, 2) || got["16"] != min(sf, 1) || got["4"] != min(sf, 4) {
		t.Fatalf("with both rules: by size %v (slots free %d), want 4 GiB %d, 8 GiB %d", got, sf, min(sf, 4), min(sf, 2))
	}
	// The hotel readback shows the quota.
	setHotel(tc, "b", func(h *hotel) {
		d := map[string]any{}
		memAdmitDoc(h, d)
		if d["quota_mem_gib"] != 64.0 || d["quota_mem_used_gib"] != 40.0 || d["quota_mem_free_gib"] != 24.0 {
			t.Fatalf("readback %v", d)
		}
	})
}

// Codex on 833ac8c6: a room a failed create left behind is not in h.rooms,
// but it holds memory until it is removed.
func TestMemRuleCountsALeftoverRoomTheHotelLists(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setMemRule(tc, "b", 40, 8) // 32 GiB
	f := tc.hotels["b"]
	f.mu.Lock()
	f.rooms = append(f.rooms, map[string]any{"id": "sbx_left", "state": "running",
		"labels": map[string]any{batchLabel: "lost-1", guestLabel: "g1"}, "resources": map[string]any{"memory_gib": 16}})
	f.mu.Unlock()
	setHotel(tc, "b", func(h *hotel) { h.unreaped = map[string]*unreapedBatch{"lost-1": {guest: "g1", busy: true}} })
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	if held, _ := memHeld(tc, "b"); held != 16 {
		t.Fatalf("held %d with a 16 GiB leftover listed, want 16", held)
	}
	tc.room(t, "key1", memBody(16, onB)) // 16 + 16 = 32
	wantNoRoom(t, tc, memBody(4, onB))
	// Removed: the next list frees its memory.
	f.mu.Lock()
	f.rooms = f.rooms[1:]
	f.mu.Unlock()
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	tc.room(t, "key1", memBody(16, onB))
}

// Codex on 833ac8c6: the guest hotel list offers no room the memory rules
// refuse.
func TestGuestHotelListFollowsTheMemoryRules(t *testing.T) {
	tc := newChain(t)
	setQuota(tc, "b", 64, 64)
	if row := capacityRow(t, tc, "key1", "/v1/broker/hotels", "b"); row["free_rooms"] != float64(0) {
		t.Fatalf("/v1/broker/hotels b free_rooms %v with the quota full, want 0", row["free_rooms"])
	}
	setQuota(tc, "b", 64, 56)
	if row := capacityRow(t, tc, "key1", "/v1/broker/hotels", "b"); row["free_rooms"] == float64(0) {
		t.Fatalf("/v1/broker/hotels b free_rooms 0 with 8 GiB left, want 2 or the slots")
	}
}
