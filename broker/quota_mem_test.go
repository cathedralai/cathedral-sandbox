package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// Memory admission by the hotel's own quota (quota_mem.go).

// setMemQuota makes hotel id's /v1/quota answer a memory quota of gib.
func setMemQuota(tc *testChain, id string, gib int) {
	f := tc.hotels[id]
	f.mu.Lock()
	f.memQuota = &gib
	f.mu.Unlock()
}

func memQuotaOn(tc *testChain, id string) {
	setHotel(tc, id, func(h *hotel) { h.cfg.MemQuotaAdmit = true })
}

// syncQuota runs one sync step of hotel id, as the sync loop does.
func syncQuota(tc *testChain, id string) {
	tc.b.syncHotel(context.Background(), tc.b.hotelByID(id))
}

func memBody(gib int, hotels ...string) map[string]any {
	body := map[string]any{"image": "alpine:3.20", "resources": map[string]any{"vcpu": 1, "memory_gib": gib}}
	if len(hotels) > 0 {
		body["hotels"] = hotels
	}
	return body
}

// wantMemRefused creates body and wants 429 no_free_rooms with quota_mem_full
// in the reason, and no create sent to any hotel.
func wantMemRefused(t *testing.T, tc *testChain, body map[string]any) {
	t.Helper()
	// Immediate refusal test with no rooms ending: disable create_hold.
	noCreateHold(tc)
	before := createsOn(tc)
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", body)
	reason, _ := doc["reason"].(map[string]any)
	if status != 429 || errCode(doc) != "no_free_rooms" || reason["quota_mem_full"] != 1.0 {
		t.Fatalf("want 429 no_free_rooms with quota_mem_full 1, got %d %v", status, doc)
	}
	after := createsOn(tc)
	for id, n := range after {
		if n != before[id] {
			t.Fatalf("a refused create reached hotel %s: %v -> %v", id, before, after)
		}
	}
}

func opEntry(t *testing.T, tc *testChain, id string) map[string]any {
	t.Helper()
	_, cat := tc.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	e, ok := catalogEntry(cat, id)
	if !ok {
		t.Fatalf("hotel %s not in the operator capacity: %v", id, cat)
	}
	return e
}

func guestListFree(t *testing.T, tc *testChain, id string) any {
	t.Helper()
	_, doc := tc.call(t, "key1", "GET", "/v1/broker/hotels", nil)
	e, _ := catalogEntry(doc, id)
	return e["free_rooms"]
}

func wantBySize(t *testing.T, e map[string]any, want map[string]float64) {
	t.Helper()
	by, _ := e["free_rooms_by_mem_gib"].(map[string]any)
	for k, v := range want {
		if by[k] != v {
			t.Fatalf("free_rooms_by_mem_gib %v, want %v", by, want)
		}
	}
}

// The chi-ur shape of 4 Dec 2026: a 64 GiB memory quota, 8 GiB rooms, many
// free slots. The ninth room is refused by the broker, not sent to be
// refused by the hotel; a delete frees one room again.
func TestMemQuotaStopsCreatesAtTheHotelQuota(t *testing.T) {
	tc := newChain(t)
	setMemQuota(tc, "b", 64)
	memQuotaOn(tc, "b")
	syncQuota(tc, "b")
	var ids []string
	for i := 0; i < 8; i++ {
		id := tc.room(t, "key1", memBody(8, "b"))
		if hotelOf(id) != "b" {
			t.Fatalf("room %d on %s, want b", i, id)
		}
		ids = append(ids, id)
	}
	// No read since the creates: the broker's holds alone refuse the ninth.
	wantMemRefused(t, tc, memBody(8, "b"))
	syncQuota(tc, "b") // the hotel's usage now says 64 of 64
	wantMemRefused(t, tc, memBody(8, "b"))
	wantMemRefused(t, tc, memBody(2, "b"))
	e := opEntry(t, tc, "b")
	if e["free_rooms"] != 0.0 || e["quota_mem_gib"] != 64.0 || e["quota_mem_used_gib"] != 64.0 || e["quota_mem_free_gib"] != 0.0 || e["quota_mem_held_gib"] != 0.0 || e["mem_quota_admit"] != true {
		t.Fatalf("operator readback: %v", e)
	}
	wantBySize(t, e, map[string]float64{"2": 0, "4": 0, "8": 0, "16": 0})
	if e["slots"] != 100.0 {
		t.Fatalf("slots %v: the test needs free slots", e["slots"])
	}
	if f := guestListFree(t, tc, "b"); f != 0.0 {
		t.Fatalf("guest hotel list free_rooms %v, want 0", f)
	}
	// Other hotels have no rule: an unpinned create still lands there.
	if id := tc.room(t, "key1", memBody(8)); hotelOf(id) == "b" {
		t.Fatalf("unpinned room on b: %s", id)
	}

	if status, doc := tc.call(t, "key1", "DELETE", "/v1/sandboxes/"+ids[0], nil); status != 204 {
		t.Fatalf("delete: %d %v", status, doc)
	}
	syncQuota(tc, "b")
	if f := guestListFree(t, tc, "b"); f != 2.0 {
		t.Fatalf("after a delete: guest list free_rooms %v, want 2 (8 GiB in 4 GiB rooms)", f)
	}
	tc.room(t, "key1", memBody(8, "b"))
	wantMemRefused(t, tc, memBody(8, "b"))
}

// Off, the default: slots alone, as before, and the readback still shows the
// quota so an operator can compare before turning it on.
func TestMemQuotaOffKeepsSlotPlacement(t *testing.T) {
	tc := newChain(t)
	setMemQuota(tc, "b", 64)
	syncQuota(tc, "b")
	for i := 0; i < 9; i++ {
		tc.room(t, "key1", memBody(8, "b"))
	}
	syncQuota(tc, "b")
	e := opEntry(t, tc, "b")
	if e["mem_quota_admit"] != false || e["quota_mem_free_gib"] != -8.0 || e["free_rooms"] != 91.0 {
		t.Fatalf("operator readback with the rule off: %v", e)
	}
	wantBySize(t, e, map[string]float64{"2": 91, "4": 91, "8": 91, "16": 91})
}

// A room's size decides: an 8 GiB create skips a hotel with 4 GiB left while
// a 4 GiB create still lands there.
func TestMemQuotaPlacesBySize(t *testing.T) {
	tc := newChain(t)
	setMemQuota(tc, "b", 12)
	memQuotaOn(tc, "b")
	syncQuota(tc, "b")
	tc.room(t, "key1", memBody(8, "b"))
	wantMemRefused(t, tc, memBody(8, "b"))
	e := opEntry(t, tc, "b")
	if e["free_rooms"] != 1.0 || e["quota_mem_held_gib"] != 8.0 || e["quota_mem_free_gib"] != 4.0 {
		t.Fatalf("after one 8 GiB room: %v", e)
	}
	wantBySize(t, e, map[string]float64{"2": 2, "4": 1, "8": 0, "16": 0})
	tc.room(t, "key1", memBody(4, "b"))
	wantMemRefused(t, tc, memBody(2, "b"))
	// No resources: the hotel default, 4 GiB.
	setMemQuota(tc, "b", 16)
	syncQuota(tc, "b")
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	wantMemRefused(t, tc, memBody(1, "b"))
}

// No good read (none yet, a failed one, an answer without memory, or one
// too old) and that hotel takes no room; the others keep placing.
func TestMemQuotaWithoutAGoodReadRefusesOnlyThatHotel(t *testing.T) {
	tc := newChain(t)
	memQuotaOn(tc, "b")
	wantMemRefused(t, tc, memBody(4, "b")) // no read yet
	syncQuota(tc, "b")                     // an answer without limits.memory_gib
	wantMemRefused(t, tc, memBody(4, "b"))
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].quotaFail = true
	tc.hotels["b"].mu.Unlock()
	syncQuota(tc, "b")
	wantMemRefused(t, tc, memBody(4, "b"))
	for i := 0; i < 6; i++ {
		if id := tc.room(t, "key1", memBody(4)); hotelOf(id) == "b" {
			t.Fatalf("a room landed on b with no quota read: %s", id)
		}
	}
	if e := opEntry(t, tc, "b"); e["free_rooms"] != 0.0 || e["quota_mem_free_gib"] != nil || e["quota_mem_gib"] != nil {
		t.Fatalf("readback with no read: %v", e)
	}

	// A good read, then failed ones: the good one holds until it is too old.
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].quotaFail = false
	tc.hotels["b"].mu.Unlock()
	setMemQuota(tc, "b", 64)
	syncQuota(tc, "b")
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].quotaFail = true
	tc.hotels["b"].mu.Unlock()
	syncQuota(tc, "b")
	tc.room(t, "key1", memBody(4, "b"))
	setHotel(tc, "b", func(h *hotel) { h.quotaMem.asked = h.quotaMem.asked.Add(-quotaMemStale - time.Second) })
	wantMemRefused(t, tc, memBody(4, "b"))
}

// Memory the room list does not show (a room being deleted) is in the
// hotel's usage, so it counts.
func TestMemQuotaCountsMemoryTheBrokerDoesNotHold(t *testing.T) {
	tc := newChain(t)
	setMemQuota(tc, "b", 64)
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].memHidden = 56
	tc.hotels["b"].mu.Unlock()
	memQuotaOn(tc, "b")
	syncQuota(tc, "b")
	wantMemRefused(t, tc, memBody(16, "b"))
	tc.room(t, "key1", memBody(8, "b"))
	wantMemRefused(t, tc, memBody(2, "b"))
}

// Creates at once on one hotel hold their memory from pick: two fit, two
// are refused, and the hotel gets exactly two.
func TestMemQuotaHoldsConcurrentCreates(t *testing.T) {
	tc := newChain(t)
	noCreateHold(tc)
	setMemQuota(tc, "b", 16)
	tc.hotels["b"].createDelay = 300 * time.Millisecond
	memQuotaOn(tc, "b")
	syncQuota(tc, "b")
	var mu sync.Mutex
	got := map[int]int{}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", memBody(8, "b"))
			mu.Lock()
			got[status]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if got[202] != 2 || got[429] != 2 || createsOn(tc)["b"] != 2 {
		t.Fatalf("statuses %v, creates on b %d; want 2 rooms and 2 refusals", got, createsOn(tc)["b"])
	}
}

// A create answered after a quota read was asked is not in that read: it
// counts until a read asked after its answer (the read and the create race).
func TestMemQuotaHeldUntilAReadAskedAfterTheAnswer(t *testing.T) {
	h := &hotel{cfg: hotelConfig{MemQuotaAdmit: true}}
	t0 := time.Now()
	ms := time.Millisecond
	limit := map[string]float64{"memory_gib": 16}
	used := func(g float64) map[string]float64 { return map[string]float64{"memory_gib": g} }
	h.noteQuotaMem(limit, used(0), true, t0, t0)
	h.holdCreate(placement{memGiB: 8}, 1) // picked
	if n := h.capByMemQuota(5, 8, t0); n != 1 {
		t.Fatalf("one 8 GiB create in flight: %d rooms, want 1", n)
	}
	h.holdCreate(placement{memGiB: 8}, -1)
	h.noteMemSent(8, t0.Add(2*ms)) // answered
	// Asked before the answer: the hotel may not have had the room yet.
	h.noteQuotaMem(limit, used(0), true, t0.Add(1*ms), t0.Add(3*ms))
	if n := h.capByMemQuota(5, 8, t0.Add(3*ms)); n != 1 || h.quotaMemHeld() != 8 {
		t.Fatalf("read asked before the answer: %d rooms, held %d; want 1 and 8", n, h.quotaMemHeld())
	}
	// Asked after the answer: the room is in usage and the hold ends.
	h.noteQuotaMem(limit, used(8), true, t0.Add(4*ms), t0.Add(5*ms))
	if n := h.capByMemQuota(5, 8, t0.Add(5*ms)); n != 1 || h.quotaMemHeld() != 0 || len(h.memSent) != 0 {
		t.Fatalf("read asked after the answer: %d rooms, held %d, sent %v", n, h.quotaMemHeld(), h.memSent)
	}
	// A failed read keeps the last good one.
	h.noteQuotaMem(nil, nil, false, t0.Add(6*ms), t0.Add(7*ms))
	if n := h.capByMemQuota(5, 4, t0.Add(7*ms)); n != 2 {
		t.Fatalf("after a failed read: %d rooms of 4 GiB, want 2", n)
	}
	// Off: no cap at all.
	h.cfg.MemQuotaAdmit = false
	if n := h.capByMemQuota(5, 16, t0.Add(7*ms)); n != 5 {
		t.Fatalf("rule off: %d, want 5", n)
	}
}

func TestReloadSetsAndClearsMemQuotaAdmit(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	on := func() bool {
		rg.b.mu.Lock()
		defer rg.b.mu.Unlock()
		return rg.b.hotelByID("h1").cfg.MemQuotaAdmit
	}
	for _, want := range []bool{true, false} {
		c.Hotels[0].MemQuotaAdmit = want
		code, doc := rg.reload(c, "operator-key")
		got, _ := doc["hotels_mem_quota_admit_changed"].([]any)
		if code != 200 || len(got) != 1 || got[0] != "h1" || on() != want {
			t.Fatalf("reload to %v: %d %v, live %v", want, code, doc, on())
		}
	}
}

// A pool create is a new room: the memory quota is read again just before
// it is sent, as the disk rule is.
func TestPoolCreateRechecksMemQuotaBeforeItIsSent(t *testing.T) {
	for _, c := range []struct {
		limit float64
		want  int
	}{{0, 0}, {1024, 1}} {
		pc := newPoolChain(t, []string{"a"}, func(c *config) { c.Hotels[0].MemQuotaAdmit = true })
		f := pc.hotels["a"]
		h := pc.b.hotelByID("a")
		pc.up("a")
		pc.target(1)
		pc.b.mu.Lock()
		h.quotaMem = quotaMemRead{ok: true, limit: 1024, asked: time.Now()}
		pc.b.mu.Unlock()
		w := pc.b.poolPlan(h)
		if w == nil || w.create == nil {
			t.Fatal("the plan made no create")
		}
		pc.b.mu.Lock()
		h.quotaMem = quotaMemRead{ok: true, limit: c.limit, asked: time.Now()} // the quota as it is at dispatch
		pc.b.mu.Unlock()
		pc.b.poolCreate(context.Background(), h, *w.create, w.att)
		if n := len(f.creates()); n != c.want {
			t.Fatalf("quota %v GiB: %d pool creates, want %d", c.limit, n, c.want)
		}
		pc.b.mu.Lock()
		held := h.quotaMemHeld()
		pc.b.mu.Unlock()
		if c.want == 1 && held == 0 {
			t.Fatal("a sent pool create holds no memory until the next quota read")
		}
	}
}

// Only a create that may have a room holds memory after its answer: a 4xx
// refusal or a create never sent holds none (codex review of #974).
func TestMemQuotaRefusedCreateHoldsNoMemory(t *testing.T) {
	for _, c := range []struct {
		status int
		err    error
		want   bool
	}{{202, nil, true}, {200, nil, true}, {502, nil, true}, {504, nil, true}, {0, errors.New("reply lost"), true},
		{429, nil, false}, {400, nil, false}, {409, nil, false}, {0, errHotelBusy, false}, {0, errCreateDeadline, false}} {
		if got := createMayHoldRoom(c.status, c.err); got != c.want {
			t.Fatalf("createMayHoldRoom(%d, %v) = %v, want %v", c.status, c.err, got, c.want)
		}
	}

	tc := newChain(t)
	setMemQuota(tc, "b", 8)
	memQuotaOn(tc, "b")
	syncQuota(tc, "b")
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].createFail = 400
	tc.hotels["b"].mu.Unlock()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", memBody(8, "b")); status != 400 {
		t.Fatalf("refused create: %d %v", status, doc)
	}
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].createFail = 0
	tc.hotels["b"].mu.Unlock()
	tc.room(t, "key1", memBody(8, "b")) // no read since: the refusal held nothing
	wantMemRefused(t, tc, memBody(8, "b"))
}

// The pool plan skips a key the memory quota cannot take, so a smaller key
// that fits still fills (codex review of #974).
func TestPoolPlanSkipsAKeyTooBigForTheMemoryQuota(t *testing.T) {
	lfm, _ := templateByName("lfm3-1.7b")
	pc := newPoolChain(t, []string{"a"}, func(c *config) {
		c.Hotels[0].MemQuotaAdmit = true
		c.ReadyRooms.Keys = []readyRoomKeyEntry{{Template: "lfm3-1.7b"}, {Template: "node-22"}} // lfm3 first on a tie
	})
	h := pc.b.hotelByID("a")
	pc.up("a")
	waitFor(t, "lfm3 image warm", func() bool {
		pc.sync("a")
		pc.b.mu.Lock()
		defer pc.b.mu.Unlock()
		return h.warm[lfm.Image]
	})
	st, doc := pc.operator("PUT", "/v1/broker/ready-rooms", map[string]any{"per_hotel": map[string]int{"node-22": 1, "lfm3-1.7b": 1},
		"refill_per_second": 4, "refill_during_claims": 1, "reserve_share": 0.25})
	if st != 200 {
		t.Fatalf("PUT: %d %v", st, doc)
	}
	pc.b.mu.Lock()
	for i := range pc.b.pool.keys {
		if k := &pc.b.pool.keys[i]; k.name == "lfm3-1.7b" {
			k.resources = map[string]any{"vcpu": 2, "memory_gib": 8, "disk_gib": 10} // an 8 GiB key here
		}
	}
	h.quotaMem = quotaMemRead{ok: true, limit: 4, asked: time.Now()} // 4 GiB left
	pc.b.mu.Unlock()
	w := pc.b.poolPlan(h)
	if w == nil || w.create == nil || w.create.name != "node-22" {
		t.Fatalf("plan %+v, want a node-22 create\n%s", w, pc.debug("a"))
	}
}

// A failed create that started its room, whose reap fails, leaves a room the
// broker never adopts (recordedLeftover). The hotel's usage counts it, so it
// keeps its memory after the create's own hold ends (#969 Codex P1).
func TestMemQuotaCountsALeftoverOfAFailedCreate(t *testing.T) {
	tc := newChain(t)
	setMemQuota(tc, "b", 16)
	memQuotaOn(tc, "b")
	syncQuota(tc, "b")
	f := tc.hotels["b"]
	f.mu.Lock()
	f.createFail, f.createFailAfterStart, f.roomDeleteFail = 500, true, 503
	f.mu.Unlock()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", memBody(8, "b")); status != 500 {
		t.Fatalf("create on a failing b: %d %v", status, doc)
	}
	f.mu.Lock()
	f.createFail, f.createFailAfterStart = 0, false
	left := len(f.rooms)
	f.mu.Unlock()
	if left != 1 {
		t.Fatalf("b holds %d rooms; want the failed create's room (its reap failed)", left)
	}
	setHotel(tc, "b", func(h *hotel) {
		if held := h.quotaMemHeld(); held != 8 {
			t.Fatalf("before a read: held %d GiB, want the lost create's 8", held)
		}
		h.backoffUntil = time.Time{} // the 500 rested b
	})
	syncQuota(tc, "b") // asked after the answer: the create's hold ends, usage has the leftover
	setHotel(tc, "b", func(h *hotel) {
		if len(h.rooms) != 0 || h.quotaMemHeld() != 0 || h.quotaMem.usage != 8 {
			t.Fatalf("after the read: %d rooms adopted, held %d, usage %v; want 0, 0, 8", len(h.rooms), h.quotaMemHeld(), h.quotaMem.usage)
		}
		h.backoffUntil = time.Time{}
	})
	tc.room(t, "key1", memBody(8, "b")) // 16 less the leftover's 8
	wantMemRefused(t, tc, memBody(8, "b"))
}
