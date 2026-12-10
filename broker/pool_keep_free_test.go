package main

// Tests of pool_keep_free_mem_gib: create refusal before crossing the keep-free
// line, partial oldest-first release on external memory pressure, clean recovery
// without sawtoothing, and fail-safe handling when memory is unchecked or
// unreadable.

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func addCustomerRooms(f *fakePoolHotel, prefix string, count int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, 0, count)
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("%s-%d", prefix, i+1)
		f.rooms[id] = &fakePoolRoom{
			id:      id,
			labels:  map[string]string{guestLabel: "g1"},
			expires: time.Now().Add(time.Hour),
		}
		ids = append(ids, id)
	}
	return ids
}

func deleteFakeRooms(f *fakePoolHotel, ids ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		delete(f.rooms, id)
	}
}

// ageVanishedRooms pushes stDeleting rooms past the 2 s vanishing window so
// the next sync drops them from h.rooms immediately.
func ageVanishedRooms(pc *poolChain, hotelID string) {
	pc.b.mu.Lock()
	defer pc.b.mu.Unlock()
	h := pc.b.hotelByID(hotelID)
	old := time.Now().Add(-10 * time.Second)
	for _, rm := range h.rooms {
		if rm.state == stDeleting {
			rm.vanished = old
		}
		if rm.state == stRunning {
			rm.since = old
		}
	}
}

func readyIDsLocked(pc *poolChain, hotelID string) []string {
	pc.b.mu.Lock()
	defer pc.b.mu.Unlock()
	ph := pc.b.pool.hotel(hotelID)
	var ids []string
	for _, pr := range sortedPoolRooms(ph) {
		if pr.state == poolReady {
			ids = append(ids, pr.hid)
		}
	}
	return ids
}

// Refuse before crossing line: RAM 64 GiB, reserve 0, keep-free 32 GiB, 4 GiB
// rooms, target 50 -> creates stop cleanly at 8 rooms (free == 32 GiB) with
// zero rooms wiped and no sawtooth.
func TestKeepFreeRefusesCreateBeforeCrossingLine(t *testing.T) {
	reserve, keep := 0.0, 32.0
	pc := newPoolChain(t, []string{"a"}, func(c *config) {
		c.Hotels[0].RAMGiB = 64
		c.Hotels[0].MemLimitReserveGiB = &reserve
		c.Hotels[0].PoolKeepFreeMemGiB = &keep
	})
	pc.up("a")
	pc.target(50)

	// Step well past the 8 rooms that fit above keep-free.
	pc.steps("a", 25)

	c := pc.counts("a")
	if c.ready != 8 || c.stale != 0 || c.creating != 0 {
		t.Fatalf("after 25 steps: counts %+v, want 8 ready, 0 stale, 0 creating", c)
	}
	if n := len(pc.hotels["a"].creates()); n != 8 {
		t.Fatalf("total creates %d, want 8 (must stop before crossing keep-free)", n)
	}
	if n := len(pc.hotels["a"].roomDeletes()); n != 0 {
		t.Fatalf("total deletes %d, want 0 (must never sawtooth)", n)
	}

	pc.b.mu.Lock()
	h := pc.b.hotelByID("a")
	free, ok := poolKeepFreeGiB(h, time.Now())
	pc.b.mu.Unlock()
	if !ok || free != 32 {
		t.Fatalf("poolKeepFreeGiB = (%v, %v), want (32, true)", free, ok)
	}

	_, doc := pc.operator("GET", "/v1/broker/ready-rooms", nil)
	v := doc["hotels"].(map[string]any)["a"].(map[string]any)
	if v["pool_creates"] != false {
		t.Fatalf("pool_creates = %v, want false at keep-free line", v["pool_creates"])
	}
	if why, _ := v["why_no_creates"].(string); !strings.Contains(why, "keep-free memory") {
		t.Fatalf("why_no_creates = %q, want keep-free memory refusal", why)
	}
}

// Partial release (oldest first): keep=32, free=24 (5 ready rooms of 4 GiB +
// 20 GiB of customer rooms on a 64 GiB hotel) -> only the 2 oldest ready rooms
// are released to recover 8 GiB back to 32 GiB; the 3 newest stay ready, even
// across repeated steps before the next sync, and quarantined / claiming /
// customer rooms are never touched.
func TestKeepFreePartialReleaseOldestFirst(t *testing.T) {
	t.Run("releases only enough oldest ready rooms", func(t *testing.T) {
		reserve, keep := 0.0, 32.0
		pc := newPoolChain(t, []string{"a"}, func(c *config) {
			c.Hotels[0].RAMGiB = 64
			c.Hotels[0].MemLimitReserveGiB = &reserve
			c.Hotels[0].PoolKeepFreeMemGiB = &keep
		})
		f := pc.hotels["a"]
		pc.up("a")
		pc.target(5)
		pc.steps("a", 8)
		if c := pc.counts("a"); c.ready != 5 {
			t.Fatalf("initial ready = %d, want 5", c.ready)
		}

		// Assign deterministic oldest-to-newest timestamps to the 5 ready rooms.
		order := readyIDsLocked(pc, "a")
		if len(order) != 5 {
			t.Fatalf("ready ids %v, want 5", order)
		}
		base := time.Now().Add(-time.Hour)
		pc.b.mu.Lock()
		ph := pc.b.pool.hotel("a")
		for i, id := range order {
			ph.rooms[id].since = base.Add(time.Duration(i) * time.Minute)
		}
		pc.b.mu.Unlock()

		// Add 5 customer rooms (20 GiB): total 40 GiB held -> 24 GiB free (< 32 GiB).
		addCustomerRooms(f, "cust", 5)
		pc.sync("a")

		pc.b.mu.Lock()
		freeBefore, okBefore := poolKeepFreeGiB(pc.b.hotelByID("a"), time.Now())
		pc.b.mu.Unlock()
		if !okBefore || freeBefore != 24 {
			t.Fatalf("before release: free = (%v, %v), want (24, true)", freeBefore, okBefore)
		}

		// Step once: must delete only the 2 oldest ready rooms (8 GiB reclaimed).
		pc.step("a")
		// Step 5 more times BEFORE syncing vanished rooms out: leaving memory
		// must prevent over-releasing the remaining 3 ready rooms.
		pc.steps("a", 5)

		dels := f.roomDeletes()
		if len(dels) != 2 {
			t.Fatalf("deletes = %d, want 2 (only oldest 2 ready rooms)", len(dels))
		}
		wantDeleted := map[string]bool{
			"/v1/sandboxes/" + order[0]: true,
			"/v1/sandboxes/" + order[1]: true,
		}
		for _, d := range dels {
			if !wantDeleted[d.path] {
				t.Fatalf("deleted %s, want only oldest two %v", d.path, order[:2])
			}
		}

		remain := readyIDsLocked(pc, "a")
		if len(remain) != 3 || remain[0] != order[2] || remain[1] != order[3] || remain[2] != order[4] {
			t.Fatalf("remaining ready = %v, want newest three %v", remain, order[2:])
		}

		// Age out the deleting rooms and sync: free returns to 32 GiB, no extra
		// deletes and no new creates.
		ageVanishedRooms(pc, "a")
		pc.sync("a")
		pc.steps("a", 5)

		pc.b.mu.Lock()
		freeAfter, okAfter := poolKeepFreeGiB(pc.b.hotelByID("a"), time.Now())
		pc.b.mu.Unlock()
		if !okAfter || freeAfter != 32 {
			t.Fatalf("after sync: free = (%v, %v), want (32, true)", freeAfter, okAfter)
		}
		if c := pc.counts("a"); c.ready != 3 || c.stale != 0 {
			t.Fatalf("after sync: counts %+v, want 3 ready, 0 stale", c)
		}
		if n := len(f.roomDeletes()); n != 2 {
			t.Fatalf("total deletes after sync = %d, want 2", n)
		}
	})

	t.Run("never touches quarantined claiming or customer rooms", func(t *testing.T) {
		reserve, keep := 0.0, 32.0
		pc := newPoolChain(t, []string{"a"}, func(c *config) {
			c.Hotels[0].RAMGiB = 64
			c.Hotels[0].MemLimitReserveGiB = &reserve
			c.Hotels[0].PoolKeepFreeMemGiB = &keep
		})
		f := pc.hotels["a"]
		pc.up("a")
		pc.target(6)
		pc.steps("a", 10)
		order := readyIDsLocked(pc, "a")
		if len(order) != 6 {
			t.Fatalf("initial ready = %d, want 6", len(order))
		}

		// Oldest room quarantined, second oldest claiming, remaining 4 ready.
		base := time.Now().Add(-time.Hour)
		pc.b.mu.Lock()
		ph := pc.b.pool.hotel("a")
		for i, id := range order {
			ph.rooms[id].since = base.Add(time.Duration(i) * time.Minute)
		}
		ph.rooms[order[0]].state, ph.rooms[order[0]].why = poolQuarantined, "bad receipt"
		ph.rooms[order[1]].state, ph.rooms[order[1]].why = poolQuarantined, "claiming"
		pc.b.mu.Unlock()

		// Add 4 customer rooms (16 GiB): 6 pool + 4 customer = 40 GiB -> free 24 (< 32).
		cust := addCustomerRooms(f, "cust", 4)
		pc.sync("a")

		pc.steps("a", 4)

		// Must release order[2] and order[3] (oldest ready rooms), never order[0], order[1], or customer rooms.
		dels := f.roomDeletes()
		if len(dels) != 2 {
			t.Fatalf("deletes = %d, want 2", len(dels))
		}
		wantDeleted := map[string]bool{
			"/v1/sandboxes/" + order[2]: true,
			"/v1/sandboxes/" + order[3]: true,
		}
		for _, d := range dels {
			if !wantDeleted[d.path] {
				t.Fatalf("deleted %s, want only ready rooms %v", d.path, order[2:4])
			}
		}

		pc.b.mu.Lock()
		qState, qWhy := ph.rooms[order[0]].state, ph.rooms[order[0]].why
		cState, cWhy := ph.rooms[order[1]].state, ph.rooms[order[1]].why
		pc.b.mu.Unlock()
		if qState != poolQuarantined || qWhy != "bad receipt" {
			t.Fatalf("quarantined room changed: %s %q", qState, qWhy)
		}
		if cState != poolQuarantined || cWhy != "claiming" {
			t.Fatalf("claiming room changed: %s %q", cState, cWhy)
		}
		f.mu.Lock()
		for _, id := range cust {
			if f.rooms[id] == nil {
				f.mu.Unlock()
				t.Fatalf("customer room %s was deleted", id)
			}
		}
		f.mu.Unlock()
	})
}

// Recovery: after customer rooms free memory again, the pool refills cleanly
// back to the keep-free line without sawtoothing.
func TestKeepFreeRecoveryRefillsCleanlyWithoutSawtooth(t *testing.T) {
	reserve, keep := 0.0, 32.0
	pc := newPoolChain(t, []string{"a"}, func(c *config) {
		c.Hotels[0].RAMGiB = 64
		c.Hotels[0].MemLimitReserveGiB = &reserve
		c.Hotels[0].PoolKeepFreeMemGiB = &keep
	})
	f := pc.hotels["a"]
	pc.up("a")
	pc.target(50)
	pc.steps("a", 12)
	if c := pc.counts("a"); c.ready != 8 {
		t.Fatalf("initial fill ready = %d, want 8", c.ready)
	}

	// Customer takes 3 rooms (12 GiB) -> free drops from 32 to 20 -> 3 oldest ready rooms released.
	cust := addCustomerRooms(f, "cust", 3)
	pc.sync("a")
	pc.steps("a", 5)
	ageVanishedRooms(pc, "a")
	pc.sync("a")
	if c := pc.counts("a"); c.ready != 5 {
		t.Fatalf("under pressure ready = %d, want 5", c.ready)
	}
	delsAfterPressure := len(f.roomDeletes())
	if delsAfterPressure != 3 {
		t.Fatalf("deletes under pressure = %d, want 3", delsAfterPressure)
	}

	// Customer finishes and deletes its rooms -> memory frees up.
	deleteFakeRooms(f, cust...)
	ageVanishedRooms(pc, "a")
	pc.sync("a") // marks vanished customer rooms stDeleting
	ageVanishedRooms(pc, "a")
	pc.sync("a") // drops vanished customer rooms from h.rooms

	// Pool refills cleanly back to 8 ready rooms (free == 32 GiB) with zero extra deletes.
	pc.steps("a", 20)
	if c := pc.counts("a"); c.ready != 8 || c.stale != 0 {
		t.Fatalf("after recovery: counts %+v, want 8 ready, 0 stale", c)
	}
	if n := len(f.roomDeletes()); n != delsAfterPressure {
		t.Fatalf("recovery caused extra deletes: got %d total, want %d", n, delsAfterPressure)
	}
	pc.b.mu.Lock()
	free, ok := poolKeepFreeGiB(pc.b.hotelByID("a"), time.Now())
	pc.b.mu.Unlock()
	if !ok || free != 32 {
		t.Fatalf("after recovery: free = (%v, %v), want (32, true)", free, ok)
	}
}

// Unchecked / restart / list failure safety: keep-free treats unreadable or
// unchecked memory as ok=false, so it refuses creates without wiping existing
// ready rooms, while customer limit admission still fails closed.
func TestKeepFreeUncheckedAndListFailureDoNotWipeReadyRooms(t *testing.T) {
	t.Run("roomsUnchecked listFail and zero RAMGiB never wipe ready rooms", func(t *testing.T) {
		reserve, keep := 0.0, 32.0
		pc := newPoolChain(t, []string{"a"}, func(c *config) {
			c.Hotels[0].RAMGiB = 64
			c.Hotels[0].MemLimitReserveGiB = &reserve
			c.Hotels[0].PoolKeepFreeMemGiB = &keep
		})
		f := pc.hotels["a"]
		pc.up("a")
		pc.target(5)
		pc.steps("a", 8)
		if c := pc.counts("a"); c.ready != 5 {
			t.Fatalf("initial ready = %d, want 5", c.ready)
		}

		// 1. roomsUnchecked = true: memLimitsFree returns (0, false), capByMemLimits
		// still fails closed (0), keep-free refuses creates and does NOT wipe ready rooms.
		pc.b.mu.Lock()
		h := pc.b.hotelByID("a")
		ph := pc.b.pool.hotel("a")
		h.roomsUnchecked = true
		_, lOK := h.memLimitsFree()
		capN := h.capByMemLimits(5, 4)
		_, kOK := poolKeepFreeGiB(h, time.Now())
		why := pc.b.poolCreateRefusalLocked(h, ph, time.Now())
		pc.b.mu.Unlock()
		if lOK || capN != 0 || kOK || why != "keep-free memory not readable" {
			t.Fatalf("roomsUnchecked: lOK=%v cap=%d kOK=%v why=%q", lOK, capN, kOK, why)
		}
		pc.steps("a", 5)
		if c := pc.counts("a"); c.ready != 5 || c.stale != 0 || len(f.roomDeletes()) != 0 {
			t.Fatalf("roomsUnchecked wiped pool: counts=%+v deletes=%d", c, len(f.roomDeletes()))
		}

		// Restore roomsUnchecked.
		pc.b.mu.Lock()
		h.roomsUnchecked = false
		pc.b.mu.Unlock()

		// 2. Room list failure (!h.listOK): keep-free returns ok=false, refuses
		// creates, and does NOT wipe ready rooms.
		f.set(func(f *fakePoolHotel) { f.listFail = true })
		pc.sync("a")
		pc.b.mu.Lock()
		listOK := h.listOK
		_, kOK = poolKeepFreeGiB(h, time.Now())
		why = pc.b.poolCreateRefusalLocked(h, ph, time.Now())
		pc.b.mu.Unlock()
		if listOK || kOK || why != "keep-free memory not readable" {
			t.Fatalf("listFail: listOK=%v kOK=%v why=%q", listOK, kOK, why)
		}
		pc.steps("a", 5)
		if c := pc.counts("a"); c.ready != 5 || c.stale != 0 || len(f.roomDeletes()) != 0 {
			t.Fatalf("listFail wiped pool: counts=%+v deletes=%d", c, len(f.roomDeletes()))
		}
		f.set(func(f *fakePoolHotel) { f.listFail = false })
		pc.sync("a")

		// 3. RAMGiB <= 0 with MemLimitReserveGiB set: unreadable, fails closed on
		// admission, does NOT wipe ready rooms.
		pc.b.mu.Lock()
		h.cfg.RAMGiB = 0
		_, lOK = h.memLimitsFree()
		capN = h.capByMemLimits(5, 4)
		_, kOK = poolKeepFreeGiB(h, time.Now())
		why = pc.b.poolCreateRefusalLocked(h, ph, time.Now())
		pc.b.mu.Unlock()
		if lOK || capN != 0 || kOK || why != "keep-free memory not readable" {
			t.Fatalf("RAMGiB=0: lOK=%v cap=%d kOK=%v why=%q", lOK, capN, kOK, why)
		}
		pc.steps("a", 5)
		if c := pc.counts("a"); c.ready != 5 || c.stale != 0 || len(f.roomDeletes()) != 0 {
			t.Fatalf("RAMGiB=0 wiped pool: counts=%+v deletes=%d", c, len(f.roomDeletes()))
		}
	})

	t.Run("broker restart with failing list preserves ready rooms until list recovers", func(t *testing.T) {
		reserve, keep := 0.0, 32.0
		pc := newPoolChain(t, []string{"a"}, func(c *config) {
			c.Hotels[0].RAMGiB = 64
			c.Hotels[0].MemLimitReserveGiB = &reserve
			c.Hotels[0].PoolKeepFreeMemGiB = &keep
		})
		f := pc.hotels["a"]
		pc.up("a")
		pc.target(5)
		pc.steps("a", 8)
		if c := pc.counts("a"); c.ready != 5 {
			t.Fatalf("before restart ready = %d, want 5", c.ready)
		}

		// Simulate broker restart while room list is failing.
		f.set(func(f *fakePoolHotel) { f.listFail = true })
		pc.start()
		pc.sync("a")
		pc.steps("a", 5)
		if n := len(f.roomDeletes()); n != 0 {
			t.Fatalf("restart with listFail deleted %d rooms, want 0", n)
		}

		// List recovers: existing 5 pool rooms are adopted, verified via receipts,
		// and stay ready without being wiped by keep-free.
		f.set(func(f *fakePoolHotel) { f.listFail = false })
		pc.up("a")
		pc.steps("a", 5)
		if c := pc.counts("a"); c.ready != 5 || c.stale != 0 {
			t.Fatalf("after restart recovery: counts=%+v, want 5 ready, 0 stale", c)
		}
		if n := len(f.roomDeletes()); n != 0 {
			t.Fatalf("after restart recovery: deletes=%d, want 0", n)
		}
	})
}

// Multi-key keep-free: when free memory leaves room for a 4 GiB key (node-22)
// but not an 8 GiB key (desktop-pool-4x8), the 8 GiB key is skipped and the
// 4 GiB key still fills up to the keep-free line without crossing it.
func TestKeepFreeMultiKeySkipsKeyThatWouldCrossLine(t *testing.T) {
	reserve, keep := 0.0, 32.0
	pc := newPoolChain(t, []string{"a"}, func(c *config) {
		c.Hotels[0].RAMGiB = 64
		c.Hotels[0].MemLimitReserveGiB = &reserve
		c.Hotels[0].PoolKeepFreeMemGiB = &keep
		c.ReadyRooms.Keys = append(c.ReadyRooms.Keys, readyRoomKeyEntry{Template: "desktop-pool-4x8"})
	})
	f := pc.hotels["a"]
	f.set(func(f *fakePoolHotel) { f.poolStart = true })
	pc.up("a")
	// Warm the desktop image as well.
	desk, ok := templateByName("desktop-pool-4x8")
	if !ok {
		t.Fatal("desktop-pool-4x8 template not found")
	}
	waitFor(t, "desktop image warm", func() bool {
		pc.sync("a")
		pc.b.mu.Lock()
		defer pc.b.mu.Unlock()
		return pc.b.hotelByID("a").warm[desk.Image]
	})

	// Hold 28 GiB via customer rooms -> 36 GiB free (keep=32: 4 GiB headroom).
	// desktop-pool-4x8 (8 GiB) would leave 28 GiB (< 32) and must be refused;
	// node-22 (4 GiB) leaves 32 GiB (>= 32) and must be created.
	addCustomerRooms(f, "cust", 7)
	pc.sync("a")

	if st, doc := pc.operator("PUT", "/v1/broker/ready-rooms", map[string]any{
		"per_hotel":            map[string]int{"node-22": 5, "desktop-pool-4x8": 5},
		"refill_per_second":    4,
		"refill_during_claims": 1,
		"reserve_share":        0.25,
	}); st != 200 {
		t.Fatalf("PUT ready-rooms: %d %v", st, doc)
	}

	pc.steps("a", 10)

	pc.b.mu.Lock()
	h := pc.b.hotelByID("a")
	ph := pc.b.pool.hotel("a")
	nodeReady := pc.b.pool.readyOfLocked(h, ph, "node-22")
	deskReady := pc.b.pool.readyOfLocked(h, ph, "desktop-pool-4x8")
	free, freeOK := poolKeepFreeGiB(h, time.Now())
	pc.b.mu.Unlock()

	if nodeReady != 1 || deskReady != 0 {
		t.Fatalf("multi-key ready: node-22=%d desktop-pool-4x8=%d, want 1 and 0", nodeReady, deskReady)
	}
	if !freeOK || free != 32 {
		t.Fatalf("free = (%v, %v), want (32, true)", free, freeOK)
	}
	if n := len(f.roomDeletes()); n != 0 {
		t.Fatalf("deletes = %d, want 0", n)
	}
}
