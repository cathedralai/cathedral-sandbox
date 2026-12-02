package main

import (
	"strings"
	"testing"
	"time"
)

// AB#894 phase 2 design 8.6: a hotel whose room lists stop answering
// (list_silence.go).

// The bounds these tests pin, as literals, so a change to the constants in
// list_silence.go fails them.
const (
	pinnedSilentAfter     = 120 * time.Second
	pinnedSilentFails     = 3
	pinnedUnobservedAfter = 120 * time.Second
)

// setListFail makes hotel id's room list answer 503 (fail) or answer again;
// its health and room calls keep answering.
func setListFail(tc *testChain, id string, fail bool) {
	f := tc.hotels[id]
	f.mu.Lock()
	f.listFail = fail
	f.mu.Unlock()
}

// ageListAnswer moves hotel id's last answered room list back to d before
// now, as if no list had answered since.
func ageListAnswer(tc *testChain, id string, d time.Duration) {
	setHotel(tc, id, func(h *hotel) { h.listAnswered = time.Now().Add(-d) })
}

// ageMeterList moves the usage meter's last answered list of hotel id back by d.
func ageMeterList(tc *testChain, id string, d time.Duration) {
	m := tc.b.usageMeter
	m.mu.Lock()
	m.listedAt[id] = m.listedAt[id].Add(-d)
	m.mu.Unlock()
}

// ageRunSighting moves the last sighting of the run of room bid to d before
// now, as if the meter had not seen the room since.
func ageRunSighting(t *testing.T, tc *testChain, bid string, d time.Duration) {
	t.Helper()
	m := tc.b.usageMeter
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runs[bid]
	if r == nil {
		t.Fatalf("no open run %s", bid)
	}
	r.lastSeen = time.Now().Add(-d)
}

func runOpen(tc *testChain, run string) bool {
	m := tc.b.usageMeter
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.runs[run] != nil
}

func listSilentOf(tc *testChain, id string) bool {
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	return tc.b.hotelByID(id).listSilent
}

// syncTimes runs n sync passes of hotel id.
func syncTimes(tc *testChain, id string, n int) {
	for i := 0; i < n; i++ {
		syncNow(tc, id)
	}
}

// silence makes hotel id's lists fail pinnedSilentFails times, the last
// answered one longer than pinnedSilentAfter ago, while its health answers.
func silence(t *testing.T, tc *testChain, id string) {
	t.Helper()
	setListFail(tc, id, true)
	ageListAnswer(tc, id, pinnedSilentAfter+time.Second)
	syncTimes(tc, id, pinnedSilentFails)
	tc.b.mu.Lock()
	h := tc.b.hotelByID(id)
	ok, silent := h.ok, h.listSilent
	tc.b.mu.Unlock()
	if !ok || !silent {
		t.Fatalf("hotel %s after %d failed lists over %s: ok %v, list_silent %v", id, pinnedSilentFails, pinnedSilentAfter+time.Second, ok, silent)
	}
}

func admissibleOn(tc *testChain, id string) int {
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	return tc.b.admissibleFree(tc.b.hotelByID(id), time.Now())
}

func meterDoc(t *testing.T, tc *testChain) (observedAt int64, unobserved int) {
	t.Helper()
	status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/usage-meter", nil)
	if status != 200 {
		t.Fatalf("usage meter route: %d %v", status, doc)
	}
	return int64(doc["observed_at"].(float64)), int(doc["unobserved_hotels"].(float64))
}

func TestSilentListHotelLeavesPlacementAfter120s(t *testing.T) {
	tc, _ := meteredChain(t, nil)
	setListFail(tc, "b", true)
	// Failed lists, the last answer 119 s ago: b still takes rooms.
	ageListAnswer(tc, "b", pinnedSilentAfter-time.Second)
	syncTimes(tc, "b", pinnedSilentFails+1)
	if n := admissibleOn(tc, "b"); n == 0 {
		t.Fatalf("b left placement after %d failed lists over %s", pinnedSilentFails+1, pinnedSilentAfter-time.Second)
	}
	before := createsOn(tc)["b"]
	tc.room(t, "key2", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	if createsOn(tc)["b"] != before+1 {
		t.Fatalf("the create pinned to b did not reach it")
	}
	// Past 120 s: b is up (health answers) but takes no new room.
	silence(t, tc, "b")
	if n := admissibleOn(tc, "b"); n != 0 {
		t.Fatalf("silent b offers %d free rooms", n)
	}
	before = createsOn(tc)["b"]
	if status, doc := tc.call(t, "key2", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}}); status == 202 {
		t.Fatalf("a room was placed on the silent hotel: %v", doc)
	}
	bid := tc.room(t, "key2", map[string]any{"image": "alpine:3.20", "hotels": []string{"a", "b"}})
	if hotelOf(bid) != "a" || createsOn(tc)["b"] != before {
		t.Fatalf("a create for a or b went to %s, %d creates reached b", hotelOf(bid), createsOn(tc)["b"]-before)
	}
	// More failed lists keep it out.
	syncNow(tc, "b")
	if n := admissibleOn(tc, "b"); n != 0 {
		t.Fatalf("silent b back in placement after another failed list: %d", n)
	}
}

// Both conditions are needed, and an answered list resets both.
func TestSilentListNeedsThreeFailedListsAnd120s(t *testing.T) {
	tc, _ := meteredChain(t, nil)
	// Two failed lists, the last answer over 120 s ago: not silent; the
	// third failed list makes it silent.
	setListFail(tc, "b", true)
	ageListAnswer(tc, "b", pinnedSilentAfter+time.Second)
	syncTimes(tc, "b", pinnedSilentFails-1)
	if listSilentOf(tc, "b") || admissibleOn(tc, "b") == 0 {
		t.Fatalf("b silent after %d failed lists", pinnedSilentFails-1)
	}
	syncNow(tc, "b")
	if !listSilentOf(tc, "b") {
		t.Fatalf("b not silent after %d failed lists over %s", pinnedSilentFails, pinnedSilentAfter+time.Second)
	}
	// Many failed lists, the last answer under 120 s ago: not silent.
	setListFail(tc, "c", true)
	ageListAnswer(tc, "c", pinnedSilentAfter-20*time.Second)
	syncTimes(tc, "c", pinnedSilentFails+2)
	if listSilentOf(tc, "c") || admissibleOn(tc, "c") == 0 {
		t.Fatalf("c silent after %d failed lists over %s", pinnedSilentFails+2, pinnedSilentAfter-20*time.Second)
	}
	// An answered list resets the count: two more failures, even with the
	// answer aged past 120 s, are not enough.
	setListFail(tc, "c", false)
	syncNow(tc, "c")
	setListFail(tc, "c", true)
	ageListAnswer(tc, "c", pinnedSilentAfter+time.Second)
	syncTimes(tc, "c", pinnedSilentFails-1)
	if listSilentOf(tc, "c") {
		t.Fatalf("c silent after an answered list and %d failures", pinnedSilentFails-1)
	}
}

func TestSilentListHotelDoesNotStaleTheMeter(t *testing.T) {
	tc, _ := meteredChain(t, nil)
	tc.room(t, "key2", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	tc.room(t, "key2", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	syncNow(tc, "b")
	syncNow(tc, "c")
	// c's lists fail, last answered 100 s ago: c still counts, so observed_at
	// is its last answered list.
	setListFail(tc, "c", true)
	ageListAnswer(tc, "c", 100*time.Second)
	ageMeterList(tc, "c", 100*time.Second)
	syncTimes(tc, "c", pinnedSilentFails)
	syncNow(tc, "b")
	if obs, n := meterDoc(t, tc); obs > time.Now().Unix()-90 || n != 0 {
		t.Fatalf("c failing for 100 s: observed_at %d (now %d), unobserved %d; want c's list and 0", obs, time.Now().Unix(), n)
	}
	// Past 120 s: c is left out and counted; b keeps observed_at fresh.
	ageListAnswer(tc, "c", pinnedSilentAfter+time.Second)
	ageMeterList(tc, "c", 21*time.Second)
	syncNow(tc, "c")
	syncNow(tc, "b")
	if obs, n := meterDoc(t, tc); obs < time.Now().Unix()-5 || n != 1 {
		t.Fatalf("c silent: observed_at %d (now %d), unobserved %d; want fresh and 1", obs, time.Now().Unix(), n)
	}
}

func TestSilentListHotelRoomsStillCount(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 2))
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}})
	onB := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	silence(t, tc, "b")
	syncNow(tc, "b")
	syncNow(tc, "a")
	// The room on the silent hotel still holds its place in the cap...
	if v := tc.getAllowance(t, "g1"); v["live_rooms"] != 2.0 {
		t.Fatalf("live rooms with b silent: %v", v["live_rooms"])
	}
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}}); status != 402 || errCode(doc) != "allowance_exhausted" {
		t.Fatalf("third room at cap 2 with one on a silent hotel: %d %v", status, doc)
	}
	// ...its run stays open, the hotel is counted as unobserved, and the room
	// is neither ended nor deleted.
	if !runOpen(tc, onB) {
		t.Fatalf("the run of %s ended while b's lists fail", onB)
	}
	if _, n := meterDoc(t, tc); n != 1 {
		t.Fatalf("unobserved hotels %d, want 1", n)
	}
	if status, _ := tc.call(t, "key1", "GET", "/v1/sandboxes/"+onB, nil); status != 200 {
		t.Fatalf("room on the silent hotel: %d", status)
	}
	if _, _, deletes := hotelCalls(tc, lives); deletes != 0 {
		t.Fatalf("%d deletes", deletes)
	}
}

func TestUnobservedRoomIsNotExtended(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	uuid := tc.uuidOf(bid)
	l := lives["b"]
	silence(t, tc, "b")
	ageRunSighting(t, tc, bid, pinnedUnobservedAfter+time.Second)
	if v := statusListSilent(t, tc, "g1", "b"); v != true {
		t.Fatalf("status of silent b: list_silent %v", v)
	}
	// Room calls still reach the hotel.
	if status, doc := tc.call(t, "key1", "GET", "/v1/sandboxes/"+bid, nil); status != 200 {
		t.Fatalf("room read with b's lists failing: %d %v", status, doc)
	}
	// Every lifetime route, native and client, is refused; the hotel gets
	// no lifetime call.
	for _, rt := range lifetimeRoutes(bid, uuid) {
		n := l.gotCount()
		var status int
		var doc map[string]any
		if rt.client {
			status, doc = tc.clientCallAs(t, "key1", rt.method, rt.path, map[string]any{"ttl_seconds": 600})
		} else {
			status, doc = tc.call(t, "key1", rt.method, rt.path, map[string]any{"ttl_seconds": 600})
		}
		if status != 409 || anyCode(doc) != "usage_unobserved" || l.gotCount() != n {
			t.Fatalf("%s: %d %v, %d lifetime calls reached the hotel", rt.name, status, doc, l.gotCount()-n)
		}
	}
	// A heartbeat with no ttl_seconds reads the room's own, then is refused.
	n := l.gotCount()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", nil); status != 409 || errCode(doc) != "usage_unobserved" || l.gotCount() != n {
		t.Fatalf("empty heartbeat: %d %v", status, doc)
	}
	// The allowance is checked first: its refusals are unchanged.
	tc.ageLease("g1", time.Hour)
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status != 402 || errCode(doc) != "allowance_lease_expired" {
		t.Fatalf("heartbeat with a stale lease: %d %v", status, doc)
	}
	// Nothing is deleted: the room stays and runs to its current limit.
	syncNow(tc, "b")
	syncNow(tc, "b")
	if status, _ := tc.call(t, "key1", "GET", "/v1/sandboxes/"+bid, nil); status != 200 {
		t.Fatalf("room after the refusals: %d", status)
	}
	if _, _, deletes := hotelCalls(tc, lives); deletes != 0 || l.gotCount() != n {
		t.Fatalf("%d deletes, %d lifetime calls", deletes, l.gotCount()-n)
	}
}

func TestObservedRoomOnAHealthyHotelIsExtended(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	uuid := tc.uuidOf(bid)
	l := lives["b"]
	syncNow(tc, "b")
	// Sighted 115 s ago: within the bound, every route extends.
	ageRunSighting(t, tc, bid, pinnedUnobservedAfter-5*time.Second)
	for _, rt := range lifetimeRoutes(bid, uuid) {
		n := l.gotCount()
		var status int
		var doc map[string]any
		if rt.client {
			status, doc = tc.clientCallAs(t, "key1", rt.method, rt.path, map[string]any{"ttl_seconds": 600})
		} else {
			status, doc = tc.call(t, "key1", rt.method, rt.path, map[string]any{"ttl_seconds": 600})
		}
		if status >= 300 || l.gotCount() != n+1 || l.last().body["ttl_seconds"] != 600.0 {
			t.Fatalf("%s: %d %v, %d lifetime calls", rt.name, status, doc, l.gotCount()-n)
		}
	}
	// A sighting long ago is renewed by the next answered list.
	ageRunSighting(t, tc, bid, time.Hour)
	syncNow(tc, "b")
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 60}); status != 200 || l.last().body["ttl_seconds"] != 60.0 {
		t.Fatalf("heartbeat after a fresh list: %d %v", status, doc)
	}
}

func TestListBackRestoresPlacementAndExtension(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	l := lives["b"]
	silence(t, tc, "b")
	ageRunSighting(t, tc, bid, pinnedUnobservedAfter+time.Second)
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status != 409 || errCode(doc) != "usage_unobserved" {
		t.Fatalf("heartbeat while unobserved: %d %v", status, doc)
	}
	// The next answered list: b takes rooms again and the room is extended.
	setListFail(tc, "b", false)
	syncNow(tc, "b")
	if listSilentOf(tc, "b") || admissibleOn(tc, "b") == 0 {
		t.Fatalf("b after an answered list: list_silent %v, free %d", listSilentOf(tc, "b"), admissibleOn(tc, "b"))
	}
	if _, n := meterDoc(t, tc); n != 0 {
		t.Fatalf("unobserved hotels %d after b's list answered", n)
	}
	n := l.gotCount()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status != 200 || l.gotCount() != n+1 {
		t.Fatalf("heartbeat after the list came back: %d %v", status, doc)
	}
	before := createsOn(tc)["b"]
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	if createsOn(tc)["b"] != before+1 {
		t.Fatalf("no create reached b after its list came back")
	}
}

// Every list answers, but each pass takes about 35 s, so sightings come 35 s
// apart: no 409, and b stays placeable.
func TestSlowButAnsweringListStaysPlaceable(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	syncNow(tc, "b")
	l := lives["b"]
	for i := 0; i < 2; i++ {
		// 35 s since the last pass answered and sighted the room.
		ageListAnswer(tc, "b", 35*time.Second)
		ageRunSighting(t, tc, bid, 35*time.Second)
		if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status != 200 {
			t.Fatalf("pass %d, heartbeat 35 s after a sighting: %d %v", i, status, doc)
		}
		// The next list answers late.
		hold, taken := make(chan struct{}), make(chan struct{})
		l.mu.Lock()
		l.holdList, l.listTaken = hold, taken
		l.mu.Unlock()
		go func() {
			<-taken
			time.Sleep(time.Second)
			close(hold)
		}()
		t0 := time.Now()
		syncNow(tc, "b")
		if d := time.Since(t0); d < time.Second {
			t.Fatalf("the held list answered after %s", d)
		}
		tc.b.mu.Lock()
		h := tc.b.hotelByID("b")
		silent, listOK := h.listSilent, h.listOK
		tc.b.mu.Unlock()
		if silent || !listOK || admissibleOn(tc, "b") == 0 {
			t.Fatalf("pass %d, b with a slow list: list_silent %v, list_ok %v, free %d", i, silent, listOK, admissibleOn(tc, "b"))
		}
	}
	l.mu.Lock()
	l.holdList, l.listTaken = nil, nil
	l.mu.Unlock()
	if _, n := meterDoc(t, tc); n != 0 {
		t.Fatalf("unobserved hotels %d with b's lists answering", n)
	}
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status != 200 {
		t.Fatalf("heartbeat with slow lists: %d %v", status, doc)
	}
}

// A broker restart whose first list pass completes 80 s after the meter
// opened: no 409. Before that pass the recount refuses (allowance.go); a run
// with no sighting since the restart counts from the meter's start.
func TestRestartFirstListAt80sIsNotUnobserved(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	l := lives["b"]
	tc.start(t) // no list pass yet
	m := tc.b.usageMeter
	m.mu.Lock()
	m.opened = m.opened.Add(-80 * time.Second)
	m.mu.Unlock()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status == 409 || status == 200 {
		t.Fatalf("heartbeat before the first list pass: %d %v, want the recount refusal", status, doc)
	}
	tc.syncAll()
	n := l.gotCount()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status != 200 || l.gotCount() != n+1 {
		t.Fatalf("heartbeat after the first list pass at 80 s: %d %v", status, doc)
	}
	// The same run with no sighting since the restart: 80 s after the meter
	// opened it is extended, 121 s after it is not.
	setUnsighted := func(openedAgo time.Duration) {
		m.mu.Lock()
		m.runs[bid].lastSeen = time.Time{}
		m.opened = time.Now().Add(-openedAgo)
		m.mu.Unlock()
	}
	setUnsighted(80 * time.Second)
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status != 200 {
		t.Fatalf("unsighted run, meter opened 80 s ago: %d %v", status, doc)
	}
	setUnsighted(pinnedUnobservedAfter + time.Second)
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status != 409 || errCode(doc) != "usage_unobserved" {
		t.Fatalf("unsighted run, meter opened 121 s ago: %d %v", status, doc)
	}
}

// A room whose run ended and that a later list re-adopts is not metered
// again (seenLocked), so it is not extended either, with its own message.
func TestUnobservedEndedRunRoomIsNotExtended(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	hid := hotelRoomID(bid)
	f, l := tc.hotels["b"], lives["b"]
	// The hotel's list leaves the room out long enough to end it...
	f.mu.Lock()
	var entry map[string]any
	for i, rm := range f.rooms {
		if rm["id"] == hid {
			entry = rm
			f.rooms = append(f.rooms[:i], f.rooms[i+1:]...)
			break
		}
	}
	f.mu.Unlock()
	if entry == nil {
		t.Fatalf("room %s not on hotel b", hid)
	}
	setHotel(tc, "b", func(h *hotel) { h.rooms[hid].since = time.Now().Add(-time.Minute) })
	syncNow(tc, "b")
	setHotel(tc, "b", func(h *hotel) { h.rooms[hid].vanished = time.Now().Add(-time.Minute) })
	syncNow(tc, "b")
	tc.b.mu.Lock()
	released := tc.b.hotelByID("b").rooms[hid] == nil
	tc.b.mu.Unlock()
	_, ended, _ := tc.b.usageMeter.lastSeenOf(bid)
	if !released || !ended {
		t.Fatalf("room left out of the list: released %v, run ended %v", released, ended)
	}
	// ...then lists it again: the room is adopted, its run stays ended.
	f.mu.Lock()
	f.rooms = append(f.rooms, entry)
	f.mu.Unlock()
	syncNow(tc, "b")
	tc.b.mu.Lock()
	back := tc.b.hotelByID("b").rooms[hid] != nil
	tc.b.mu.Unlock()
	if !back || runOpen(tc, bid) {
		t.Fatalf("re-adopted: in the room map %v, run open %v", back, runOpen(tc, bid))
	}
	_, _, deletes0 := hotelCalls(tc, lives)
	n := l.gotCount()
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600})
	msg, _ := doc["error"].(map[string]any)["message"].(string)
	if status != 409 || errCode(doc) != "usage_unobserved" || !strings.Contains(msg, "metering has ended") || l.gotCount() != n {
		t.Fatalf("heartbeat of a re-adopted room with an ended run: %d %v", status, doc)
	}
	syncNow(tc, "b")
	if _, _, deletes := hotelCalls(tc, lives); deletes != deletes0 {
		t.Fatalf("%d deletes after the refusal", deletes-deletes0)
	}
}

// A create that can go only to a silent hotel is 503 hotels_unavailable with
// the reason, not 429; next to a full hotel, both counts show.
func TestNoRoomReasonCountsASilentHotel(t *testing.T) {
	tc, _ := meteredChain(t, nil)
	silence(t, tc, "b")
	status, hdr, doc := tc.rawCall(t, "key2", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	r := reasonOf(doc)
	if status != 503 || errCode(doc) != "hotels_unavailable" || r["list_silent"] != 1.0 || r["matching"] != 1.0 || hdr.Get("Retry-After") != "5" {
		t.Fatalf("create for silent b only: %d %v %v", status, hdr, doc)
	}
	setHotel(tc, "a", func(h *hotel) { h.slots = h.used() }) // a is full
	status, hdr, doc = tc.rawCall(t, "key2", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"a", "b"}})
	r = reasonOf(doc)
	if status != 503 || errCode(doc) != "hotels_unavailable" || r["list_silent"] != 1.0 || r["full"] != 1.0 || r["matching"] != 2.0 || hdr.Get("Retry-After") != "5" {
		t.Fatalf("create for full a and silent b: %d %v %v", status, hdr, doc)
	}
}

// The capacity catalog, the stats and the hotel list show a silent hotel
// as list_silent with no free room.
func TestCapacityAndStatsShowListSilent(t *testing.T) {
	tc, _ := meteredChain(t, nil)
	tc.room(t, "key2", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	silence(t, tc, "b")
	status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	if status != 200 {
		t.Fatalf("capacity: %d %v", status, doc)
	}
	for _, x := range doc["hotels"].([]any) {
		hd := x.(map[string]any)
		if want := hd["id"] == "b"; hd["list_silent"] != want || (want && hd["free_rooms"] != 0.0) {
			t.Fatalf("capacity of %v: list_silent %v, free_rooms %v", hd["id"], hd["list_silent"], hd["free_rooms"])
		}
	}
	sealed := doc["classes"].(map[string]any)[classSealed].(map[string]any)
	if sealed["list_silent"] != 1.0 || sealed["placeable"] != 2.0 || sealed["up"] != 3.0 {
		t.Fatalf("sealed totals: %v", sealed)
	}
	for _, route := range []string{"/v1/broker/stats", "/v1/broker/hotels"} {
		status, doc := tc.call(t, "key2", "GET", route, nil)
		if status != 200 {
			t.Fatalf("%s: %d %v", route, status, doc)
		}
		seen := 0
		for _, x := range doc["hotels"].([]any) {
			hd := x.(map[string]any)
			if want := hd["id"] == "b"; hd["list_silent"] != want {
				t.Fatalf("%s, hotel %v: list_silent %v", route, hd["id"], hd["list_silent"])
			}
			if hd["id"] == "b" {
				seen++
				if route == "/v1/broker/hotels" && hd["free_rooms"] != 0.0 {
					t.Fatalf("hotel list: silent b has free_rooms %v", hd["free_rooms"])
				}
			}
		}
		if seen != 1 {
			t.Fatalf("%s lists b %d times", route, seen)
		}
	}
}

// Must not change: a hotel whose lists answer stays placeable, uncounted in
// unobserved_hotels, and its metered rooms are extended, however long ago
// the broker last saw a failed list.
func TestSilentListRuleLeavesAnsweringHotelsUnchanged(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	ageListAnswer(tc, "b", time.Hour) // the answer below is what counts
	syncTimes(tc, "b", pinnedSilentFails)
	if listSilentOf(tc, "b") || admissibleOn(tc, "b") == 0 {
		t.Fatalf("answering b: list_silent %v, free %d", listSilentOf(tc, "b"), admissibleOn(tc, "b"))
	}
	if _, n := meterDoc(t, tc); n != 0 {
		t.Fatalf("unobserved hotels %d", n)
	}
	// A short outage changes nothing either.
	setListFail(tc, "b", true)
	syncNow(tc, "b")
	if admissibleOn(tc, "b") == 0 {
		t.Fatalf("b left placement on one failed list")
	}
	l := lives["b"]
	n := l.gotCount()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status != 200 || l.gotCount() != n+1 {
		t.Fatalf("heartbeat on b: %d %v", status, doc)
	}
	if v := statusListSilent(t, tc, "g1", "b"); v != false {
		t.Fatalf("status of b: list_silent %v", v)
	}
}

// statusListSilent is list_silent of hotel id in guest's live view.
func statusListSilent(t *testing.T, tc *testChain, guest, id string) any {
	t.Helper()
	for _, x := range tc.b.snapshot(tc.b.guests[guest])["hotels"].([]any) {
		if hd := x.(map[string]any); hd["id"] == id {
			return hd["list_silent"]
		}
	}
	t.Fatalf("hotel %s not in %s's view", id, guest)
	return nil
}

// Must not change: a guest that is not metered is extended on a silent
// hotel as before, natively and through the client API, with its own TTL.
func TestUnobservedRuleLeavesNonMeteredGuestUnchanged(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	bid := tc.room(t, "key2", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	uuid := tc.uuidOf(bid)
	l := lives["b"]
	silence(t, tc, "b")
	ageRunSighting(t, tc, bid, time.Hour)
	if status, doc := tc.call(t, "key2", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 172800}); status != 200 || l.last().body["ttl_seconds"] != 172800.0 {
		t.Fatalf("g2 native heartbeat: %d %v", status, doc)
	}
	if status, doc := tc.clientCallAs(t, "key2", "POST", "/v1/sandboxes/"+uuid+"/lifetime", map[string]any{"lifetime_seconds": 7200}); status >= 300 || l.last().body["ttl_seconds"] != 7200.0 {
		t.Fatalf("g2 client lifetime: %d %v, hotel got %v", status, doc, l.last().body)
	}
}

// Must not change: a thaw sets no lifetime, so it keeps the allowance gate
// alone (allowance_stop_test.go) and is not refused for an unobserved run.
func TestUnobservedRuleLeavesThawUnchanged(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	silence(t, tc, "b")
	ageRunSighting(t, tc, bid, time.Hour)
	tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/thaw", nil)
	if n := hotelSaw(lives["b"], "POST /v1/sandboxes/"+hotelRoomID(bid)+"/thaw"); n != 1 {
		t.Fatalf("thaw of an unobserved room reached the hotel %d times, want 1", n)
	}
}
