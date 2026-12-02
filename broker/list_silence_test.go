package main

import (
	"testing"
	"time"
)

// AB#894 phase 2 design 8.6: a hotel whose room lists stop answering
// (list_silence.go).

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

// silence makes hotel id's lists fail for longer than listSilentAfter while
// its health answers, then syncs it.
func silence(t *testing.T, tc *testChain, id string) {
	t.Helper()
	setListFail(tc, id, true)
	ageListAnswer(tc, id, listSilentAfter+time.Second)
	syncNow(tc, id)
	tc.b.mu.Lock()
	h := tc.b.hotelByID(id)
	ok, silent := h.ok, h.listSilent
	tc.b.mu.Unlock()
	if !ok || !silent {
		t.Fatalf("hotel %s after its lists failed for %s: ok %v, list_silent %v", id, listSilentAfter+time.Second, ok, silent)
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

func TestSilentListHotelLeavesPlacementAfter30s(t *testing.T) {
	tc, _ := meteredChain(t, nil)
	setListFail(tc, "b", true)
	// 29 s without an answered list: b still takes rooms.
	ageListAnswer(tc, "b", listSilentAfter-time.Second)
	syncNow(tc, "b")
	if n := admissibleOn(tc, "b"); n == 0 {
		t.Fatalf("b left placement after %s of failed lists", listSilentAfter-time.Second)
	}
	before := createsOn(tc)["b"]
	tc.room(t, "key2", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	if createsOn(tc)["b"] != before+1 {
		t.Fatalf("the create pinned to b did not reach it")
	}
	// Past 30 s: b is up (health answers) but takes no new room.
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

func TestSilentListHotelDoesNotStaleTheMeter(t *testing.T) {
	tc, _ := meteredChain(t, nil)
	tc.room(t, "key2", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	tc.room(t, "key2", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	syncNow(tc, "b")
	syncNow(tc, "c")
	// c's lists fail, last answered 20 s ago: c still counts, so observed_at
	// is its last answered list.
	setListFail(tc, "c", true)
	ageListAnswer(tc, "c", 20*time.Second)
	ageMeterList(tc, "c", 20*time.Second)
	syncNow(tc, "c")
	syncNow(tc, "b")
	if obs, n := meterDoc(t, tc); obs > time.Now().Unix()-15 || n != 0 {
		t.Fatalf("c failing for 20 s: observed_at %d (now %d), unobserved %d; want c's list and 0", obs, time.Now().Unix(), n)
	}
	// Past 30 s: c is left out and counted; b keeps observed_at fresh.
	ageListAnswer(tc, "c", 31*time.Second)
	ageMeterList(tc, "c", 11*time.Second)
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
	ageRunSighting(t, tc, bid, usageMaxGap+time.Second)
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
	// Sighted 25 s ago: within the gap, every route extends.
	ageRunSighting(t, tc, bid, usageMaxGap-5*time.Second)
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
	ageRunSighting(t, tc, bid, usageMaxGap+time.Second)
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+bid+"/heartbeat", map[string]any{"ttl_seconds": 600}); status != 409 || errCode(doc) != "usage_unobserved" {
		t.Fatalf("heartbeat while unobserved: %d %v", status, doc)
	}
	// The next answered list: b takes rooms again and the room is extended.
	setListFail(tc, "b", false)
	syncNow(tc, "b")
	tc.b.mu.Lock()
	silent := tc.b.hotelByID("b").listSilent
	tc.b.mu.Unlock()
	if silent || admissibleOn(tc, "b") == 0 {
		t.Fatalf("b after an answered list: list_silent %v, free %d", silent, admissibleOn(tc, "b"))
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

func TestSlowButAnsweringListStaysPlaceable(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	// Each list of b answers late, and is asked when the answer before it is
	// older than listSilentAfter, as after slow passes: an answer is what
	// counts, not how long it took.
	l := lives["b"]
	for i := 0; i < 2; i++ {
		ageListAnswer(tc, "b", listSilentAfter+time.Second)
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

// Must not change: a hotel whose lists answer stays placeable, uncounted in
// unobserved_hotels, and its metered rooms are extended, however long ago
// the broker last saw a failed list.
func TestSilentListRuleLeavesAnsweringHotelsUnchanged(t *testing.T) {
	tc, lives := meteredChain(t, nil)
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	ageListAnswer(tc, "b", time.Hour) // the answer below is what counts
	for i := 0; i < 3; i++ {
		syncNow(tc, "b")
	}
	tc.b.mu.Lock()
	silent := tc.b.hotelByID("b").listSilent
	tc.b.mu.Unlock()
	if silent || admissibleOn(tc, "b") == 0 {
		t.Fatalf("answering b: list_silent %v, free %d", silent, admissibleOn(tc, "b"))
	}
	if _, n := meterDoc(t, tc); n != 0 {
		t.Fatalf("unobserved hotels %d", n)
	}
	// A short outage (under 30 s) changes nothing either.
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
