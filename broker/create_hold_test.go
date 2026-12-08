package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func noCreateHold(tc *testChain) {
	off := (&createHoldConfig{WaitSeconds: ip(0)}).resolve()
	tc.b.createHold.Store(&off)
}

func holdCallKey(ctx context.Context, tc *testChain, key string, body any) (int, map[string]any, string) {
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", tc.srv.URL+"/v1/sandboxes", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, ""
	}
	defer resp.Body.Close()
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	return resp.StatusCode, doc, resp.Header.Get("Retry-After")
}

func goHoldKey(ctx context.Context, tc *testChain, key string, body any) chan holdAnswer {
	ch := make(chan holdAnswer, 1)
	go func() {
		s, d, ra := holdCallKey(ctx, tc, key, body)
		ch <- holdAnswer{s, d, ra}
	}()
	return ch
}

func createLineLen(tc *testChain) int {
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	return len(tc.b.createLine)
}

func waitCreateLine(t *testing.T, tc *testChain, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for createLineLen(tc) != n {
		if time.Now().After(deadline) {
			t.Fatalf("createLine len = %d, want %d", createLineLen(tc), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func fillAllHotels(t *testing.T, tc *testChain) map[string]string {
	t.Helper()
	rooms := map[string]string{}
	for _, id := range []string{"a", "b", "c"} {
		rooms[id] = tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{id}})
		setFull(tc, id, 0)
	}
	return rooms
}

func releaseRoom(tc *testChain, bid string) {
	tc.b.mu.Lock()
	if rm := tc.b.byBID(bid); rm != nil {
		tc.b.release(rm.h, rm)
	}
	tc.b.mu.Unlock()
}

func TestCreateHoldConfigDefaultsAndBounds(t *testing.T) {
	v := (*createHoldConfig)(nil).resolve()
	if v.wait != 120*time.Second || v.maxWaiting != 64 || v.maxPerGuest != 16 {
		t.Fatalf("defaults: %+v, want 120s / 64 / 16", v)
	}
	for _, bad := range []createHoldConfig{
		{WaitSeconds: ip(-1)},
		{WaitSeconds: ip(241)},
		{MaxWaiting: ip(-1)},
		{MaxWaiting: ip(1001)},
		{MaxWaitingPerGuest: ip(-1)},
		{MaxWaitingPerGuest: ip(257)},
	} {
		bad := bad
		if checkCreateHold(&bad) == nil {
			t.Fatalf("accepted invalid create_hold %+v", bad)
		}
	}
	if err := checkCreateHold(&createHoldConfig{WaitSeconds: ip(0), MaxWaiting: ip(0), MaxWaitingPerGuest: ip(0)}); err != nil {
		t.Fatal(err)
	}
	if err := validateTopConfig(config{CreateHold: &createHoldConfig{WaitSeconds: ip(999)}}); err == nil || !strings.Contains(err.Error(), "create_hold") {
		t.Fatalf("validateTopConfig: %v", err)
	}
}

func TestCreateHoldFIFOAndNonHOLBlocking(t *testing.T) {
	old := createHoldPoll
	createHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { createHoldPoll = old })

	tc := newChain(t)
	// Configure hotel b with 12 GiB memory quota, a and c full at 1 slot.
	setMemQuota(tc, "b", 12)
	setHotel(tc, "b", func(h *hotel) { h.cfg.MemQuotaAdmit = true })
	syncQuota(tc, "b")
	roomA := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}})
	setFull(tc, "a", 0)
	roomC := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	setFull(tc, "c", 0)
	roomB := tc.room(t, "key1", memBody(12, "b"))
	syncQuota(tc, "b")
	setFull(tc, "b", 0)

	// Guest 1 queues a 16 GiB create (cannot fit b's 12 GiB quota, only a or c).
	// Guest 2 queues a 4 GiB create behind it (can fit b).
	bigCh := goHoldKey(context.Background(), tc, "key1", memBody(16))
	waitCreateLine(t, tc, 1)
	smallCh := goHoldKey(context.Background(), tc, "key2", memBody(4))
	waitCreateLine(t, tc, 2)

	// Free b (12 GiB): small (4 GiB) proceeds immediately without blocked by big (16 GiB).
	releaseRoom(tc, roomB)
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].rooms = nil
	tc.hotels["b"].mu.Unlock()
	syncQuota(tc, "b")
	aSmall := <-smallCh
	if aSmall.status != 202 || aSmall.doc["hotel"] != "b" {
		t.Fatalf("smaller create behind big create: got %d %v, want 202 on b", aSmall.status, aSmall.doc)
	}
	select {
	case aBig := <-bigCh:
		t.Fatalf("big create answered with no 16 GiB hotel free: %d %v", aBig.status, aBig.doc)
	case <-time.After(80 * time.Millisecond):
	}
	// Free a: big create now succeeds on a.
	_ = roomC
	releaseRoom(tc, roomA)
	aBig := <-bigCh
	if aBig.status != 202 || aBig.doc["hotel"] != "a" {
		t.Fatalf("big create after a freed: got %d %v, want 202 on a", aBig.status, aBig.doc)
	}
	waitCreateLine(t, tc, 0)
}

func TestCreateHoldStrictFIFOSameSize(t *testing.T) {
	old := createHoldPoll
	createHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { createHoldPoll = old })

	tc := newChain(t)
	rooms := fillAllHotels(t, tc)

	first := goHoldKey(context.Background(), tc, "key1", map[string]any{"image": "alpine:3.20"})
	waitCreateLine(t, tc, 1)
	second := goHoldKey(context.Background(), tc, "key2", map[string]any{"image": "alpine:3.20"})
	waitCreateLine(t, tc, 2)

	// Free one room on b: first must take it, second must keep waiting.
	releaseRoom(tc, rooms["b"])
	a1 := <-first
	if a1.status != 202 || a1.doc["hotel"] != "b" {
		t.Fatalf("first waiter: got %d %v, want 202 on b", a1.status, a1.doc)
	}
	select {
	case a2 := <-second:
		t.Fatalf("second waiter got room while none free: %d %v", a2.status, a2.doc)
	case <-time.After(100 * time.Millisecond):
	}
	// Free one room on c: second now gets c.
	releaseRoom(tc, rooms["c"])
	a2 := <-second
	if a2.status != 202 || a2.doc["hotel"] != "c" {
		t.Fatalf("second waiter: got %d %v, want 202 on c", a2.status, a2.doc)
	}
	waitCreateLine(t, tc, 0)
}

func TestCreateHoldPerGuestCapDoesNotStarveOtherGuest(t *testing.T) {
	old := createHoldPoll
	createHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { createHoldPoll = old })

	tc := newChain(t)
	v := (&createHoldConfig{WaitSeconds: ip(30), MaxWaiting: ip(64), MaxWaitingPerGuest: ip(2)}).resolve()
	tc.b.createHold.Store(&v)
	rooms := fillAllHotels(t, tc)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w1 := goHoldKey(ctx, tc, "key1", map[string]any{"image": "alpine:3.20"})
	waitCreateLine(t, tc, 1)
	w2 := goHoldKey(ctx, tc, "key1", map[string]any{"image": "alpine:3.20"})
	waitCreateLine(t, tc, 2)

	// Guest 1's 3rd hits per-guest cap (2) immediately and falls through to
	// the normal pre-create_hold refusal path (429 no_free_rooms, Retry-After 5, reason).
	s3, doc3, ra3 := holdCallKey(context.Background(), tc, "key1", map[string]any{"image": "alpine:3.20"})
	if r := reasonOf(doc3); s3 != 429 || errCode(doc3) != "no_free_rooms" || ra3 != "5" || r["full"] != float64(3) {
		t.Fatalf("g1 3rd create over per-guest cap: %d %v Retry-After=%q", s3, doc3, ra3)
	}

	// Stats report total and per-guest queue counts.
	_, stats := tc.call(t, "key1", "GET", "/v1/broker/stats", nil)
	if stats["create_hold_waiting"] != float64(2) || stats["guest_create_hold_waiting"] != float64(2) {
		t.Fatalf("stats while 2 waiting: %v", stats)
	}

	// Guest 2 is NOT starved by guest 1 and queues cleanly.
	g2 := goHoldKey(context.Background(), tc, "key2", map[string]any{"image": "alpine:3.20"})
	waitCreateLine(t, tc, 3)

	cancel()
	<-w1
	<-w2
	waitCreateLine(t, tc, 1)
	releaseRoom(tc, rooms["a"])
	ag2 := <-g2
	if ag2.status != 202 || ag2.doc["hotel"] != "a" {
		t.Fatalf("g2 after g1 cancelled: %d %v", ag2.status, ag2.doc)
	}
	waitCreateLine(t, tc, 0)
}

func TestCreateHoldGlobalCap(t *testing.T) {
	tc := newChain(t)
	v := (&createHoldConfig{WaitSeconds: ip(30), MaxWaiting: ip(1), MaxWaitingPerGuest: ip(16)}).resolve()
	tc.b.createHold.Store(&v)
	rooms := fillAllHotels(t, tc)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w1 := goHoldKey(ctx, tc, "key1", map[string]any{"image": "alpine:3.20"})
	waitCreateLine(t, tc, 1)

	s2, doc2, ra2 := holdCallKey(context.Background(), tc, "key2", map[string]any{"image": "alpine:3.20"})
	if r := reasonOf(doc2); s2 != 429 || errCode(doc2) != "no_free_rooms" || ra2 != "5" || r["full"] != float64(3) {
		t.Fatalf("global cap hit: %d %v Retry-After=%q", s2, doc2, ra2)
	}
	releaseRoom(tc, rooms["a"])
	if a1 := <-w1; a1.status != 202 {
		t.Fatalf("w1: %d %v", a1.status, a1.doc)
	}
}

func TestCreateHoldClientGoneDropsImmediatelyAndReleasesPending(t *testing.T) {
	tc := newChain(t)
	rooms := fillAllHotels(t, tc)
	before := createsOn(tc)

	ctx, cancel := context.WithCancel(context.Background())
	ch := goHoldKey(ctx, tc, "key1", map[string]any{"image": "alpine:3.20"})
	waitCreateLine(t, tc, 1)

	cancel()
	<-ch
	waitCreateLine(t, tc, 0)
	// Pending reservation released.
	deadline := time.Now().Add(2 * time.Second)
	for {
		tc.b.mu.Lock()
		p := tc.b.guests["g1"].pending
		byG := tc.b.createLineByGuest["g1"]
		tc.b.mu.Unlock()
		if p == 0 && byG == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after client gone: pending=%d createLineByGuest=%d, want 0/0", p, byG)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Freeing a room later must not start anything for the gone client.
	releaseRoom(tc, rooms["a"])
	time.Sleep(60 * time.Millisecond)
	if after := createsOn(tc); after["a"] != before["a"] || after["b"] != before["b"] || after["c"] != before["c"] {
		t.Fatalf("gone client started a room: %v -> %v", before, after)
	}
}

func TestCreateHoldRespectsCreateTimeoutSeconds(t *testing.T) {
	old := createHoldPoll
	createHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { createHoldPoll = old })

	tc := newChain(t)
	fillAllHotels(t, tc)
	t0 := time.Now()
	s, doc, _ := holdCallKey(context.Background(), tc, "key1", map[string]any{
		"image":                  "alpine:3.20",
		"create_timeout_seconds": 1,
	})
	if s != 503 || errCode(doc) != "create_timeout" {
		t.Fatalf("create_timeout_seconds in hold: %d %v, want 503 create_timeout", s, doc)
	}
	if time.Since(t0) > 4*time.Second {
		t.Fatalf("took %v, expected ~1s", time.Since(t0))
	}
	waitCreateLine(t, tc, 0)
}

func TestCreateHoldForkPriorityPreserved(t *testing.T) {
	oldFork := forkHoldPoll
	oldCreate := createHoldPoll
	forkHoldPoll = 15 * time.Millisecond
	createHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() {
		forkHoldPoll = oldFork
		createHoldPoll = oldCreate
	})

	tc := newChain(t)
	roomC := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+roomC+"/snapshot", map[string]any{})
	snapID := doc["result"].(map[string]any)["snapshot_id"].(string)
	roomA := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}})
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	setFull(tc, "a", 0)
	setFull(tc, "b", 0)
	setFull(tc, "c", 0)

	// Fork waits on c; general create waits in createLine.
	forkCh := goHoldKey(context.Background(), tc, "key1", map[string]any{"snapshot_id": snapID})
	waitLine(t, tc, "c", 1)
	genCh := goHoldKey(context.Background(), tc, "key2", map[string]any{"image": "alpine:3.20"})
	waitCreateLine(t, tc, 1)

	// One room frees on c: fork MUST take it, general create MUST stay waiting.
	releaseRoom(tc, roomC)
	af := <-forkCh
	if af.status != 202 || af.doc["hotel"] != "c" {
		t.Fatalf("fork did not win c: %d %v", af.status, af.doc)
	}
	select {
	case ag := <-genCh:
		t.Fatalf("general create stole c from waiting fork: %d %v", ag.status, ag.doc)
	case <-time.After(100 * time.Millisecond):
	}
	// Now free a: general create takes a.
	releaseRoom(tc, roomA)
	ag := <-genCh
	if ag.status != 202 || ag.doc["hotel"] != "a" {
		t.Fatalf("general create after a freed: %d %v", ag.status, ag.doc)
	}
}

func TestCreateHoldReloadTurnsOffLive(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	if v := rg.b.createHoldNow(); v.wait != 120*time.Second || v.maxWaiting != 64 || v.maxPerGuest != 16 {
		t.Fatalf("absent at start: %+v, want 120s/64/16", v)
	}
	// Rollback via reload: wait_seconds 0.
	c.CreateHold = &createHoldConfig{WaitSeconds: ip(0)}
	code, doc := rg.reload(c, "operator-key")
	if v := rg.b.createHoldNow(); code != 200 || doc["create_hold_changed"] != true || v.wait != 0 || v.maxWaiting != 64 || v.maxPerGuest != 16 {
		t.Fatalf("reload off: %d %v live %+v", code, doc, v)
	}
	// Bad value rejected without changing live state.
	c.CreateHold = &createHoldConfig{WaitSeconds: ip(999)}
	if code, _ := rg.reload(c, "operator-key"); code != 400 || rg.b.createHoldNow().wait != 0 {
		t.Fatalf("bad reload: %d live %+v", code, rg.b.createHoldNow())
	}
	// Reload back to absent restores default ON (120 s).
	c.CreateHold = nil
	if code, doc := rg.reload(c, "operator-key"); code != 200 || doc["create_hold_changed"] != true || rg.b.createHoldNow().wait != 120*time.Second {
		t.Fatalf("reload default: %d %v live %+v", code, doc, rg.b.createHoldNow())
	}
}

// Regression test for Task 045 interplay (#1042 create_hold x #1037 yield):
// without len(pl.yield) > 0 in canEnterCreateHoldLocked (and pl.yieldAllows(h)
// in createMayWaitLocked), a yielding CI create blocked by its 70% disk yield
// line on a hotel with running rooms entered b.createLine and hung for the
// full hold timeout (the exact hang caught in TestRepro7DecAfterYieldCustomerAdmittedCICapped).
func TestCreateHoldNeverHoldsYieldingCreate(t *testing.T) {
	tc := newChain(t)
	ch := (&createHoldConfig{WaitSeconds: ip(30), MaxWaiting: ip(8), MaxWaitingPerGuest: ip(4)}).resolve()
	tc.b.createHold.Store(&ch)
	for _, id := range []string{"a", "b", "c"} {
		setAdmitByUse(tc, id, 86, pctp(75))
	}
	// One room running on a so h.used() > 0 (the trigger for createMayWaitLocked).
	setHotel(tc, "a", func(h *hotel) { h.slots = 10; h.rooms["sbx_seed"] = &room{} })
	setYield(tc, yieldRule{Labels: map[string]string{"purpose": "ci"}, DiskUsedPct: pctp(70), MinFreeRooms: 4})

	t0 := time.Now()
	s, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, ciLabels))
	tc.b.mu.Lock()
	clLen := len(tc.b.createLine)
	tc.b.mu.Unlock()
	if s != 429 || errCode(doc) != "disk_sold_out" || time.Since(t0) > 2*time.Second || clLen != 0 {
		t.Fatalf("CI over disk yield with create_hold on: %d %v after %s, createLine=%d; want immediate 429 disk_sold_out",
			s, doc, time.Since(t0), clLen)
	}
	// Customer create still places on a.
	s, doc = tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, nil))
	if s != 202 {
		t.Fatalf("customer create after CI yield refusal: %d %v, want 202", s, doc)
	}

	// Same when blocked by min_free_rooms on a hotel with rooms running: never held.
	for _, id := range []string{"a", "b", "c"} {
		setAdmitByUse(tc, id, 86, pctp(50))
		setHotel(tc, id, func(h *hotel) { h.slots = 5; h.rooms["sbx_seed_"+id] = &room{} }) // 4 free == min_free_rooms
	}
	t0 = time.Now()
	s, doc = tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, ciLabels))
	tc.b.mu.Lock()
	clLen = len(tc.b.createLine)
	tc.b.mu.Unlock()
	if s == 202 || time.Since(t0) > 2*time.Second || clLen != 0 {
		t.Fatalf("CI at min_free_rooms with create_hold on: %d %v after %s, createLine=%d; want immediate refusal",
			s, doc, time.Since(t0), clLen)
	}
}

func TestInterplayCreateHoldAndSnapshotHoldNeverDoubleHold(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(10), ReserveRooms: ip(2)})
	ch := (&createHoldConfig{WaitSeconds: ip(10), MaxWaiting: ip(8), MaxWaitingPerGuest: ip(4)}).resolve()
	tc.b.createHold.Store(&ch)
	oldCreatePoll := createHoldPoll
	createHoldPoll = 20 * time.Millisecond
	t.Cleanup(func() { createHoldPoll = oldCreatePoll })

	setFull(tc, "a", 0)
	setFull(tc, "b", 0)
	setFull(tc, "c", 0)

	type callRes struct {
		status int
		doc    map[string]any
	}
	forkCh := make(chan callRes, 1)
	go func() {
		s, doc, _ := holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID})
		forkCh <- callRes{s, doc}
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if lineLen(tc, "c") == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if lineLen(tc, "c") != 1 {
		t.Fatalf("fork line on c = %d, want 1", lineLen(tc, "c"))
	}
	tc.b.mu.Lock()
	clLen := len(tc.b.createLine)
	tc.b.mu.Unlock()
	if clLen != 0 {
		t.Fatalf("fork entered createLine too (double hold): createLine=%d", clLen)
	}

	genCh := make(chan callRes, 1)
	go func() {
		s, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
		genCh <- callRes{s, doc}
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tc.b.mu.Lock()
		clLen = len(tc.b.createLine)
		tc.b.mu.Unlock()
		if clLen == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if clLen != 1 || lineLen(tc, "c") != 1 || lineLen(tc, "a") != 0 || lineLen(tc, "b") != 0 {
		t.Fatalf("queues: createLine=%d forkLines=[a:%d b:%d c:%d], want 1 and [0 0 1]",
			clLen, lineLen(tc, "a"), lineLen(tc, "b"), lineLen(tc, "c"))
	}

	setFull(tc, "c", 1)
	if fr := <-forkCh; fr.status != 202 {
		t.Fatalf("fork after 1 room freed on c: %d %v", fr.status, fr.doc)
	}
	setFull(tc, "a", 1)
	if gr := <-genCh; gr.status != 202 {
		t.Fatalf("general create after 1 room freed on a: %d %v", gr.status, gr.doc)
	}

	off := (&snapshotHoldConfig{WaitSeconds: ip(0)}).resolve()
	tc.b.snapHold.Store(&off)
	setFull(tc, "c", 0)
	t0 := time.Now()
	s, doc, _ := holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID})
	if s != 503 || time.Since(t0) > 2*time.Second {
		t.Fatalf("fork with snapshot_hold off: %d %v after %s, want immediate 503 (never held by create_hold)", s, doc, time.Since(t0))
	}
}

// Regression test for PR #1042 HOLD at 1815aaa:
// When waitCreateTurnLocked exits with last.status == 0 (either wait expired or
// queue full), it must fall through to createOne's normal pre-#1042 refusal path
// so 1 hotel down + 2 full returns 503 hotels_unavailable with reason counts
// (down=1, full=2), never 429 no_free_rooms, 0, or a hang.
func TestCreateHoldExitPreservesNormalRefusalOneDownTwoFull(t *testing.T) {
	old := createHoldPoll
	createHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { createHoldPoll = old })

	t.Run("wait_expired", func(t *testing.T) {
		tc := newChain(t)
		ch := (&createHoldConfig{WaitSeconds: ip(1), MaxWaiting: ip(8), MaxWaitingPerGuest: ip(4)}).resolve()
		tc.b.createHold.Store(&ch)
		setHotel(tc, "a", func(h *hotel) { h.ok = false })
		tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
		tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
		setFull(tc, "b", 0)
		setFull(tc, "c", 0)

		t0 := time.Now()
		s, doc, ra := holdCallKey(context.Background(), tc, "key1", map[string]any{"image": "alpine:3.20"})
		r := reasonOf(doc)
		if s != 503 || errCode(doc) != "hotels_unavailable" || ra != "5" ||
			r["matching"] != float64(3) || r["down"] != float64(1) || r["full"] != float64(2) {
			t.Fatalf("wait expired (1 down, 2 full): status=%d doc=%v Retry-After=%q, want 503 hotels_unavailable down=1 full=2", s, doc, ra)
		}
		if elapsed := time.Since(t0); elapsed > 4*time.Second {
			t.Fatalf("wait expired took %v, expected ~1s", elapsed)
		}
		waitCreateLine(t, tc, 0)
	})

	t.Run("line_full", func(t *testing.T) {
		tc := newChain(t)
		ch := (&createHoldConfig{WaitSeconds: ip(30), MaxWaiting: ip(1), MaxWaitingPerGuest: ip(4)}).resolve()
		tc.b.createHold.Store(&ch)
		setHotel(tc, "a", func(h *hotel) { h.ok = false })
		tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
		tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
		setFull(tc, "b", 0)
		setFull(tc, "c", 0)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w1 := goHoldKey(ctx, tc, "key1", map[string]any{"image": "alpine:3.20"})
		waitCreateLine(t, tc, 1)

		t0 := time.Now()
		s, doc, ra := holdCallKey(context.Background(), tc, "key2", map[string]any{"image": "alpine:3.20"})
		r := reasonOf(doc)
		if s != 503 || errCode(doc) != "hotels_unavailable" || ra != "5" ||
			r["matching"] != float64(3) || r["down"] != float64(1) || r["full"] != float64(2) {
			t.Fatalf("line full (1 down, 2 full): status=%d doc=%v Retry-After=%q, want 503 hotels_unavailable down=1 full=2", s, doc, ra)
		}
		if elapsed := time.Since(t0); elapsed > 2*time.Second {
			t.Fatalf("line full took %v, want immediate refusal", elapsed)
		}
		cancel()
		<-w1
		waitCreateLine(t, tc, 0)
	})
}
