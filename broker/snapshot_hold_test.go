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

// holdCall is tc.call with the Retry-After header and a context.
func holdCall(ctx context.Context, t *testing.T, tc *testChain, body any) (int, map[string]any, string) {
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", tc.srv.URL+"/v1/sandboxes", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer key1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, ""
	}
	defer resp.Body.Close()
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	return resp.StatusCode, doc, resp.Header.Get("Retry-After")
}

type holdAnswer struct {
	status int
	doc    map[string]any
	ra     string
}

func goHold(ctx context.Context, t *testing.T, tc *testChain, body any) chan holdAnswer {
	ch := make(chan holdAnswer, 1)
	go func() {
		s, d, ra := holdCall(ctx, t, tc, body)
		ch <- holdAnswer{s, d, ra}
	}()
	return ch
}

// holdSetup: a snapshot on hotel c, c full, a fast poll and the given hold.
func holdSetup(t *testing.T, cfg snapshotHoldConfig) (*testChain, string) {
	t.Helper()
	old := forkHoldPoll
	forkHoldPoll = 10 * time.Millisecond
	t.Cleanup(func() { forkHoldPoll = old })
	tc := newChain(t)
	room := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{})
	snapID := doc["result"].(map[string]any)["snapshot_id"].(string)
	v := cfg.resolve()
	tc.b.snapHold.Store(&v)
	setFull(tc, "c", 0)
	return tc, snapID
}

// setFull leaves extra free rooms on hotel id.
func setFull(tc *testChain, id string, extra int) {
	tc.b.mu.Lock()
	h := tc.b.hotelByID(id)
	h.slots = h.used() + extra
	tc.b.mu.Unlock()
}

func lineLen(tc *testChain, id string) int {
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	return len(tc.b.hotelByID(id).forkLine)
}

func waitLine(t *testing.T, tc *testChain, id string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for lineLen(tc, id) != n {
		if time.Now().After(deadline) {
			t.Fatalf("line on %s: %d, want %d", id, lineLen(tc, id), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func ip(v int) *int { return &v }

func TestForkOnFullHotelWaitsThenStartsThere(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30)})
	before := createsOn(tc)
	ch := goHold(context.Background(), t, tc, map[string]any{"snapshot_id": snapID})
	waitLine(t, tc, "c", 1)
	select {
	case a := <-ch:
		t.Fatalf("fork answered while its hotel was full: %d %v", a.status, a.doc)
	case <-time.After(150 * time.Millisecond):
	}
	setFull(tc, "c", 1) // a room ends on c
	a := <-ch
	if a.status != 202 {
		t.Fatalf("held fork: %d %v", a.status, a.doc)
	}
	after := createsOn(tc)
	if after["c"]-before["c"] != 1 || after["a"] != before["a"] || after["b"] != before["b"] {
		t.Fatalf("held fork went elsewhere: %v -> %v", before, after)
	}
	if lineLen(tc, "c") != 0 {
		t.Fatal("ticket left in the line")
	}
}

func TestForkHoldEndsWith503AndRetryAfter(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(1)})
	t0 := time.Now()
	s, doc, ra := holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID})
	if s != 503 || errCode(doc) != "snapshot_hotel_unavailable" || ra != "30" {
		t.Fatalf("after the hold: %d %v Retry-After %q", s, doc, ra)
	}
	if d := time.Since(t0); d < 900*time.Millisecond {
		t.Fatalf("answered after %v, before the hold ended", d)
	}
	if lineLen(tc, "c") != 0 {
		t.Fatal("ticket left in the line")
	}
}

func TestForkHoldOffAnswersAtOnceAsBefore(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(0)})
	t0 := time.Now()
	s, doc, ra := holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID})
	if s != 503 || errCode(doc) != "snapshot_hotel_unavailable" || ra != "5" || time.Since(t0) > 2*time.Second {
		t.Fatalf("hold off: %d %v Retry-After %q", s, doc, ra)
	}
}

func TestForkLineFullAnswersAtOnce(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30), MaxWaiting: ip(1)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := goHold(ctx, t, tc, map[string]any{"snapshot_id": snapID})
	waitLine(t, tc, "c", 1)
	s, doc, ra := holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID})
	if s != 503 || errCode(doc) != "snapshot_hotel_unavailable" || ra != "30" || !strings.Contains(doc["error"].(map[string]any)["message"].(string), "already wait") {
		t.Fatalf("second fork with a full line: %d %v %q", s, doc, ra)
	}
	setFull(tc, "c", 1)
	if a := <-first; a.status != 202 {
		t.Fatalf("first fork: %d %v", a.status, a.doc)
	}
}

func TestForkLineIsFirstComeFirstServed(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := goHold(ctx, t, tc, map[string]any{"snapshot_id": snapID, "labels": map[string]any{"n": "1"}})
	waitLine(t, tc, "c", 1)
	second := goHold(ctx, t, tc, map[string]any{"snapshot_id": snapID, "labels": map[string]any{"n": "2"}})
	waitLine(t, tc, "c", 2)
	// A third fork that arrives when the room frees must not jump the line.
	setFull(tc, "c", 1)
	a := <-first
	if a.status != 202 {
		t.Fatalf("first: %d %v", a.status, a.doc)
	}
	select {
	case b := <-second:
		t.Fatalf("second got a room with none free: %d %v", b.status, b.doc)
	case <-time.After(100 * time.Millisecond):
	}
	waitLine(t, tc, "c", 1)
	setFull(tc, "c", 1)
	if b := <-second; b.status != 202 {
		t.Fatalf("second: %d %v", b.status, b.doc)
	}
}

func TestForkClientGoneLeavesTheLineAndStartsNothing(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30)})
	before := createsOn(tc)
	ctx, cancel := context.WithCancel(context.Background())
	ch := goHold(ctx, t, tc, map[string]any{"snapshot_id": snapID})
	waitLine(t, tc, "c", 1)
	// The client goes and a room frees at once, while the fork is first in line.
	cancel()
	setFull(tc, "c", 1)
	<-ch
	waitLine(t, tc, "c", 0)
	time.Sleep(50 * time.Millisecond)
	if after := createsOn(tc); after["c"] != before["c"] {
		t.Fatalf("a gone client's fork started a room: %v -> %v", before, after)
	}
}

func TestForkHoldEndsAtCreateTimeout(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30)})
	s, doc, _ := holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID, "create_timeout_seconds": 1})
	if s != 503 || errCode(doc) != "create_timeout" {
		t.Fatalf("deadline in the hold: %d %v", s, doc)
	}
}

func TestForkToDrainingHotelIsNotHeld(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30)})
	tc.b.mu.Lock()
	tc.b.hotelByID("c").cfg.Drain = true
	tc.b.mu.Unlock()
	t0 := time.Now()
	s, doc, ra := holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID})
	if s != 503 || errCode(doc) != "snapshot_hotel_unavailable" || ra != "5" || time.Since(t0) > 2*time.Second {
		t.Fatalf("draining owner: %d %v Retry-After %q after %v", s, doc, ra, time.Since(t0))
	}
}

func TestOtherCreatesKeepOffAHotelWithWaitingForks(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := goHold(ctx, t, tc, map[string]any{"snapshot_id": snapID})
	waitLine(t, tc, "c", 1)
	// c gets free rooms but the fork cannot look yet (lock held); plain creates
	// placed now must go to a or b.
	tc.b.mu.Lock()
	h := tc.b.hotelByID("c")
	h.slots = h.used() + 5
	var picks []string
	for i := 0; i < 50; i++ {
		if p := tc.b.pick(map[*hotel]bool{}, placement{}); p != nil {
			picks = append(picks, p.cfg.ID)
		}
	}
	tc.b.mu.Unlock()
	for _, id := range picks {
		if id == "c" {
			t.Fatalf("a plain create was placed on the hotel forks wait for: %v", picks)
		}
	}
	if a := <-ch; a.status != 202 {
		t.Fatalf("fork: %d %v", a.status, a.doc)
	}
}

func TestReserveIsSoftAndKeptAfterAFork(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30), ReserveRooms: ip(2)})
	setFull(tc, "c", 1)
	if s, doc, _ := holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID}); s != 202 {
		t.Fatalf("fork: %d %v", s, doc)
	}
	// c took a fork just now: with 2 free and a reserve of 2, plain creates go elsewhere.
	setFull(tc, "c", 2)
	tc.b.mu.Lock()
	for i := 0; i < 50; i++ {
		if p := tc.b.pick(map[*hotel]bool{}, placement{}); p == nil || p.cfg.ID == "c" {
			tc.b.mu.Unlock()
			t.Fatalf("plain create into the reserve while a and b have room")
		}
	}
	// a and b full: the plain create still goes to c (never refused for the reserve).
	for _, id := range []string{"a", "b"} {
		h := tc.b.hotelByID(id)
		h.slots = h.used()
	}
	p := tc.b.pick(map[*hotel]bool{}, placement{})
	tc.b.mu.Unlock()
	if p == nil || p.cfg.ID != "c" {
		t.Fatalf("plain create with only c free: %v", p)
	}
	// Reserve off: no reserve at all, also while forks wait.
	v := snapshotHoldConfig{ReserveRooms: ip(0)}.resolveP()
	tc.b.snapHold.Store(&v)
	tc.b.mu.Lock()
	c := tc.b.hotelByID("c")
	c.forkSeen = time.Now()
	c.forkLine = append(c.forkLine, &forkTicket{since: time.Now()})
	r := tc.b.reservedForForks(c, time.Now())
	c.forkLine = nil
	tc.b.mu.Unlock()
	if r != 0 {
		t.Fatalf("reserve off still reserves %d", r)
	}
}

func (c snapshotHoldConfig) resolveP() snapshotHold { return c.resolve() }

func TestSnapshotHoldConfigBoundsAndDefaults(t *testing.T) {
	if v := (*snapshotHoldConfig)(nil).resolve(); v.wait != 120*time.Second || v.maxWaiting != 64 || v.reserve != 2 {
		t.Fatalf("defaults: %+v", v)
	}
	for _, bad := range []snapshotHoldConfig{{WaitSeconds: ip(-1)}, {WaitSeconds: ip(241)}, {MaxWaiting: ip(1001)}, {ReserveRooms: ip(65)}} {
		bad := bad
		if checkSnapshotHold(&bad) == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if err := checkSnapshotHold(&snapshotHoldConfig{WaitSeconds: ip(0), MaxWaiting: ip(0), ReserveRooms: ip(0)}); err != nil {
		t.Fatal(err)
	}
	if err := validateTopConfig(config{SnapshotHold: &snapshotHoldConfig{WaitSeconds: ip(999)}}); err == nil || !strings.Contains(err.Error(), "snapshot_hold") {
		t.Fatalf("validateTopConfig: %v", err)
	}
}

// snapshot_hold changes on a config reload, no restart; a bad value changes nothing.
func TestReloadChangesTheSnapshotHold(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	if v := rg.b.snapHoldNow(); v.wait != 120*time.Second || v.reserve != 2 {
		t.Fatalf("absent at start: %+v", v)
	}
	c.SnapshotHold = &snapshotHoldConfig{WaitSeconds: ip(0), ReserveRooms: ip(0)}
	code, doc := rg.reload(c, "operator-key")
	if v := rg.b.snapHoldNow(); code != 200 || doc["snapshot_hold_changed"] != true || v.wait != 0 || v.reserve != 0 || v.maxWaiting != 64 {
		t.Fatalf("reload off: %d %v live %+v", code, doc, v)
	}
	c.SnapshotHold = &snapshotHoldConfig{WaitSeconds: ip(999)}
	if code, _ := rg.reload(c, "operator-key"); code != 400 || rg.b.snapHoldNow().wait != 0 {
		t.Fatalf("bad hold: %d, live %+v", code, rg.b.snapHoldNow())
	}
	c.SnapshotHold = nil
	if code, doc := rg.reload(c, "operator-key"); code != 200 || doc["snapshot_hold_changed"] != true || rg.b.snapHoldNow().wait != 120*time.Second {
		t.Fatalf("reload to absent: %d %v", code, doc)
	}
}

// A fork that comes while another waits never takes the free room first.
func TestForkWaitsBehindAnEarlierFork(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30)})
	head := &forkTicket{} // an earlier fork, still in line
	tc.b.mu.Lock()
	h := tc.b.hotelByID("c")
	h.forkLine = append(h.forkLine, head)
	h.slots = h.used() + 1 // a free room
	tc.b.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := goHold(ctx, t, tc, map[string]any{"snapshot_id": snapID})
	waitLine(t, tc, "c", 2)
	select {
	case a := <-ch:
		t.Fatalf("late fork jumped the line: %d %v", a.status, a.doc)
	case <-time.After(150 * time.Millisecond):
	}
	tc.b.mu.Lock()
	h.forkLine = dropTicket(h.forkLine, head)
	tc.b.mu.Unlock()
	if a := <-ch; a.status != 202 {
		t.Fatalf("fork after the head left: %d %v", a.status, a.doc)
	}
}

// A fork whose hotel stops admitting (here: starts draining) while it waits
// leaves the line and is answered as before, not after the whole hold.
func TestForkLeavesTheLineWhenItsHotelCannotTakeIt(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30)})
	ch := goHold(context.Background(), t, tc, map[string]any{"snapshot_id": snapID})
	waitLine(t, tc, "c", 1)
	t0 := time.Now()
	tc.b.hotelByID("c").cfgMu.Lock()
	tc.b.hotelByID("c").cfg.Drain = true
	tc.b.hotelByID("c").cfgMu.Unlock()
	a := <-ch
	if a.status != 503 || errCode(a.doc) != "snapshot_hotel_unavailable" || a.ra != "5" || time.Since(t0) > 2*time.Second {
		t.Fatalf("fork on a hotel that began draining: %d %v %q after %v", a.status, a.doc, a.ra, time.Since(t0))
	}
	waitLine(t, tc, "c", 0)
}

// A bigger fork ahead that does not fit does not hold up a smaller one.
func TestSmallerForkPassesABiggerOneThatDoesNotFit(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30)})
	big := &forkTicket{since: time.Now(), pl: placement{only: tc.b.hotelByID("c"), hotelSnap: "x", ids: map[string]bool{"nowhere": true}}}
	tc.b.mu.Lock()
	h := tc.b.hotelByID("c")
	h.forkLine = append(h.forkLine, big)
	tc.b.mu.Unlock()
	ch := goHold(context.Background(), t, tc, map[string]any{"snapshot_id": snapID})
	waitLine(t, tc, "c", 2)
	setFull(tc, "c", 1)
	if a := <-ch; a.status != 202 {
		t.Fatalf("small fork behind a big one: %d %v", a.status, a.doc)
	}
	tc.b.mu.Lock()
	h.forkLine = dropTicket(h.forkLine, big)
	tc.b.mu.Unlock()
}
