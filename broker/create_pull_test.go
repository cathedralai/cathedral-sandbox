package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"
)

// Image pulls of creates run outside the create slots (create_pull.go).

// onlyHotelB leaves hotel b the one hotel up, with slots create slots, no
// queue moves and pull_outside_slot on, and returns its fake.
func onlyHotelB(t *testing.T, tc *testChain, slots int) *fakeHotel {
	t.Helper()
	setHotel(tc, "a", func(h *hotel) { h.ok = false })
	setHotel(tc, "c", func(h *hotel) { h.ok = false })
	tc.b.cfg.MaxQueueWaitSeconds = -1
	setHotel(tc, "b", func(h *hotel) { h.sem = make(chan struct{}, slots) })
	setPullOutsideSlot(tc.b.hotelByID("b"), true)
	return tc.hotels["b"]
}

func setPullOutsideSlot(h *hotel, on bool) {
	h.cfgMu.Lock()
	h.cfg.PullOutsideSlot = on
	h.cfgMu.Unlock()
}

func setFake(f *fakeHotel, fn func(f *fakeHotel)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func readFake[T any](f *fakeHotel, fn func(f *fakeHotel) T) T {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fn(f)
}

// postColdCreate is a create as key1 that is safe off the test goroutine.
func postColdCreate(ctx context.Context, tc *testChain, body string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", tc.srv.URL+"/v1/sandboxes", bytes.NewReader([]byte(body)))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer key1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// inFlightOn is the creates the broker holds for hotel id: queued (waiting
// for a pull or a slot) and creating (in a slot).
func inFlightOn(tc *testChain, id string) int {
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	h := tc.b.hotelByID(id)
	return h.queued + h.creating
}

func createCountsZero(t *testing.T, tc *testChain) {
	t.Helper()
	waitFor(t, "the create counts to return to 0", func() bool {
		tc.b.mu.Lock()
		defer tc.b.mu.Unlock()
		g, h := tc.b.guests["g1"], tc.b.hotelByID("b")
		return g.pending == 0 && g.queued == 0 && h.queued == 0 && h.creating == 0 && h.claims == 0
	})
}

func flightsDone(tc *testChain, id string) bool {
	p := &tc.b.hotelByID(id).createPulls
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.flights) == 0
}

// const on nc-sealed, 3 Dec 2026: 40 cold creates held all 40 create slots
// for their pulls and every warm create queued behind them.
func TestColdPullsOutsideSlotsDoNotDelayAWarmCreate(t *testing.T) {
	tc := newChain(t)
	f := onlyHotelB(t, tc, 40)
	const pull = 3 * time.Second
	setFake(f, func(f *fakeHotel) { f.pullOnCreate = pull })
	tc.room(t, "key1", map[string]any{"image": "warm/img:1"}) // the warm image is on the hotel
	setFake(f, func(f *fakeHotel) { f.pullDelay = pull })

	var wg sync.WaitGroup
	statuses := make([]int, 40)
	errs := make([]error, 40)
	for i := range statuses {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			statuses[i], errs[i] = postColdCreate(context.Background(), tc, fmt.Sprintf(`{"image": "cold/img:%d"}`, i))
		}(i)
	}
	waitFor(t, "40 cold creates in flight", func() bool { return inFlightOn(tc, "b") == 40 })

	t0 := time.Now()
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "warm/img:1"})
	took := time.Since(t0)
	if status != 202 {
		t.Fatalf("warm create: %d %v", status, doc)
	}
	if took > time.Second {
		t.Fatalf("warm create took %v behind 40 cold pulls, want under 1 s", took)
	}
	if n := createsOn(tc)["b"]; n != 2 {
		t.Fatalf("%d creates reached the hotel while the cold images pulled, want the 2 warm ones", n)
	}

	wg.Wait()
	for i := range statuses {
		if errs[i] != nil || statuses[i] != 202 {
			t.Fatalf("cold create %d: %d %v", i, statuses[i], errs[i])
		}
	}
	if n := readFake(f, func(f *fakeHotel) int { return f.createPulls }); n != 0 {
		t.Fatalf("%d creates pulled inside their slot", n)
	}
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n != 41 {
		t.Fatalf("%d pulls, want 41 (each image once; the warm create sent none)", n)
	}
	createCountsZero(t, tc)
}

func TestCreatesRacingForOneImageShareOnePull(t *testing.T) {
	tc := newChain(t)
	f := onlyHotelB(t, tc, 4)
	setFake(f, func(f *fakeHotel) { f.pullDelay, f.pullOnCreate = 500*time.Millisecond, 500*time.Millisecond })
	var wg sync.WaitGroup
	statuses := make([]int, 8)
	errs := make([]error, 8)
	for i := range statuses {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			statuses[i], errs[i] = postColdCreate(context.Background(), tc, `{"image": "cold/one:1"}`)
		}(i)
	}
	wg.Wait()
	for i := range statuses {
		if errs[i] != nil || statuses[i] != 202 {
			t.Fatalf("create %d: %d %v", i, statuses[i], errs[i])
		}
	}
	pulls, guests, inSlot := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }),
		readFake(f, func(f *fakeHotel) []string { return append([]string(nil), f.prefetchGuest...) }),
		readFake(f, func(f *fakeHotel) int { return f.createPulls })
	if pulls != 1 || guests[0] != "g1" {
		t.Fatalf("pulls %d as %q, want 1 as the create's guest g1", pulls, guests)
	}
	if inSlot != 0 {
		t.Fatalf("%d creates pulled inside their slot", inSlot)
	}
	createCountsZero(t, tc)
}

func TestCallerGoneDuringThePullStartsNoRoomAndTheImageStillLands(t *testing.T) {
	tc := newChain(t)
	f := onlyHotelB(t, tc, 4)
	setFake(f, func(f *fakeHotel) { f.pullDelay = time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := postColdCreate(ctx, tc, `{"image": "cold/gone:1"}`); err == nil {
		t.Fatal("the create answered before the caller left")
	}
	createCountsZero(t, tc)
	waitFor(t, "the pull to end", func() bool { return flightsDone(tc, "b") })
	if n := createsOn(tc)["b"]; n != 0 {
		t.Fatalf("%d creates reached the hotel for a caller that left", n)
	}
	// The pull went on without its create: the retry is warm.
	setFake(f, func(f *fakeHotel) { f.pullDelay = 0 })
	tc.room(t, "key1", map[string]any{"image": "cold/gone:1"})
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n != 1 {
		t.Fatalf("%d pulls, want 1: the retry should find the image warm", n)
	}
}

func TestCreateTimeoutEndsAWaitOnAPull(t *testing.T) {
	tc := newChain(t)
	f := onlyHotelB(t, tc, 4)
	setFake(f, func(f *fakeHotel) { f.pullDelay = 2 * time.Second })
	t0 := time.Now()
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "cold/late:1", "create_timeout_seconds": 1})
	took := time.Since(t0)
	if status != 503 || errCode(doc) != "create_timeout" {
		t.Fatalf("want 503 create_timeout, got %d %v", status, doc)
	}
	if took < 900*time.Millisecond || took > 1800*time.Millisecond {
		t.Fatalf("answered after %v, want about 1 s", took)
	}
	createCountsZero(t, tc)
	if n := createsOn(tc)["b"]; n != 0 {
		t.Fatalf("%d creates reached the hotel", n)
	}
	waitFor(t, "the pull to end", func() bool { return flightsDone(tc, "b") })
	tc.room(t, "key1", map[string]any{"image": "cold/late:1", "create_timeout_seconds": 1})
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n != 1 {
		t.Fatalf("%d pulls, want 1", n)
	}
}

func TestFailedPullLeavesTheCreateToPullInItsSlot(t *testing.T) {
	tc := newChain(t)
	f := onlyHotelB(t, tc, 4)
	setFake(f, func(f *fakeHotel) { f.failRef, f.pullOnCreate = "bad/img:1", 100*time.Millisecond })
	tc.room(t, "key1", map[string]any{"image": "bad/img:1"})
	if n := readFake(f, func(f *fakeHotel) int { return f.createPulls }); n != 1 {
		t.Fatalf("%d creates pulled in the slot, want 1 after the failed pull", n)
	}
	// No mark from a failed pull: the next create tries again.
	tc.room(t, "key1", map[string]any{"image": "bad/img:1"})
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n != 2 {
		t.Fatalf("%d pulls, want 2", n)
	}
}

func TestWarmMarkEndsWhenTheHotelGoesDownOrItExpires(t *testing.T) {
	tc := newChain(t)
	f := onlyHotelB(t, tc, 4)
	pulls := func() int { return readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }) }
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	if n := pulls(); n != 1 {
		t.Fatalf("%d pulls, want 1", n)
	}
	setHotel(tc, "b", func(h *hotel) { tc.b.hotelWentDown(h) }) // a reboot wipes a sealed store
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	if n := pulls(); n != 2 {
		t.Fatalf("%d pulls after the hotel went down, want 2", n)
	}
	old := createPullFresh
	createPullFresh = 50 * time.Millisecond
	t.Cleanup(func() { createPullFresh = old })
	time.Sleep(100 * time.Millisecond)
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	if n := pulls(); n != 3 {
		t.Fatalf("%d pulls after the mark expired, want 3", n)
	}
	// Another guest's create of the same image pulls as that guest.
	status, doc := tc.call(t, "key2", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 202 {
		t.Fatalf("g2 create: %d %v", status, doc)
	}
	if g := readFake(f, func(f *fakeHotel) string { return f.prefetchGuest[len(f.prefetchGuest)-1] }); g != "g2" {
		t.Fatalf("pull sent as %q, want g2", g)
	}
}

// A broker roll changes nothing: without pull_outside_slot on the hotel, the
// create pulls inside its slot as before.
func TestPullOutsideSlotIsOffByDefault(t *testing.T) {
	tc := newChain(t)
	f := onlyHotelB(t, tc, 4)
	setPullOutsideSlot(tc.b.hotelByID("b"), false)
	setFake(f, func(f *fakeHotel) { f.pullOnCreate = 50 * time.Millisecond })
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n != 0 {
		t.Fatalf("%d pulls on a hotel without pull_outside_slot", n)
	}
	if n := readFake(f, func(f *fakeHotel) int { return f.createPulls }); n != 1 {
		t.Fatalf("%d creates pulled in the slot, want 1", n)
	}
}

func TestRegistryAuthCreateSendsNoPullOutsideTheSlot(t *testing.T) {
	tc := r6Chain(t, "", nil)
	serveGuestTLS(t, tc, "c")
	setPullOutsideSlot(tc.b.hotelByID("c"), true)
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": authImage("acme/private:1")})
	if status != 202 || doc["hotel"] != "c" {
		t.Fatalf("create with registry_auth: %d %v", status, doc)
	}
	if n := readFake(tc.hotels["c"], func(f *fakeHotel) int { return len(f.prefetch) }); n != 0 {
		t.Fatalf("%d pulls for a create with its own registry login: the login goes only in the create", n)
	}
}

func TestQuarantinedHotelTakesNoPullOutsideTheSlot(t *testing.T) {
	tc := newChain(t)
	onlyHotelB(t, tc, 4)
	setHotel(tc, "b", func(h *hotel) { h.quarantineUntil.Store(time.Now().Add(time.Minute).UnixNano()) })
	// claimForImport refuses a quarantined hotel; the pull is not made and
	// nothing else changes for the create.
	h := tc.b.hotelByID("b")
	g := tc.b.guests["g1"]
	f := tc.b.createPullFor(context.Background(), g, h, placement{image: "alpine:3.20"})
	if f == nil {
		t.Fatal("want a flight")
	}
	<-f.done
	if n := readFake(tc.hotels["b"], func(f *fakeHotel) int { return len(f.prefetch) }); n != 0 {
		t.Fatalf("%d pulls on a quarantined hotel", n)
	}
	tc.b.mu.Lock()
	claims := h.claims
	tc.b.mu.Unlock()
	if claims != 0 {
		t.Fatalf("claims %d after a refused pull", claims)
	}
}

func TestPullNoCreateWaitsForAnyMoreIsDroppedBeforeItStarts(t *testing.T) {
	tc := newChain(t)
	f := onlyHotelB(t, tc, 1) // one pull at a time on b
	setFake(f, func(f *fakeHotel) { f.pullDelay = time.Second })
	done := make(chan int, 1)
	go func() {
		st, _ := postColdCreate(context.Background(), tc, `{"image": "cold/first:1"}`)
		done <- st
	}()
	waitFor(t, "the first pull to start", func() bool { return readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }) == 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := postColdCreate(ctx, tc, `{"image": "cold/second:1"}`); err == nil {
		t.Fatal("the second create answered before its caller left")
	}
	// Dropped at once, while the first pull still holds the one pull slot:
	// no flight or goroutine stays queued for it (Codex P2 on #959).
	waitFor(t, "the second pull to be dropped", func() bool {
		p := &tc.b.hotelByID("b").createPulls
		p.mu.Lock()
		defer p.mu.Unlock()
		_, queued := p.flights[createPullKey{"g1", "cold/second:1"}]
		_, first := p.flights[createPullKey{"g1", "cold/first:1"}]
		return !queued && first
	})
	if st := <-done; st != 202 {
		t.Fatalf("first create: %d", st)
	}
	waitFor(t, "every pull to end", func() bool { return flightsDone(tc, "b") })
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n != 1 {
		t.Fatalf("%d pulls, want 1: the second image had no create left when its turn came", n)
	}
	createCountsZero(t, tc)
}

// A prefetch answer that is not "done" (a kit that answers before the pull
// ends) leaves no mark: the create still goes on, and the next one asks again.
func TestPrefetchNotDoneLeavesNoWarmMark(t *testing.T) {
	tc := newChain(t)
	f := onlyHotelB(t, tc, 4)
	setFake(f, func(f *fakeHotel) { f.prefetchState = "running" })
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n != 2 {
		t.Fatalf("%d pulls, want 2: a not-done answer must not mark the image warm", n)
	}
}

// pull_outside_slot of a config file hotel changes with a reload, no restart.
func TestReloadTurnsPullOutsideSlotOnAndOff(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	h := rg.b.hotelByID("h1")
	if h.pullsOutsideSlot() {
		t.Fatal("pull_outside_slot on before any config set it")
	}
	c.Hotels[0].PullOutsideSlot = true
	code, doc := rg.reload(c, "operator-key")
	if code != 200 {
		t.Fatalf("reload: %d %v", code, doc)
	}
	if got, _ := doc["hotels_pull_outside_slot_changed"].([]any); len(got) != 1 || got[0] != "h1" || !h.pullsOutsideSlot() {
		t.Fatalf("after reload on: changed %v, on %v", doc["hotels_pull_outside_slot_changed"], h.pullsOutsideSlot())
	}
	c.Hotels[0].PullOutsideSlot = false
	if code, doc := rg.reload(c, "operator-key"); code != 200 || h.pullsOutsideSlot() {
		t.Fatalf("reload off: %d %v, on %v", code, doc, h.pullsOutsideSlot())
	}
}

// A ready-room claim takes a running room and never waits on a pull, native
// or compat, even while a pull of that same image never ends on the hotel.
// A create of the image there, with no ready room left, does wait on it.
func TestReadyRoomClaimNeverWaitsOnAPull(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 2, func(c *config) { c.Hotels[0].PullOutsideSlot = true })
	h := cc.b.hotelByID("a")
	k := createPullKey{"g1", nodeImage()}
	stuck := &createPullFlight{key: k, done: make(chan struct{}), dropped: make(chan struct{}), waiters: 1, started: true}
	p := &h.createPulls
	p.mu.Lock()
	p.flights = map[createPullKey]*createPullFlight{k: stuck}
	p.mu.Unlock()
	t.Cleanup(func() { close(stuck.done) })
	creates := cc.hotelCreates("a")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t0 := time.Now()
	native := cc.native(ctx, "key1", "N1", nativeBody("a"))
	compat := cc.create(ctx, "key1", "C1", claimCreateBody("a"))
	took := time.Since(t0)
	if native.status != 202 || compat.status != 201 {
		t.Fatalf("claims: native %d %s, compat %d %s", native.status, native.body, compat.status, compat.body)
	}
	if took > 2*time.Second || cc.claimsOn("a") != 2 || cc.hotelCreates("a") != creates {
		t.Fatalf("claims took %v, %d claimed, %d hotel creates: want both claimed at once and no create", took, cc.claimsOn("a"), cc.hotelCreates("a")-creates)
	}

	r := cc.native(ctx, "key1", "N2", nativeBodyWith(map[string]any{"create_timeout_seconds": 1}))
	if r.status != 503 || nativeCodeOf(r) != "create_timeout" {
		t.Fatalf("a create of the pulling image with no ready room: %d %s, want 503 create_timeout", r.status, r.body)
	}
}

// The operator turns pull_outside_slot on; a miner's own join cannot.
func TestEnrollerCannotSetPullOutsideSlot(t *testing.T) {
	tc := newChainState(t, t.TempDir())
	body := map[string]any{"id": "m1", "api": "https://127.0.0.1:1", "health": "https://127.0.0.1:1", "key": joinKey, "sealed": true,
		"miner_hotkey": minerHotkey, "pull_outside_slot": true}
	if status, doc := tc.call(t, "enroller-key", "POST", "/v1/broker/hotels", body); status != 403 || errCode(doc) != "enroller_scope" {
		t.Fatalf("enroller join with pull_outside_slot: %d %v", status, doc)
	}
	delete(body, "pull_outside_slot")
	if _, doc := tc.call(t, "enroller-key", "POST", "/v1/broker/hotels", body); errCode(doc) == "enroller_scope" {
		t.Fatalf("the same join without pull_outside_slot is out of scope too, so the test proves nothing: %v", doc)
	}
}
