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

// onlyHotelB leaves hotel b the one hotel up, with slots create slots and no
// queue moves, and returns its fake.
func onlyHotelB(t *testing.T, tc *testChain, slots int) *fakeHotel {
	t.Helper()
	setHotel(tc, "a", func(h *hotel) { h.ok = false })
	setHotel(tc, "c", func(h *hotel) { h.ok = false })
	tc.b.cfg.MaxQueueWaitSeconds = -1
	setHotel(tc, "b", func(h *hotel) { h.sem = make(chan struct{}, slots) })
	return tc.hotels["b"]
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

func TestPullOutsideSlotOffPullsInTheSlot(t *testing.T) {
	tc := newChain(t)
	f := onlyHotelB(t, tc, 4)
	off := false
	tc.b.cfg.PullOutsideSlot = &off
	setFake(f, func(f *fakeHotel) { f.pullOnCreate = 50 * time.Millisecond })
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n != 0 {
		t.Fatalf("%d pulls with pull_outside_slot false", n)
	}
	if n := readFake(f, func(f *fakeHotel) int { return f.createPulls }); n != 1 {
		t.Fatalf("%d creates pulled in the slot, want 1", n)
	}
}

func TestRegistryAuthCreateSendsNoPullOutsideTheSlot(t *testing.T) {
	tc := r6Chain(t, "", nil)
	serveGuestTLS(t, tc, "c")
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
	if st := <-done; st != 202 {
		t.Fatalf("first create: %d", st)
	}
	waitFor(t, "every pull to end", func() bool { return flightsDone(tc, "b") })
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n != 1 {
		t.Fatalf("%d pulls, want 1: the second image had no create left when its turn came", n)
	}
	createCountsZero(t, tc)
}
