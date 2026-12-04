package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Refill after a reboot (refill.go, const's Fix 2).

const (
	refillAgent = "ghcr.io/acme/agent:1" // g1 creates rooms of it
	refillTool  = "ghcr.io/beta/tool:2"  // g2 creates rooms of it
)

// refillChain is newChainState with refill_images n on hotel b in the config
// file, b the one hotel up, and b's fake holding what was pulled on it.
func refillChain(t *testing.T, stateDir string, n int) (*testChain, *fakeHotel) {
	t.Helper()
	tc := newChainState(t, stateDir)
	setRefillConfig(t, tc, "b", n, nil)
	tc.start(t)
	onlyB(tc)
	f := tc.hotels["b"]
	setFake(f, func(f *fakeHotel) { f.holdsPulled = true })
	return tc, f
}

// setRefillConfig writes refill_images and refill_stop_used_pct of hotel id
// into tc's config file; the next tc.start reads them.
func setRefillConfig(t *testing.T, tc *testChain, id string, n int, stop *float64) {
	t.Helper()
	raw, err := os.ReadFile(tc.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var c config
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	for i := range c.Hotels {
		if c.Hotels[i].ID == id {
			c.Hotels[i].RefillImages, c.Hotels[i].RefillStopUsedPct = n, stop
		}
	}
	raw, _ = json.Marshal(c)
	if err := os.WriteFile(tc.cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func onlyB(tc *testChain) {
	setHotel(tc, "a", func(h *hotel) { h.ok = false })
	setHotel(tc, "c", func(h *hotel) { h.ok = false })
}

func createImage(t *testing.T, tc *testChain, key, image string) {
	t.Helper()
	status, doc := tc.call(t, key, "POST", "/v1/sandboxes", map[string]any{"image": image})
	if status != 202 || doc["hotel"] != "b" {
		t.Fatalf("create of %s as %s: %d %v", image, key, status, doc)
	}
}

// rebootHotel is a reboot of hotel id: its image store is empty (the disk key
// is new at every boot), the broker saw it down, and it answers again.
// Calls the fake got before are forgotten.
func rebootHotel(tc *testChain, id string) {
	setFake(tc.hotels[id], func(f *fakeHotel) {
		f.pulled, f.cached = nil, nil
		f.prefetch, f.prefetchGuest, f.imageGets = nil, nil, nil
	})
	setHotel(tc, id, func(h *hotel) {
		h.ok = false
		tc.b.hotelWentDown(h)
	})
}

// prefetchedAs is "guest ref" of every prefetch f got.
func prefetchedAs(f *fakeHotel) []string {
	return readFake(f, func(f *fakeHotel) []string {
		var out []string
		for i, body := range f.prefetch {
			out = append(out, f.prefetchGuest[i]+" "+body["images"].([]any)[0].(string))
		}
		slices.Sort(out)
		return out
	})
}

func setWant(tc *testChain, id, guest, ref string, at time.Time) {
	setHotel(tc, id, func(h *hotel) { putWantLocked(h, guest, ref, at) })
}

// The const case: the hotel reboots with an empty store. When it answers
// again the images its guests' creates used and a guest prefetch are pulled
// back, each as its own guest: the GET that asks whether the hotel holds it
// and the pull both carry that guest, never the operator, so the hotel's
// per-guest image ownership applies.
func TestRefillPullsBackAfterTheHotelComesBackWiped(t *testing.T) {
	tc, f := refillChain(t, t.TempDir(), 8)
	createImage(t, tc, "key1", refillAgent)
	createImage(t, tc, "key2", refillTool)
	prefetchDone(t, tc, "key1", map[string]any{"images": []string{guestImage}, "hotels": []string{"b"}})

	rebootHotel(tc, "b")
	syncNow(tc, "b")                                                              // the come-up starts the refill
	want := []string{"g1 " + refillAgent, "g1 " + guestImage, "g2 " + refillTool} // sorted
	waitFor(t, "the refill", func() bool { return len(prefetchedAs(f)) >= len(want) })
	time.Sleep(300 * time.Millisecond)
	if got := prefetchedAs(f); !slices.Equal(got, want) {
		t.Fatalf("pulled back %v; want %v", got, want)
	}
	gets := readFake(f, func(f *fakeHotel) []string { return slices.Sorted(slices.Values(f.imageGets)) })
	if !slices.Equal(gets, want) {
		t.Fatalf("asked the hotel %v; want each ref once, as its guest: %v", gets, want)
	}
	tc.b.mu.Lock()
	h := tc.b.hotelByID("b")
	warm := h.guestWarm["g1"][refillAgent] && h.guestWarm["g2"][refillTool]
	tc.b.mu.Unlock()
	if !warm {
		t.Fatal("pulled back images not warm for their guests")
	}
}

// Off (the default): the come-up replays the guest prefetch only, as before,
// creates keep nothing, and nothing is saved.
func TestRefillIsOffByDefault(t *testing.T) {
	dir := t.TempDir()
	tc := newChainState(t, dir)
	onlyB(tc)
	f := tc.hotels["b"]
	createImage(t, tc, "key1", refillAgent)
	prefetchDone(t, tc, "key1", map[string]any{"images": []string{guestImage}, "hotels": []string{"b"}})
	rebootHotel(tc, "b")
	syncNow(tc, "b")
	waitFor(t, "the replay", func() bool { return len(prefetchedAs(f)) >= 1 })
	time.Sleep(300 * time.Millisecond)
	if got := prefetchedAs(f); !slices.Equal(got, []string{"g1 " + guestImage}) {
		t.Fatalf("replayed %v; want the prefetch only", got)
	}
	tc.b.saveRefillListsIfChanged()
	if _, err := os.Stat(filepath.Join(dir, refillFile)); !os.IsNotExist(err) {
		t.Fatalf("%s with the refill off: %v", refillFile, err)
	}
}

// The broker dies with the hotel (an out-of-memory kill takes both). The
// saved list and its pin mark survive the broker restart, and the hotel,
// back with an empty store, gets them pulled back.
func TestRefillListSurvivesABrokerRestart(t *testing.T) {
	dir := t.TempDir()
	tc, f := refillChain(t, dir, 8)
	createImage(t, tc, "key1", refillAgent)
	prefetchDone(t, tc, "key1", map[string]any{"images": []string{guestImage}, "hotels": []string{"b"}})
	tc.b.notePinned(tc.b.hotelByID("b"), "g1", guestImage, map[string]any{"pin": "pinned"})
	tc.b.saveRefillListsIfChanged() // the state save loop's tick
	path := filepath.Join(dir, refillFile)
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%s: %v %v; want mode 0600", refillFile, st, err)
	}

	rebootHotel(tc, "b")
	tc.start(t) // a new broker on the same state_dir and config
	onlyB(tc)
	h := tc.b.hotelByID("b")
	tc.b.mu.Lock()
	kept := len(h.guestWant["g1"]) == 2 && h.guestPinned["g1"][guestImage] && !h.guestPinned["g1"][refillAgent]
	tc.b.mu.Unlock()
	if !kept {
		t.Fatalf("after the restart: want %v, pinned %v", h.guestWant, h.guestPinned)
	}
	setHotel(tc, "b", func(h *hotel) { h.ok = false }) // a new broker has not seen it up yet
	syncNow(tc, "b")
	want := []string{"g1 " + refillAgent, "g1 " + guestImage} // sorted
	waitFor(t, "the refill after the restart", func() bool { return len(prefetchedAs(f)) >= len(want) })
	if got := prefetchedAs(f); !slices.Equal(got, want) {
		t.Fatalf("pulled back %v; want %v", got, want)
	}
}

// A refill with slow pulls in flight on the hotel never delays a warm create
// (no pull slot, no create slot), and a cold create's pull outside the slot
// (create_pull.go) starts at once: the refill holds at most 2 of the 4 pull
// slots and takes none while a create's pull waits.
func TestRefillNeverDelaysAWarmCreate(t *testing.T) {
	tc, f := refillChain(t, t.TempDir(), 8)
	h := tc.b.hotelByID("b")
	setPullOutsideSlot(h, true)
	for i := range 6 {
		setWant(tc, "b", "g1", "ghcr.io/acme/refill:"+string(rune('a'+i)), time.Now().Add(-time.Duration(i)*time.Minute))
	}
	setFake(f, func(f *fakeHotel) { f.pullDelay = 2 * time.Second }) // a create held behind a refill pull would wait about this long
	warm := "ghcr.io/acme/warm:1"
	h.createPulls.mu.Lock()
	h.createPulls.warm = map[createPullKey]time.Time{{"g1", warm}: time.Now()} // pulled here a moment ago
	h.createPulls.mu.Unlock()
	setFake(f, func(f *fakeHotel) { f.markPulled(warm) })

	done := make(chan struct{})
	go func() { tc.b.refillHotel(h); close(done) }()
	t.Cleanup(func() {
		setHotel(tc, "b", func(h *hotel) { h.ok = false }) // stops the refill
		<-done
	})
	waitFor(t, "two refill pulls in flight", func() bool { return readFake(f, func(f *fakeHotel) int { return f.prefetchNow }) == 2 })

	t0 := time.Now()
	createImage(t, tc, "key1", warm)
	if took := time.Since(t0); took > 700*time.Millisecond {
		t.Fatalf("warm create took %v during the refill", took)
	}

	cold := "ghcr.io/acme/cold:1"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { _, _ = postColdCreate(ctx, tc, `{"image":"`+cold+`"}`) }()
	t1 := time.Now()
	waitFor(t, "the cold create's pull", func() bool {
		return slices.Contains(prefetchedAs(f), "g1 "+cold)
	})
	if took := time.Since(t1); took > 700*time.Millisecond {
		t.Fatalf("cold create's pull started after %v", took)
	}
	h.createPulls.mu.Lock()
	refills := h.createPulls.refills
	h.createPulls.mu.Unlock()
	if peak := readFake(f, func(f *fakeHotel) int { return f.prefetchPeak }); refills > 2 || peak > 3 {
		t.Fatalf("refill holds %d slots, %d pulls at once; want at most 2 refill pulls plus the create's", refills, peak)
	}
}

// A refill takes no pull slot while a create's pull waits for one, and holds
// at most refillPullsFor of them.
func TestRefillSlotGoesToAWaitingCreatePullFirst(t *testing.T) {
	tc := newChain(t)
	h := tc.b.hotelByID("b") // concurrency 4: 4 pull slots, 2 for a refill
	p := &h.createPulls
	k := createPullKey{"g1", "ghcr.io/acme/cold:1"}
	p.mu.Lock()
	p.flights = map[createPullKey]*createPullFlight{k: {key: k, done: make(chan struct{}), dropped: make(chan struct{}), waiters: 1}}
	p.mu.Unlock()
	var stop atomic.Bool
	stopped := func() bool { return stop.Load() }
	got := make(chan bool, 1)
	go func() { got <- tc.b.takeRefillSlot(h, stopped) }()
	select {
	case <-got:
		t.Fatal("the refill took a pull slot while a create's pull waited")
	case <-time.After(3 * refillRetry):
	}
	p.mu.Lock()
	delete(p.flights, k) // the create's pull took its slot
	p.mu.Unlock()
	select {
	case ok := <-got:
		if !ok {
			t.Fatal("refused a slot")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no slot after the create's pull left")
	}
	if !tc.b.takeRefillSlot(h, stopped) {
		t.Fatal("second refill slot refused")
	}
	go func() { got <- tc.b.takeRefillSlot(h, stopped) }()
	time.Sleep(3 * refillRetry)
	stop.Store(true)
	if <-got {
		t.Fatal("a third refill slot of 4")
	}
	tc.b.releaseRefillSlot(h)
	tc.b.releaseRefillSlot(h)
	if p.refills != 0 || len(p.sem) != 0 {
		t.Fatalf("after release: %d refills, %d slots held", p.refills, len(p.sem))
	}
}

// The refill never starts the image cleanup: at 71% of the scratch (default
// stop line 70) it pulls nothing, and from 60% it stops once it crosses 70.
// The prefetch line still applies when it is lower.
func TestRefillStopsUnderTheCleanupLine(t *testing.T) {
	pct := func(v float64) *float64 { return &v }
	tc, f := refillChain(t, t.TempDir(), 8)
	h := tc.b.hotelByID("b")
	for i := range 6 {
		setWant(tc, "b", "g1", "ghcr.io/acme/refill:"+string(rune('a'+i)), time.Now().Add(-time.Duration(i)*time.Minute))
	}
	calls := func() int {
		return readFake(f, func(f *fakeHotel) int { return len(f.prefetch) + len(f.imageGets) })
	}

	setHotel(tc, "b", func(h *hotel) { h.roomDataPct = pct(71); h.cfg.DiskAdmitUsedPct = pct(86) })
	tc.b.refillHotel(h)
	if n := calls(); n != 0 {
		t.Fatalf("at 71%%: %d hotel calls; want none", n)
	}

	setHotel(tc, "b", func(h *hotel) { h.roomDataPct = pct(60) })
	setFake(f, func(f *fakeHotel) {
		f.onPrefetch = func(string) { setHotel(tc, "b", func(h *hotel) { h.roomDataPct = pct(71) }) }
	})
	tc.b.refillHotel(h)
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n < 1 || n > refillPullsMax {
		t.Fatalf("from 60%%: %d pulls; want the ones in flight when it crossed 70 (1 to %d) of 6", n, refillPullsMax)
	}

	// refill_stop_used_pct 90 above the prefetch line (80, disk_admit unset):
	// the lower line wins.
	setFake(f, func(f *fakeHotel) { f.onPrefetch, f.prefetch, f.prefetchGuest, f.imageGets = nil, nil, nil, nil })
	setHotel(tc, "b", func(h *hotel) {
		h.roomDataPct, h.cfg.DiskAdmitUsedPct, h.cfg.RefillStopUsedPct = pct(82), nil, pct(90)
		tc.b.hotelWentDown(h) // nothing warm: every ref is listed again
	})
	tc.b.refillHotel(h)
	if n := calls(); n != 0 {
		t.Fatalf("at 82%% with stop 90 and prefetch line 80: %d hotel calls; want none", n)
	}
}

// The refill pulls the newest refill_images refs only.
func TestRefillTakesTheNewestImagesUpToItsCount(t *testing.T) {
	tc, f := refillChain(t, t.TempDir(), 2)
	now := time.Now()
	for i, ref := range []string{"ghcr.io/a/old:1", "ghcr.io/a/mid:1", "ghcr.io/a/new:1", "ghcr.io/a/newest:1"} {
		setWant(tc, "b", "g1", ref, now.Add(time.Duration(i-4)*time.Hour))
	}
	tc.b.refillHotel(tc.b.hotelByID("b"))
	if got, want := prefetchedAs(f), []string{"g1 ghcr.io/a/new:1", "g1 ghcr.io/a/newest:1"}; !slices.Equal(got, want) {
		t.Fatalf("pulled %v; want %v", got, want)
	}
}

// A hotel that answers image_store_full ends the refill.
func TestRefillStopsWhenTheStoreIsFull(t *testing.T) {
	tc, f := refillChain(t, t.TempDir(), 8)
	for i := range 6 {
		setWant(tc, "b", "g1", "ghcr.io/acme/refill:"+string(rune('a'+i)), time.Now().Add(-time.Duration(i)*time.Minute))
	}
	setFake(f, func(f *fakeHotel) { f.prefetchFull = true })
	tc.b.refillHotel(tc.b.hotelByID("b"))
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) }); n < 1 || n > refillPullsMax {
		t.Fatalf("%d pulls after image_store_full; want the ones in flight (1 to %d) of 6", n, refillPullsMax)
	}
}

// A sealed hotel that came up attests again before any of a guest's list
// goes to it.
func TestRefillWaitsForTheHotelToBeAdmittedAgain(t *testing.T) {
	tc, f := refillChain(t, t.TempDir(), 8)
	h := tc.b.hotelByID("b")
	setWant(tc, "b", "g1", refillAgent, time.Now())
	h.cfgMu.Lock()
	h.cfg.RequireAttestation = true // strict: admitted only with a fresh attestation
	h.cfgMu.Unlock()
	done := make(chan struct{})
	go func() { tc.b.refillHotel(h); close(done) }()
	time.Sleep(4 * refillRetry)
	if n := readFake(f, func(f *fakeHotel) int { return len(f.prefetch) + len(f.imageGets) }); n != 0 {
		t.Fatalf("%d calls to a hotel not admitted again", n)
	}
	setHotel(tc, "b", func(h *hotel) { h.adm.attestedAt = time.Now() })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("no refill after the hotel was admitted")
	}
	if got := prefetchedAs(f); !slices.Equal(got, []string{"g1 " + refillAgent}) {
		t.Fatalf("pulled %v after admission", got)
	}
}

// A create keeps its image only when the refill can pull it as the guest
// alone, as the pull outside the slot does (create_pull.go).
func TestRefillKeepsOnlyImagesItCanPullAsTheGuest(t *testing.T) {
	tc, _ := refillChain(t, t.TempDir(), 8)
	h := tc.b.hotelByID("b")
	g := tc.b.guests["g1"]
	ownerCtx := context.WithValue(context.Background(), ownerHeadersKey{}, http.Header{"X-Owner": {"x"}})
	for _, c := range []struct {
		name string
		ctx  context.Context
		pl   placement
		keep bool
	}{
		{"plain", context.Background(), placement{image: refillAgent}, true},
		{"registry login", context.Background(), placement{image: "ghcr.io/acme/private:1", registryAuth: true}, false},
		{"snapshot fork", context.Background(), placement{image: "ghcr.io/acme/forked:1", snapshotRef: "snap_1"}, false},
		{"fresh create", context.Background(), placement{image: "ghcr.io/acme/fresh:1", fresh: &freshCreate{}}, false},
		{"owner signed", ownerCtx, placement{image: "ghcr.io/acme/owned:1"}, false},
		{"built on the hotel", context.Background(), placement{image: "cathedral-build-0123456789abcdef:latest"}, false},
		{"no image", context.Background(), placement{}, false},
	} {
		tc.b.mu.Lock()
		tc.b.noteCreateImage(c.ctx, h, g, c.pl)
		_, kept := h.guestWant["g1"][c.pl.image]
		tc.b.mu.Unlock()
		if kept != c.keep {
			t.Errorf("%s: kept %v, want %v", c.name, kept, c.keep)
		}
	}
}

// A file that does not read is kept aside; the broker starts with empty lists.
func TestUnreadableRefillFileIsKeptAside(t *testing.T) {
	dir := t.TempDir()
	tc, _ := refillChain(t, dir, 8)
	path := filepath.Join(dir, refillFile)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	tc.start(t)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the unreadable file is still in place: %v", err)
	}
	aside, _ := filepath.Glob(path + ".corrupt-*")
	if len(aside) != 1 {
		t.Fatalf("kept aside: %v", aside)
	}
	tc.b.mu.Lock()
	n := len(tc.b.hotelByID("b").guestWant)
	tc.b.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d guests listed from an unreadable file", n)
	}
}

func TestRefillConfigChecked(t *testing.T) {
	pct := func(v float64) *float64 { return &v }
	for _, c := range []struct {
		hc hotelConfig
		ok bool
	}{
		{hotelConfig{}, true},
		{hotelConfig{RefillImages: 64, RefillStopUsedPct: pct(70)}, true},
		{hotelConfig{RefillImages: -1}, false},
		{hotelConfig{RefillImages: refillImagesMax + 1}, false},
		{hotelConfig{RefillImages: 8, RefillStopUsedPct: pct(0)}, false},
		{hotelConfig{RefillImages: 8, RefillStopUsedPct: pct(100)}, false},
		{hotelConfig{RefillImages: 8, Concurrency: 1}, false}, // the refill would hold the only pull slot
		{hotelConfig{RefillImages: 8, Concurrency: 2}, true},
		{hotelConfig{RefillImages: 8}, true}, // 0 is the default, 16
		{hotelConfig{Concurrency: 1}, true},  // refill off: no limit
	} {
		if err := checkRefillConfig(c.hc); (err == nil) != c.ok {
			t.Errorf("%+v: %v, want ok %v", c.hc, err, c.ok)
		}
	}
}

func TestReloadTurnsRefillOnAndOff(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	h := rg.b.hotelByID("h1")
	stop := 60.0
	c.Hotels[0].RefillImages, c.Hotels[0].RefillStopUsedPct = 8, &stop
	code, doc := rg.reload(c, "operator-key")
	if code != 200 {
		t.Fatalf("reload: %d %v", code, doc)
	}
	if got, _ := doc["hotels_refill_changed"].([]any); len(got) != 1 || got[0] != "h1" || h.refillImages() != 8 || *h.cfg.RefillStopUsedPct != 60 {
		t.Fatalf("after reload on: changed %v, refill_images %d", doc["hotels_refill_changed"], h.refillImages())
	}
	c.Hotels[0].RefillImages = -1
	if code, _ := rg.reload(c, "operator-key"); code != 400 || h.refillImages() != 8 {
		t.Fatalf("reload with refill_images -1: %d, refill_images %d", code, h.refillImages())
	}
	c.Hotels[0].RefillImages, c.Hotels[0].RefillStopUsedPct = 0, nil
	if code, doc := rg.reload(c, "operator-key"); code != 200 || h.refillImages() != 0 || h.cfg.RefillStopUsedPct != nil {
		t.Fatalf("reload off: %d %v, refill_images %d", code, doc, h.refillImages())
	}
}

// refill_images is a config file setting: a miner's join is out of scope and
// an operator's join is refused too (its lists are read at start, before
// joined hotels).
func TestJoinCannotSetRefill(t *testing.T) {
	tc := newChainState(t, t.TempDir())
	body := map[string]any{"id": "m1", "api": "https://127.0.0.1:1", "health": "https://127.0.0.1:1", "key": joinKey, "sealed": true,
		"miner_hotkey": minerHotkey, "refill_images": 8}
	if status, doc := tc.call(t, "enroller-key", "POST", "/v1/broker/hotels", body); status != 403 || errCode(doc) != "enroller_scope" {
		t.Fatalf("enroller join with refill_images: %d %v", status, doc)
	}
	delete(body, "refill_images")
	body["refill_stop_used_pct"] = 60
	if status, doc := tc.call(t, "enroller-key", "POST", "/v1/broker/hotels", body); status != 403 || errCode(doc) != "enroller_scope" {
		t.Fatalf("enroller join with refill_stop_used_pct: %d %v", status, doc)
	}
	delete(body, "refill_stop_used_pct")
	if _, doc := tc.call(t, "enroller-key", "POST", "/v1/broker/hotels", body); errCode(doc) == "enroller_scope" {
		t.Fatalf("the same join without the refill fields is out of scope too, so the test proves nothing: %v", doc)
	}
	op := map[string]any{"id": "o1", "api": "https://127.0.0.1:1", "health": "https://127.0.0.1:1", "key": joinKey, "sealed": true, "refill_images": 8}
	if status, doc := tc.call(t, "operator-key", "POST", "/v1/broker/hotels", op); status != 400 || !strings.Contains(mustJSON(doc), "refill_images") {
		t.Fatalf("operator join with refill_images: %d %v", status, doc)
	}
}

// GET /v1/broker/stats shows the pull slots held now and the refill's share.
func TestStatsShowPullSlotUse(t *testing.T) {
	tc := newChain(t)
	h := tc.b.hotelByID("b")
	if !tc.b.takeRefillSlot(h, func() bool { return false }) {
		t.Fatal("no refill slot")
	}
	h.createPulls.sem <- struct{}{} // a create's pull holds one too
	t.Cleanup(func() { <-h.createPulls.sem; tc.b.releaseRefillSlot(h) })
	status, doc := tc.call(t, "key1", "GET", "/v1/broker/stats", nil)
	if status != 200 {
		t.Fatalf("stats: %d %v", status, doc)
	}
	for _, x := range doc["hotels"].([]any) {
		hs := x.(map[string]any)
		want := [2]float64{0, 0}
		if hs["id"] == "b" {
			want = [2]float64{2, 1}
		}
		if got := [2]float64{hs["pull_slots_used"].(float64), hs["refill_pulls"].(float64)}; got != want {
			t.Fatalf("hotel %v: pull_slots_used, refill_pulls %v; want %v", hs["id"], got, want)
		}
	}
}

// A refill always leaves at least one pull slot for creates (Codex P2 on
// #962): a one-slot hotel gives the refill none.
func TestRefillPullsLeaveACreateSlot(t *testing.T) {
	for capacity, want := range map[int]int{1: 0, 2: 1, 3: 1, 4: 2, 16: refillPullsMax} {
		if got := refillPullsFor(capacity); got != want || (capacity > 0 && got >= capacity) {
			t.Errorf("refillPullsFor(%d) = %d, want %d and fewer than %d", capacity, got, want, capacity)
		}
	}
}
