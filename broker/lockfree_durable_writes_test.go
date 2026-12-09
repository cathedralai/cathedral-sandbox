package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// assertMuUnlocked proves b.mu can be acquired without waiting while a caller
// is blocked inside durableSync. Fails promptly if b.mu is held.
func assertMuUnlocked(t *testing.T, b *broker, where string) time.Duration {
	t.Helper()
	got := make(chan time.Duration, 1)
	go func() {
		t0 := time.Now()
		b.mu.Lock()
		d := time.Since(t0)
		b.mu.Unlock()
		got <- d
	}()
	select {
	case d := <-got:
		return d
	case <-time.After(250 * time.Millisecond):
		t.Fatalf("%s: b.mu stayed locked across durableSync (fsync)", where)
		return 0
	}
}

// blockNextDurableSync installs a durableSync hook that blocks the first call
// whose filename contains matchSubstr, returning channels to observe entry and
// release the blocked sync. Always restores durableSync via t.Cleanup.
func blockNextDurableSync(t *testing.T, matchSubstr string) (entered <-chan struct{}, release func()) {
	t.Helper()
	orig := durableSync
	enteredCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var tripped atomic.Bool
	var once sync.Once
	durableSync = func(f *os.File) error {
		if strings.Contains(filepath.Base(f.Name()), matchSubstr) && tripped.CompareAndSwap(false, true) {
			close(enteredCh)
			<-releaseCh
		}
		return orig(f)
	}
	doRelease := func() {
		once.Do(func() { close(releaseCh) })
	}
	t.Cleanup(func() {
		doRelease()
		durableSync = orig
	})
	return enteredCh, doRelease
}

func TestBrokerMuNotHeldAcrossEscapeDestroyFsync(t *testing.T) {
	tc := newChainState(t, t.TempDir())
	h := escapeSlot(t, tc)
	tc.b.escDestroyWait = 50 * time.Millisecond

	// 1. Launch record flush (noteEscapeLaunch -> saveEscapeSlotsIfDirty) runs off b.mu.
	entered, release := blockNextDurableSync(t, escapeSlotsFile)
	flushDone := make(chan struct{})
	go func() {
		tc.b.saveEscapeSlotsIfDirty()
		close(flushDone)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("saveEscapeSlotsIfDirty never reached durableSync")
	}
	assertMuUnlocked(t, tc.b, "saveEscapeSlotsIfDirty")
	release()
	<-flushDone

	// 2. POST escape-destroy (retire write) runs off b.mu and does not expose
	// an uncommitted retire while fsync is in flight.
	entered, release = blockNextDurableSync(t, escapeSlotsFile)
	type resp struct {
		status int
		raw    []byte
	}
	destroyCh := make(chan resp, 1)
	go func() {
		s, raw := destroy(t, tc, escFence())
		destroyCh <- resp{s, raw}
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("escape-destroy retire never reached durableSync")
	}
	assertMuUnlocked(t, tc.b, "handleEscapeDestroy(retire)")
	if !escAdmitted(tc, h) {
		t.Fatal("launch became unadmitted before durableSync completed")
	}
	if n := len(hostPending(t, tc)); n != 0 {
		t.Fatalf("retire offered to host before durableSync completed: %d", n)
	}
	release()
	r1 := <-destroyCh
	if r1.status != 503 || !strings.Contains(string(r1.raw), "escape_destroy_pending") {
		t.Fatalf("first destroy: %d %s", r1.status, r1.raw)
	}

	// 3. POST escape-retire (host stop confirm write) runs off b.mu.
	entered, release = blockNextDurableSync(t, escapeSlotsFile)
	confirmCh := make(chan int, 1)
	go func() {
		confirmCh <- hostConfirm(t, tc, escReport1, escBinding1)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("escape-retire confirm never reached durableSync")
	}
	assertMuUnlocked(t, tc.b, "handleEscapeRetire(confirm)")
	release()
	if s := <-confirmCh; s != 200 {
		t.Fatalf("confirm: %d", s)
	}

	// 4. POST escape-destroy (final result write) runs off b.mu.
	entered, release = blockNextDurableSync(t, escapeSlotsFile)
	destroyCh2 := make(chan resp, 1)
	go func() {
		s, raw := destroy(t, tc, escFence())
		destroyCh2 <- resp{s, raw}
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("escape-destroy result never reached durableSync")
	}
	assertMuUnlocked(t, tc.b, "handleEscapeDestroy(result)")
	release()
	r2 := <-destroyCh2
	if r2.status != 200 {
		t.Fatalf("final destroy: %d %s", r2.status, r2.raw)
	}
	wantDestroyed(t, r2.raw)
}

func TestBrokerMuNotHeldAcrossListSilentFsync(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	h := rg.b.hotelByID("h1")

	rg.b.mu.Lock()
	h.listSilent = true
	h.listFails = listSilentFails
	h.listAnswered = time.Now().Add(-listSilentAfter)
	rg.b.recordListSilentLocked(h)
	rg.b.mu.Unlock()

	entered, release := blockNextDurableSync(t, listSilentFile)
	done := make(chan struct{})
	go func() {
		rg.b.saveListSilent()
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("saveListSilent never reached durableSync")
	}
	assertMuUnlocked(t, rg.b, "saveListSilent")
	release()
	<-done

	raw, err := os.ReadFile(filepath.Join(c.StateDir, listSilentFile))
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]string
	if err := json.Unmarshal(raw, &saved); err != nil || saved["h1"] == "" {
		t.Fatalf("saved: %v err=%v", saved, err)
	}
}

func TestBrokerMuNotHeldAcrossReloadReservationsAndDrainsFsync(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	// First PATCH drain=true so a reload changing the file's drain writes hotel-drains.json.
	r := httptest.NewRequest("PATCH", "/v1/broker/hotels/h1", strings.NewReader(`{"drain": true}`))
	r.Header.Set("Authorization", "Bearer operator-key")
	w := httptest.NewRecorder()
	rg.b.handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("PATCH drain: %d %s", w.Code, w.Body)
	}

	entered, release := blockNextDurableSync(t, drainsFile)
	c.Hotels[0].Drain = true
	reloadDone := make(chan int, 1)
	go func() {
		code, _ := rg.reload(c, "operator-key")
		reloadDone <- code
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("reloadConfig drains write never reached durableSync")
	}
	assertMuUnlocked(t, rg.b, "reloadConfig(drains)")
	release()
	if code := <-reloadDone; code != 200 {
		t.Fatalf("reload: %d", code)
	}
}

func TestBrokerMuNotHeldAcrossLendLoggedReservationsFsync(t *testing.T) {
	dir := t.TempDir()
	tc := configReserved(t, dir)
	h := tc.b.hotelByID("a")
	tc.b.mu.Lock()
	h.cfgMu.Lock()
	setReservation(h, "", "")
	h.cfg.LentFrom = "g2"
	h.cfgMu.Unlock()
	tc.b.mu.Unlock()

	entered, release := blockNextDurableSync(t, reservationsFile)
	done := make(chan struct{})
	go func() {
		tc.b.saveLendStateLogged(h)
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("saveLendStateLogged never reached durableSync for reservations")
	}
	assertMuUnlocked(t, tc.b, "saveLendStateLogged(reservations)")
	release()
	<-done
}

func TestBrokerMuNotHeldAcrossJoinAndLeaveFsync(t *testing.T) {
	dir := t.TempDir()
	tc := newChainState(t, dir)

	// Join writes hotels.json outside b.mu.
	entered, release := blockNextDurableSync(t, runtimeHotelsFile)
	joinDone := make(chan struct{})
	go func() {
		joinOperatorSealed(t, tc, "j-lockfree", 4)
		close(joinDone)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("joinHotel never reached durableSync")
	}
	assertMuUnlocked(t, tc.b, "joinHotel(runtimeHotels)")
	release()
	<-joinDone

	// Leave writes hotels.json outside b.mu.
	entered, release = blockNextDurableSync(t, runtimeHotelsFile)
	leaveDone := make(chan int, 1)
	go func() {
		s, _ := tc.call(t, "operator-key", "DELETE", "/v1/broker/hotels/j-lockfree", nil)
		leaveDone <- s
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("leaveHotel never reached durableSync")
	}
	assertMuUnlocked(t, tc.b, "leaveHotel(runtimeHotels)")
	release()
	if s := <-leaveDone; s != 204 {
		t.Fatalf("leave: %d", s)
	}
}

func TestBrokerMuNotHeldAcrossDedicationReservationsFsync(t *testing.T) {
	tc := newDedChain(t)

	// POST /v1/broker/dedications writes hotel-reservations.json outside b.mu.
	entered, release := blockNextDurableSync(t, reservationsFile)
	dedDone := make(chan int, 1)
	go func() {
		s, _ := dedPost(t, tc, map[string]any{"hotel": "a", "client_id": dedID, "label": "Acme"})
		dedDone <- s
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("createDedication never reached durableSync for reservations")
	}
	assertMuUnlocked(t, tc.b, "createDedication(reservations)")
	release()
	if s := <-dedDone; s != 201 {
		t.Fatalf("createDedication: %d", s)
	}
}

// BenchmarkBrokerMuDuringDurableFsync measures b.mu lock/unlock latency while
// a background goroutine continuously runs writeFileDurable with a simulated
// 5 ms NVMe fsync stall. Because durable writes run outside b.mu, lock latency
// stays at the sub-microsecond floor instead of stalling for milliseconds.
func BenchmarkBrokerMuDuringDurableFsync(b *testing.B) {
	dir := b.TempDir()
	br := &broker{
		cfg:             config{StateDir: dir},
		listSilentSaved: map[string]time.Time{"h1": time.Now().UTC()},
	}
	orig := durableSync
	durableSync = func(f *os.File) error {
		time.Sleep(5 * time.Millisecond)
		return nil
	}
	defer func() { durableSync = orig }()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				br.saveListSilent()
			}
		}
	}()
	// Wait until at least one durableSync stall is active.
	time.Sleep(2 * time.Millisecond)

	b.ResetTimer()
	var maxHold time.Duration
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		br.mu.Lock()
		d := time.Since(t0)
		br.mu.Unlock()
		if d > maxHold {
			maxHold = d
		}
	}
	b.StopTimer()
	close(stop)
	wg.Wait()
	b.ReportMetric(float64(maxHold.Microseconds()), "max_wait_us")
	if maxHold > 4*time.Millisecond {
		b.Fatalf("b.mu waited %v during 5 ms durableSync stall (expected sub-ms)", maxHold)
	}
}
