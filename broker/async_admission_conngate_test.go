package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writePassVerifierScript(tb testing.TB, dir string) string {
	tb.Helper()
	p := filepath.Join(dir, "verify.sh")
	script := "#!/bin/sh\necho '{\"verdict\":\"PASS\",\"attestation\":{\"amd\":{\"product\":\"Genoa\"}}}'\n"
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		tb.Fatal(err)
	}
	return p
}

// TestSyncLoopHealthContinuesDuringStalledAttestation proves SB-05:
// while GET /room/attestation (or AMD KDS / signed-list verification) blocks
// on an external stall, syncLoop keeps polling /room/health on its ticker,
// h.ok never flips false, only one attestation runs per hotel (single-flight),
// and b.mu stays unlocked across the remote call.
func TestSyncLoopHealthContinuesDuringStalledAttestation(t *testing.T) {
	origTick := syncLoopIntervalNs.Swap(int64(25 * time.Millisecond))
	t.Cleanup(func() { syncLoopIntervalNs.Store(origTick) })

	att := snpAttestation(t, attestOpts{measurement: 0xab, chip: 7})
	var healthCalls atomic.Int64
	var attestCalls atomic.Int64
	attestEntered := make(chan struct{})
	attestRelease := make(chan struct{})
	var enteredOnce sync.Once
	var releaseOnce sync.Once
	releaseAttest := func() { releaseOnce.Do(func() { close(attestRelease) }) }
	t.Cleanup(releaseAttest)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/room/health":
			healthCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"slots":4,"sandboxes_running":0,"live":{"cpu_pct":1,"mem_pct":10,"mem_gib":16,"load1":0.1}}`))
		case "/v1/quota":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"limits":{"running_sandboxes":4},"usage":{"running_sandboxes":0}}`))
		case "/v1/sandboxes":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sandboxes":[]}`))
		case "/room/attestation":
			attestCalls.Add(1)
			enteredOnce.Do(func() { close(attestEntered) })
			select {
			case <-attestRelease:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(att)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	verifier := writePassVerifierScript(t, dir)
	hc := hotelConfig{
		ID:          "h-async",
		Name:        "h-async",
		API:         srv.URL,
		Health:      srv.URL,
		Concurrency: 4,
		Sealed:      true,
	}
	h := newHotel(hc, "test-key")
	b := &broker{
		cfg: config{
			StateDir:           dir,
			SealedMeasurements: []string{strings.Repeat("ab", 48)},
			AMDVerifier:        &amdVerifierConfig{Command: []string{verifier}, ARKSHA256: arkPins{strings.Repeat("a", 64)}},
		},
		guests:     map[string]*guestState{},
		byKey:      map[string]*guestState{},
		byUUID:     map[string]*room{},
		guestRooms: map[string]map[string]map[string]struct{}{},
		tombs:      map[string][]tombstone{},
		ended:      map[string]*guestEnded{},
		shares:     map[string]*liveShare{},
		started:    time.Now(),
	}
	b.hset.Store(&hotelSet{list: []*hotel{h}, byID: map[string]*hotel{h.cfg.ID: h}})

	b.startSync(context.Background(), h)
	t.Cleanup(func() {
		releaseAttest()
		h.stop()
		<-h.syncDone
	})

	// Wait for the async attestation worker to block on /room/attestation.
	select {
	case <-attestEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("async attestation worker never started /room/attestation")
	}

	// While attestation is blocked, b.mu must stay completely unlocked.
	assertMuUnlocked(t, b, "syncLoop while /room/attestation is blocked")

	// Health polling must keep ticking repeatedly while attestation stays blocked.
	startHealth := healthCalls.Load()
	b.mu.Lock()
	firstOK := h.lastOK
	b.mu.Unlock()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if healthCalls.Load() >= startHealth+5 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := healthCalls.Load() - startHealth; got < 5 {
		t.Fatalf("health polling stalled during blocked attestation: only %d new ticks", got)
	}
	b.mu.Lock()
	ok := h.ok
	lastOK := h.lastOK
	downSince := h.downSince
	b.mu.Unlock()
	if !ok || !downSince.IsZero() || !lastOK.After(firstOK) {
		t.Fatalf("hotel health degraded while attestation blocked: ok=%v downSince=%v lastOK=%v firstOK=%v", ok, downSince, lastOK, firstOK)
	}
	// Single-flight: despite >= 5 health ticks, only 1 attestation call ran.
	if n := attestCalls.Load(); n != 1 {
		t.Fatalf("attestation single-flight violated: %d concurrent calls, want 1", n)
	}

	// Release attestation: the hotel should become admitted cleanly.
	releaseAttest()
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		admitted := b.admitted(h, time.Now())
		b.mu.Unlock()
		if admitted {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	b.mu.Lock()
	admitted := b.admitted(h, time.Now())
	reason := h.adm.reason
	b.mu.Unlock()
	if !admitted {
		t.Fatalf("hotel not admitted after attestation unblocked: reason=%q", reason)
	}
}

// TestSyncLoopCancelWhileAttestationBlockedPreservesAdmission proves that
// stopping a hotel's syncLoop while a background re-attestation is blocked
// returns cleanly (h.syncDone closes) and never wipes an earlier admission pass.
func TestSyncLoopCancelWhileAttestationBlockedPreservesAdmission(t *testing.T) {
	origTick := syncLoopIntervalNs.Swap(int64(25 * time.Millisecond))
	t.Cleanup(func() { syncLoopIntervalNs.Store(origTick) })

	entered := make(chan struct{})
	var enteredOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/room/health":
			_, _ = w.Write([]byte(`{"ok":true,"slots":2}`))
		case "/v1/quota":
			_, _ = w.Write([]byte(`{"limits":{},"usage":{}}`))
		case "/v1/sandboxes":
			_, _ = w.Write([]byte(`{"sandboxes":[]}`))
		case "/room/attestation":
			enteredOnce.Do(func() { close(entered) })
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	verifier := writePassVerifierScript(t, dir)
	h := newHotel(hotelConfig{ID: "h-cancel", API: srv.URL, Health: srv.URL, Concurrency: 2, Sealed: true}, "test-key")
	passAt := time.Now()
	h.adm.attestedAt = passAt
	h.adm.checkedAt = time.Now().Add(-2 * time.Minute) // due for re-check

	b := &broker{
		cfg: config{
			StateDir:           dir,
			SealedMeasurements: []string{strings.Repeat("ab", 48)},
			AMDVerifier:        &amdVerifierConfig{Command: []string{verifier}, ARKSHA256: arkPins{strings.Repeat("a", 64)}},
		},
		guests:     map[string]*guestState{},
		byKey:      map[string]*guestState{},
		byUUID:     map[string]*room{},
		guestRooms: map[string]map[string]map[string]struct{}{},
		tombs:      map[string][]tombstone{},
		ended:      map[string]*guestEnded{},
		shares:     map[string]*liveShare{},
		started:    time.Now(),
	}
	b.hset.Store(&hotelSet{list: []*hotel{h}, byID: map[string]*hotel{h.cfg.ID: h}})

	b.startSync(context.Background(), h)
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("re-attestation never entered /room/attestation")
	}

	h.stop()
	select {
	case <-h.syncDone:
	case <-time.After(3 * time.Second):
		t.Fatal("syncLoop did not exit promptly after h.stop() while attestation was blocked")
	}

	b.mu.Lock()
	gotPass := h.adm.attestedAt
	running := h.adm.running
	b.mu.Unlock()
	if !gotPass.Equal(passAt) {
		t.Fatalf("cancellation wiped prior admission pass: got %v, want %v", gotPass, passAt)
	}
	if running {
		t.Fatal("h.adm.running remained true after syncLoop exited")
	}
}

// TestSignedMeasurementsRefreshSingleFlightTTLAndOffLock proves SB-05's
// signed-list refresh cache: concurrent callers coalesce into one HTTP fetch,
// no mutex is held across the remote fetch, canceled callers unblock promptly,
// and calls inside the 30 s TTL reuse the cached release.
func TestSignedMeasurementsRefreshSingleFlightTTLAndOffLock(t *testing.T) {
	origCache := signedMeas
	signedMeas = &signedMeasurementsCache{}
	t.Cleanup(func() { signedMeas = origCache })

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	meas := strings.Repeat("11", 48)
	now := time.Now().UTC()
	raw := signSealedHotelsDoc(t, priv, map[string]any{
		"schema":       signedMeasurementsSchema,
		"release":      json.Number("7"),
		"generated_at": now.Format(time.RFC3339),
		"valid_from":   now.Add(-time.Hour).Format(time.RFC3339),
		"valid_until":  now.Add(24 * time.Hour).Format(time.RFC3339),
		"key_id":       "k1",
		"hotels": map[string]any{
			"h1": map[string]any{
				"chip_id":      strings.Repeat("aa", 64),
				"measurements": []any{meas},
			},
		},
	})

	var fetches atomic.Int64
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once
	var releaseOnce sync.Once
	doRelease := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(doRelease)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		enteredOnce.Do(func() { close(entered) })
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	t.Cleanup(srv.Close)

	b := &broker{
		cfg: config{
			SignedMeasurementsURL:       srv.URL,
			SignedMeasurementsAdmission: true,
			SignedMeasurementsPins: map[string]signedMeasurementPin{
				"k1": {
					PublicKeyHex: hex.EncodeToString(pub),
					NotBefore:    now.Add(-time.Hour).Format(time.RFC3339),
					NotAfter:     now.Add(24 * time.Hour).Format(time.RFC3339),
				},
			},
		},
	}

	const waiters = 8
	var wg sync.WaitGroup
	wg.Add(waiters)
	for i := 0; i < waiters; i++ {
		go func() {
			defer wg.Done()
			b.refreshSignedMeasurements(context.Background())
		}()
	}

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("refreshSignedMeasurements never issued HTTP fetch")
	}

	// While the HTTP fetch is blocked, neither b.mu nor signedMeas.mu may be held.
	assertMuUnlocked(t, b, "refreshSignedMeasurements HTTP fetch")
	allowDone := make(chan struct{})
	go func() {
		_, _ = signedMeas.allow("h1", meas)
		close(allowDone)
	}()
	select {
	case <-allowDone:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("signedMeas.mu stayed locked across remote HTTP fetch")
	}

	// A waiter whose context cancels must return immediately without hanging.
	cctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	cancelDone := make(chan struct{})
	go func() {
		b.refreshSignedMeasurements(cctx)
		close(cancelDone)
	}()
	select {
	case <-cancelDone:
	case <-time.After(time.Second):
		t.Fatal("canceled refreshSignedMeasurements caller did not unblock promptly")
	}

	doRelease()
	wg.Wait()

	if n := fetches.Load(); n != 1 {
		t.Fatalf("single-flight expected 1 HTTP fetch for %d concurrent callers, got %d", waiters, n)
	}
	if ok, why := signedMeas.allow("h1", meas); !ok {
		t.Fatalf("signed measurement not allowed after refresh: %s", why)
	}

	// A follow-up call inside signedMeasurementsRefreshEvery (30 s) must reuse cache.
	b.refreshSignedMeasurements(context.Background())
	if n := fetches.Load(); n != 1 {
		t.Fatalf("TTL cache missed: expected 1 fetch total, got %d", n)
	}
}

// TestHotel429RetryAfterIsCappedAtMaxHotelRetryAfter proves SB-13:
// a hotel sending an extreme 429 Retry-After (e.g. 8640000 s) is capped at
// maxHotelRetryAfter (300 s) both for the hotel's rest window and the response,
// while normal values (e.g. 7 s) and missing values (default 2 s) stay unchanged.
func TestHotel429RetryAfterIsCappedAtMaxHotelRetryAfter(t *testing.T) {
	fh := &failingHotels{}
	tc := r6Chain(t, "", fh.wrap)
	body429 := map[string]any{"error": map[string]any{"code": "busy", "message": "try later"}}

	for _, c := range []struct {
		name    string
		header  string
		wantRA  int
		maxRest time.Duration
		minRest time.Duration
	}{
		{"huge 429 capped at maxHotelRetryAfter", "8640000", maxHotelRetryAfter, time.Duration(maxHotelRetryAfter+2) * time.Second, time.Duration(maxHotelRetryAfter-2) * time.Second},
		{"normal 429 kept unchanged", "7", 7, 9 * time.Second, 5 * time.Second},
		{"missing 429 defaults to 2", "", 2, 4 * time.Second, time.Second},
	} {
		for _, id := range []string{"a", "b", "c"} {
			setHotel(tc, id, func(h *hotel) { h.backoffUntil, h.failed, h.rejected = time.Time{}, 0, 0 })
		}
		fh.set(429, body429, false)
		fh.setRetryAfter(c.header)

		status, hdr, doc := tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
		if status != 429 {
			t.Fatalf("%s: got status %d %v", c.name, status, doc)
		}
		if got := hdr.Get("Retry-After"); got != strconv.Itoa(c.wantRA) {
			t.Fatalf("%s: Retry-After=%q, want %d (doc=%v)", c.name, got, c.wantRA, doc)
		}
		if doc["retry_after"] != float64(c.wantRA) {
			t.Fatalf("%s: body retry_after=%v, want %d", c.name, doc["retry_after"], c.wantRA)
		}
		var left time.Duration
		setHotel(tc, "b", func(h *hotel) { left = time.Until(h.backoffUntil) })
		if left < c.minRest || left > c.maxRest {
			t.Fatalf("%s: hotel rest left=%v, want in [%v, %v]", c.name, left, c.minRest, c.maxRest)
		}
	}
}

// TestConnGateShortReservePreventsExecStarvation proves SB-12:
//   - default (data_conn_short_reserve == 0) keeps one shared pool and identical stats
//   - opt-in (data_conn_short_reserve > 0) caps long ops (exec/prefetch/snapshot) to
//     data_conns - reserve so creates, status reads, and deletes succeed immediately
//     even when long execs saturate every long slot.
func TestConnGateShortReservePreventsExecStarvation(t *testing.T) {
	// 1. Config bounds & enroller scope.
	if err := checkDataConnConfig(hotelConfig{DataConns: 10, DataConnShortReserve: 4}); err != nil {
		t.Fatalf("valid reserve refused: %v", err)
	}
	for _, bad := range []hotelConfig{
		{DataConns: 10, DataConnShortReserve: -1},
		{DataConns: 10, DataConnShortReserve: 10},
		{DataConns: 10, DataConnShortReserve: 12},
	} {
		if checkDataConnConfig(bad) == nil {
			t.Fatalf("invalid short reserve accepted: %+v", bad)
		}
	}
	if !isLongHotelOp("POST", "/v1/sandboxes/r1/exec") ||
		!isLongHotelOp("POST", "/v1/sandboxes/r1/execs") ||
		!isLongHotelOp("GET", "/v1/sandboxes/r1/execs/e1") ||
		!isLongHotelOp("POST", "/v1/images/prefetch") ||
		!isLongHotelOp("POST", "/v1/sandboxes/r1/snapshot") ||
		!isLongHotelOp("POST", "/v1/snapshots/s1/offload") {
		t.Fatal("expected long hotel ops to classify as long")
	}
	if isLongHotelOp("POST", "/v1/sandboxes") ||
		isLongHotelOp("DELETE", "/v1/sandboxes/r1") ||
		isLongHotelOp("GET", "/v1/sandboxes/r1") ||
		isLongHotelOp("POST", "/v1/sandboxes/r1/heartbeat") ||
		isLongHotelOp("GET", "/v1/sandboxes/r1/receipts") {
		t.Fatal("expected short CRUD hotel ops to classify as short")
	}

	// Default-off gate keeps longSlots nil and exact original stats keys.
	gOff := newConnGate(hotelConfig{DataConns: 4})
	if gOff.longSlots != nil || gOff.shortReserve != 0 {
		t.Fatalf("default gate should have short reserve off: %+v", gOff)
	}
	if _, has := gOff.stats()["data_conn_short_reserve"]; has {
		t.Fatalf("default-off stats unexpectedly included data_conn_short_reserve: %v", gOff.stats())
	}

	// Enroller cannot set data_conn_short_reserve on miner join.
	tcEnr := newChainState(t, t.TempDir())
	body := map[string]any{"id": "m-res", "api": "https://127.0.0.1:1", "health": "https://127.0.0.1:1",
		"key": joinKey, "sealed": true, "miner_hotkey": minerHotkey, "data_conn_short_reserve": 2}
	if status, doc := tcEnr.call(t, "enroller-key", "POST", "/v1/broker/hotels", body); status != 403 || errCode(doc) != "enroller_scope" {
		t.Fatalf("enroller join with data_conn_short_reserve: %d %v", status, doc)
	}

	// 2. End-to-end starvation prevention: 2 long execs saturate longSlots (4-2=2),
	// 3rd exec gets 503 sold_out, while room create, GET, and DELETE succeed immediately.
	tc, releaseExecs := execChain(t, t.TempDir())
	bid1 := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	hid := hotelOf(bid1)
	// Keep only this hotel eligible so room creates must land on it.
	for _, id := range []string{"a", "b", "c"} {
		if id != hid {
			setHotel(tc, id, func(h *hotel) { h.ok = false })
		}
	}
	g := newConnGate(hotelConfig{DataConns: 4, DataConnShortReserve: 2, DataConnWaitSeconds: 1})
	g.wait = 150 * time.Millisecond
	tc.b.hotelByID(hid).conns = g

	var execWG sync.WaitGroup
	execWG.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer execWG.Done()
			_, _, _ = tc.rawCall(t, "key1", "POST", "/v1/sandboxes/"+bid1+"/exec", map[string]any{"cmd": []string{"long"}})
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(g.longSlots) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(g.longSlots) != 2 || len(g.slots) != 2 {
		t.Fatalf("expected 2 long slots in use, got long=%d total=%d", len(g.longSlots), len(g.slots))
	}

	// Verify stats show short reserve and long_conns_in_use.
	st := g.stats()
	if st["data_conn_short_reserve"] != 2 || st["long_conns_in_use"] != 2 {
		t.Fatalf("unexpected stats while long slots saturated: %v", st)
	}

	// A 3rd long exec cannot steal reserved short slots and gets 503 sold_out.
	status, hdr, doc := tc.rawCall(t, "key1", "POST", "/v1/sandboxes/"+bid1+"/exec", map[string]any{"cmd": []string{"true"}})
	if status != 503 || errCode(doc) != "sold_out" || hdr.Get("Retry-After") != "5" {
		t.Fatalf("3rd exec with long slots saturated: %d %v Retry-After=%q", status, doc, hdr.Get("Retry-After"))
	}

	// Short ops (create + status + delete) succeed immediately using the reserved slots!
	t0 := time.Now()
	status, _, created := tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 202 {
		t.Fatalf("room create starved while long execs filled longSlots: %d %v", status, created)
	}
	bid2 := created["id"].(string)
	if s, _, gdoc := tc.rawCall(t, "key1", "GET", "/v1/sandboxes/"+bid2, nil); s != 200 {
		t.Fatalf("room status starved while long execs filled longSlots: %d %v", s, gdoc)
	}
	if s, _, ddoc := tc.rawCall(t, "key1", "DELETE", "/v1/sandboxes/"+bid2, nil); s != 204 && s != 200 {
		t.Fatalf("room delete starved while long execs filled longSlots: %d %v", s, ddoc)
	}
	if took := time.Since(t0); took > 2*time.Second {
		t.Fatalf("short ops waited unexpectedly while long slots were full: %v", took)
	}

	releaseExecs()
	execWG.Wait()
	if len(g.slots) != 0 || len(g.longSlots) != 0 {
		t.Fatalf("connection slots leaked after execs finished: total=%d long=%d", len(g.slots), len(g.longSlots))
	}
}

// BenchmarkBrokerMuDuringRemoteAttestation measures b.mu lock/unlock latency
// while background goroutines continuously run syncAdmission and
// refreshSignedMeasurements against remote HTTP endpoints with a simulated
// 10 ms network/KDS latency. Because no lock is held across remote calls,
// b.mu acquisition stays at the sub-microsecond floor instead of stalling.
func BenchmarkBrokerMuDuringRemoteAttestation(b *testing.B) {
	origCache := signedMeas
	signedMeas = &signedMeasurementsCache{}
	defer func() { signedMeas = origCache }()

	att := snpAttestation(b, attestOpts{measurement: 0xab, chip: 9})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(10 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(att)
	}))
	defer srv.Close()

	dir := b.TempDir()
	verifier := writePassVerifierScript(b, dir)
	h := newHotel(hotelConfig{ID: "h-bench", API: srv.URL, Health: srv.URL, Concurrency: 4, Sealed: true}, "test-key")
	br := &broker{
		cfg: config{
			StateDir:           dir,
			SealedMeasurements: []string{strings.Repeat("ab", 48)},
			AMDVerifier:        &amdVerifierConfig{Command: []string{verifier}, ARKSHA256: arkPins{strings.Repeat("a", 64)}},
		},
		guests:     map[string]*guestState{},
		byKey:      map[string]*guestState{},
		byUUID:     map[string]*room{},
		guestRooms: map[string]map[string]map[string]struct{}{},
		tombs:      map[string][]tombstone{},
		ended:      map[string]*guestEnded{},
		shares:     map[string]*liveShare{},
		started:    time.Now(),
	}
	br.hset.Store(&hotelSet{list: []*hotel{h}, byID: map[string]*hotel{h.cfg.ID: h}})

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			br.mu.Lock()
			h.adm.checkedAt = time.Time{} // force due each pass
			br.mu.Unlock()
			br.syncAdmission(ctx, h, true)
		}
	}()
	// Wait until remote attestation is actively in flight.
	time.Sleep(5 * time.Millisecond)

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
	cancel()
	wg.Wait()
	b.ReportMetric(float64(maxHold.Microseconds()), "max_wait_us")
	if maxHold > 4*time.Millisecond {
		b.Fatalf("b.mu waited %v during 10 ms remote attestation stall (expected sub-ms)", maxHold)
	}
}
