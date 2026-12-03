package main

// Tests of native_idem.go: Idempotency-Key on the native creates of a guest
// with native_idempotency on (Q2b). The rig is newChain's: fake sealed
// hotels a, b and c, guests g1 (key1) and g2 (key2), no ready rooms.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// idemChain is newChainState with native_idempotency on for the guests
// named, in the config file (so it survives a restart), and store bounds.
func idemChain(t *testing.T, stateDir string, store nativeIdemConfig, guests ...string) *testChain {
	t.Helper()
	tc := newChainState(t, stateDir)
	raw, err := os.ReadFile(tc.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	for i := range cfg.Guests {
		for _, id := range guests {
			if cfg.Guests[i].ID == id {
				cfg.Guests[i].NativeIdempotency = true
			}
		}
	}
	cfg.NativeIdemStore = store
	raw, _ = json.Marshal(cfg)
	if err := os.WriteFile(tc.cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	idemStart(t, tc)
	return tc
}

// idemStart (re)starts the broker and waits for its store to load.
func idemStart(t *testing.T, tc *testChain) {
	t.Helper()
	tc.start(t)
	within(t, "the native idempotency store's load", tc.b.nidem.loaded)
}

// idemNative sends a native create as guest key with Idempotency-Key idem.
func idemNative(ctx context.Context, t *testing.T, tc *testChain, key, idem string, body []byte) claimReply {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, "POST", tc.srv.URL+"/v1/sandboxes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			t.Errorf("native create: %v", err)
		}
		return claimReply{}
	}
	defer resp.Body.Close()
	var raw bytes.Buffer
	_, _ = raw.ReadFrom(resp.Body)
	return claimReply{resp.StatusCode, resp.Header, raw.Bytes()}
}

func idemBody(job string) []byte {
	return mustMarshal(map[string]any{"image": "alpine:3.20", "labels": map[string]string{"job": job}})
}

// hotelCreatesOf counts creates the hotels answered (after createDelay);
// hotelPostsOf counts them from the moment they arrive.
func hotelCreatesOf(tc *testChain) int {
	n := 0
	for _, c := range createsOn(tc) {
		n += c
	}
	return n
}

func hotelPostsOf(tc *testChain) int {
	n := 0
	for _, f := range tc.hotels {
		f.mu.Lock()
		for _, c := range f.calls {
			if c == "POST /v1/sandboxes" {
				n++
			}
		}
		f.mu.Unlock()
	}
	return n
}

func hotelRoomDeletesOf(tc *testChain) int {
	n := 0
	for _, f := range tc.hotels {
		f.mu.Lock()
		n += len(f.roomDeletes)
		f.mu.Unlock()
	}
	return n
}

func nidemHas(tc *testChain, guest, key string) bool {
	return tc.b.nidem.has(replayKey(guest, key), time.Now())
}

func setCreateDelay(tc *testChain, d time.Duration) {
	for _, f := range tc.hotels {
		f.mu.Lock()
		f.createDelay = d
		f.mu.Unlock()
	}
}

// Off by default: a guest without the switch keeps today's native create,
// which ignores the key, and the store holds nothing for it.
func TestNativeIdemOffByDefault(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	one := idemNative(context.Background(), t, tc, "key2", "K", idemBody("a"))
	two := idemNative(context.Background(), t, tc, "key2", "K", idemBody("a"))
	if one.status != 202 || two.status != 202 || docOf(one)["id"] == docOf(two)["id"] || nidemHas(tc, "g2", "K") {
		t.Fatalf("g2 without the switch: %s and %s, held %v; want two rooms and nothing held", one.body, two.body, nidemHas(tc, "g2", "K"))
	}
}

// The same key and body get the first room's answer, live and after a
// restart, with no second hotel create (so no second meter sighting). The
// answer is not in client-state.json.
func TestNativeIdemReplaysSameRoom(t *testing.T) {
	dir := t.TempDir()
	tc := idemChain(t, dir, nativeIdemConfig{}, "g1")
	ctx := context.Background()
	first := idemNative(ctx, t, tc, "key1", "K", idemBody("a"))
	if first.status != 202 || first.hdr.Get("X-Room-Receipt") == "" {
		t.Fatalf("first: %d %v %s", first.status, first.hdr, first.body)
	}
	check := func(when string) {
		t.Helper()
		again := idemNative(ctx, t, tc, "key1", "K", idemBody("a"))
		if again.status != 202 || !bytes.Equal(again.body, first.body) || !sameRoomHeaders(first.hdr, again.hdr) || again.hdr.Get("X-Broker-Hotel") != first.hdr.Get("X-Broker-Hotel") {
			t.Fatalf("%s: replay %d %v %s, want %v %s", when, again.status, again.hdr, again.body, first.hdr, first.body)
		}
		if n := hotelCreatesOf(tc); n != 1 {
			t.Fatalf("%s: %d hotel creates, want 1", when, n)
		}
	}
	check("live")
	if err := tc.b.nidem.flush(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := tc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, stateFile)); bytes.Contains(raw, []byte("|K")) {
		t.Fatalf("the native answer is in %s", stateFile)
	}
	idemStart(t, tc)
	check("after a restart")
}

// A request with the key of a create in flight waits for it and gets its
// answer; only the first makes a hotel create.
func TestNativeIdemConcurrentRetryWaits(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	setCreateDelay(tc, 500*time.Millisecond)
	waiting := waitingHook(t)
	owner := make(chan claimReply, 1)
	go func() { owner <- idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")) }()
	waitFor(t, "the owner's hotel create", func() bool { return hotelPostsOf(tc) == 1 })
	waiter := make(chan claimReply, 1)
	go func() { waiter <- idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")) }()
	within(t, "the waiter", waiting)
	o, w := <-owner, <-waiter
	if o.status != 202 || w.status != 202 || !bytes.Equal(o.body, w.body) || !sameRoomHeaders(o.hdr, w.hdr) {
		t.Fatalf("owner %d %s, waiter %d %s: want the owner's 202 twice", o.status, o.body, w.status, w.body)
	}
	if n := hotelPostsOf(tc); n != 1 {
		t.Fatalf("%d hotel creates, want the owner's one", n)
	}
}

// A 5xx is not kept: the next request with the same key and body runs again.
func TestNativeIdem5xxFreesKey(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	bad := mustMarshal(map[string]any{"image": "nosuch/x:1"}) // the fake hotel's 502 image_pull_failed
	for i := 1; i <= 2; i++ {
		r := idemNative(context.Background(), t, tc, "key1", "K", bad)
		if r.status != 502 || nidemHas(tc, "g1", "K") {
			t.Fatalf("try %d: %d %s, held %v; want 502, not kept", i, r.status, r.body, nidemHas(tc, "g1", "K"))
		}
		if n := hotelPostsOf(tc); n != i {
			t.Fatalf("try %d: %d hotel creates, want %d (the retry runs again)", i, n, i)
		}
	}
}

// A 4xx is not kept: it left no room, so the key is free for the corrected
// create, which gets a room (no 422).
func TestNativeIdem4xxFreesKey(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	r := idemNative(context.Background(), t, tc, "key1", "K", mustMarshal(map[string]any{"image": "alpine:3.20", "count": 0}))
	if r.status != 400 || errCode(docOf(r)) != "invalid_count" || nidemHas(tc, "g1", "K") {
		t.Fatalf("count 0: %d %s, held %v; want 400 invalid_count, not kept", r.status, r.body, nidemHas(tc, "g1", "K"))
	}
	if ok := idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")); ok.status != 202 || hotelCreatesOf(tc) != 1 {
		t.Fatalf("the corrected create: %d %s, %d hotel creates; want one room", ok.status, ok.body, hotelCreatesOf(tc))
	}
}

// Another body under a held key answers 422 in the native envelope and makes
// no room. Keys are per door: the compat door's replay is its own.
func TestNativeIdemOtherBody422(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	if first := idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")); first.status != 202 {
		t.Fatalf("first: %d %s", first.status, first.body)
	}
	other := idemNative(context.Background(), t, tc, "key1", "K", idemBody("b"))
	if other.status != 422 || nativeCodeOf(other) != "idempotency_key_reused" {
		t.Fatalf("another body: %d %s, want 422 idempotency_key_reused", other.status, other.body)
	}
	if n := hotelCreatesOf(tc); n != 1 {
		t.Fatalf("%d hotel creates, want 1", n)
	}
	if compat := postCreate(context.Background(), t, tc.srv.URL, "key1", "K", mustMarshal(map[string]any{"template": "room-1x4"})); compat.status >= 300 {
		t.Fatalf("compat door, same key: %d %s; want its own create", compat.status, compat.body)
	}
}

// One guest's key is its own: g2 sending g1's key and body gets its own
// room, and each replay returns that guest's room.
func TestNativeIdemPerGuest(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1", "g2")
	ctx := context.Background()
	one := idemNative(ctx, t, tc, "key1", "K", idemBody("a"))
	two := idemNative(ctx, t, tc, "key2", "K", idemBody("a"))
	if one.status != 202 || two.status != 202 || docOf(one)["id"] == docOf(two)["id"] {
		t.Fatalf("g1 %d %s, g2 %d %s: want two rooms", one.status, one.body, two.status, two.body)
	}
	for key, want := range map[string]claimReply{"key1": one, "key2": two} {
		if again := idemNative(ctx, t, tc, key, "K", idemBody("a")); !bytes.Equal(again.body, want.body) {
			t.Fatalf("%s replay: %s, want %s", key, again.body, want.body)
		}
	}
	if n := hotelCreatesOf(tc); n != 2 {
		t.Fatalf("%d hotel creates, want 2", n)
	}
}

// A keyed bulk create is kept whole and replayed. A keyed count above 1000
// is refused before anything runs, for a guest with the switch only.
func TestNativeIdemBulk(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	ctx := context.Background()
	body := mustMarshal(map[string]any{"image": "alpine:3.20", "count": 3})
	first := idemNative(ctx, t, tc, "key1", "B", body)
	if first.status != 202 || docOf(first)["count"] != 3.0 {
		t.Fatalf("bulk: %d %s", first.status, first.body)
	}
	if again := idemNative(ctx, t, tc, "key1", "B", body); again.status != 202 || !bytes.Equal(again.body, first.body) {
		t.Fatalf("bulk replay: %d %s, want %s", again.status, again.body, first.body)
	}
	if n := hotelCreatesOf(tc); n != 3 {
		t.Fatalf("%d hotel creates, want 3", n)
	}
	big := mustMarshal(map[string]any{"image": "alpine:3.20", "count": 1001})
	r := idemNative(ctx, t, tc, "key1", "C", big)
	if r.status != 400 || errCode(docOf(r)) != "invalid_count" || !strings.Contains(string(r.body), "Idempotency-Key") || nidemHas(tc, "g1", "C") {
		t.Fatalf("g1 keyed count 1001: %d %s, want 400 invalid_count, nothing held", r.status, r.body)
	}
	// g2 has no switch: today's path answers, here its room limit (5).
	if status, doc := tc.call(t, "operator-key", "PATCH", "/v1/broker/guests/g2", map[string]any{"max_rooms": 5}); status != 200 {
		t.Fatalf("PATCH g2: %d %v", status, doc)
	}
	if r := idemNative(ctx, t, tc, "key2", "C", big); r.status != 400 || errCode(docOf(r)) != "count_over_room_limit" {
		t.Fatalf("g2 keyed count 1001: %d %s, want today's count_over_room_limit", r.status, r.body)
	}
	if n := hotelCreatesOf(tc); n != 3 {
		t.Fatalf("the refused counts made %d hotel creates", n-3)
	}
	for _, c := range []struct {
		body string
		want bool
	}{{`{"count":1000}`, false}, {`{"count":1001}`, true}, {`{}`, false}, {`{"count":"x"}`, false}, {`not json`, false}} {
		if got := nativeKeyedCountRefusal([]byte(c.body)) != nil; got != c.want {
			t.Fatalf("nativeKeyedCountRefusal(%s) refused %v, want %v", c.body, got, c.want)
		}
	}
}

// Caller gone keeps today's path under a key: the room is reaped, nothing
// is kept, and the retry with the key makes a new room.
func TestNativeIdemCallerGoneReaps(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	setCreateDelay(tc, 600*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	gone := make(chan claimReply, 1)
	go func() { gone <- idemNative(ctx, t, tc, "key1", "K", idemBody("a")) }()
	waitFor(t, "the create at the hotel", func() bool { return hotelPostsOf(tc) == 1 })
	cancel()
	<-gone
	waitFor(t, "the reap of the first room", func() bool { return hotelRoomDeletesOf(tc) == 1 })
	waitFor(t, "the key freed", func() bool { return !nidemHas(tc, "g1", "K") })
	setCreateDelay(tc, 0)
	again := idemNative(context.Background(), t, tc, "key1", "K", idemBody("a"))
	if again.status != 202 || hotelCreatesOf(tc) != 2 || hotelRoomDeletesOf(tc) != 1 {
		t.Fatalf("retry: %d %s, %d hotel creates, %d deletes; want a new room and the first reaped",
			again.status, again.body, hotelCreatesOf(tc), hotelRoomDeletesOf(tc))
	}
}

// A request waiting on a create whose caller left does not get that
// caller's 499: it runs its own create and gets a room, which is then kept.
func TestNativeIdemWaiterRunsAfterOwnerLeft(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	setCreateDelay(tc, 600*time.Millisecond)
	waiting := waitingHook(t)
	ctx, cancel := context.WithCancel(context.Background())
	gone := make(chan claimReply, 1)
	go func() { gone <- idemNative(ctx, t, tc, "key1", "K", idemBody("a")) }()
	waitFor(t, "the owner's hotel create", func() bool { return hotelPostsOf(tc) == 1 })
	waiter := make(chan claimReply, 1)
	go func() { waiter <- idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")) }()
	within(t, "the waiter", waiting)
	cancel()
	<-gone
	w := <-waiter
	if w.status != 202 || hotelPostsOf(tc) != 2 || hotelRoomDeletesOf(tc) != 1 {
		t.Fatalf("waiter: %d %s, %d hotel creates, %d deletes; want its own room after the owner's was reaped",
			w.status, w.body, hotelPostsOf(tc), hotelRoomDeletesOf(tc))
	}
	if again := idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")); !bytes.Equal(again.body, w.body) || hotelPostsOf(tc) != 2 {
		t.Fatalf("replay after the waiter: %s, want %s", again.body, w.body)
	}
}

// A create the guest's own delete by label removed ran: its 409
// deleted_during_create is kept, and the retry gets it, not a new room.
func TestNativeIdemDeletedDuringCreateKept(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	setCreateDelay(tc, 500*time.Millisecond)
	first := make(chan claimReply, 1)
	go func() { first <- idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")) }()
	waitFor(t, "the create at the hotel", func() bool { return hotelPostsOf(tc) == 1 })
	if status, doc := tc.call(t, "key1", "DELETE", "/v1/sandboxes?label=job=a", nil); status >= 300 {
		t.Fatalf("delete by label: %d %v", status, doc)
	}
	r := <-first
	if r.status != 409 || nativeCodeOf(r) != "deleted_during_create" {
		t.Fatalf("first: %d %s, want 409 deleted_during_create", r.status, r.body)
	}
	setCreateDelay(tc, 0)
	if again := idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")); again.status != 409 || !bytes.Equal(again.body, r.body) || hotelPostsOf(tc) != 1 {
		t.Fatalf("retry: %d %s, %d hotel creates; want the kept 409 and no new create", again.status, again.body, hotelPostsOf(tc))
	}
}

// Switching the guest off keeps its held keys replaying; a new key goes back
// to today's path.
func TestNativeIdemKeyStaysAfterSwitchOff(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	ctx := context.Background()
	first := idemNative(ctx, t, tc, "key1", "K", idemBody("a"))
	if status, doc := tc.call(t, "operator-key", "PATCH", "/v1/broker/guests/g1", map[string]any{"native_idempotency": false}); status != 200 || doc["native_idempotency"] != nil {
		t.Fatalf("PATCH off: %d %v", status, doc)
	}
	if again := idemNative(ctx, t, tc, "key1", "K", idemBody("a")); !bytes.Equal(again.body, first.body) || hotelCreatesOf(tc) != 1 {
		t.Fatalf("held key after the switch is off: %s, %d creates; want the first answer", again.body, hotelCreatesOf(tc))
	}
	idemNative(ctx, t, tc, "key1", "N", idemBody("a"))
	idemNative(ctx, t, tc, "key1", "N", idemBody("a"))
	if n := hotelCreatesOf(tc); n != 3 || nidemHas(tc, "g1", "N") {
		t.Fatalf("a new key with the switch off: %d hotel creates, want 3 (today's path)", n)
	}
}

// A guest with ready_rooms and native_idempotency both on keeps the
// ready-room path (#947): the create claims, and its outcome is in the
// claim map, not this store.
func TestNativeIdemReadyRoomsWins(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, func(c *config) { c.Guests[0].NativeIdempotency = true })
	r := cc.native(context.Background(), "key1", "K", nativeBody("a"))
	if r.status != 202 || docOf(r)["run_id"] == nil {
		t.Fatalf("both flags: %d %s, want a claim", r.status, r.body)
	}
	if held, claimed := cc.b.nidem.has(replayKey("g1", "K"), time.Now()), cc.b.pool.claimOutcome(replayKey("g1", "K")) != nil; held || !claimed {
		t.Fatalf("both flags: held here %v, a claim outcome %v; want the claim outcome only", held, claimed)
	}
}

// A save never holds up a create: with a save held mid-write, a new keyed
// create and a replay both answer, and the held batch is written after.
func TestNativeIdemCreateNotBlockedBySave(t *testing.T) {
	dir := t.TempDir()
	tc := idemChain(t, dir, nativeIdemConfig{}, "g1")
	ctx := context.Background()
	first := idemNative(ctx, t, tc, "key1", "K1", idemBody("a"))
	inWrite, release := make(chan struct{}), make(chan struct{})
	releaseOnce := closeOnCleanup(t, release)
	var once sync.Once
	old := nativeIdemDuringWrite
	nativeIdemDuringWrite = func() { once.Do(func() { close(inWrite) }); <-release }
	t.Cleanup(func() { nativeIdemDuringWrite = old })
	saved := make(chan error, 1)
	go func() { saved <- tc.b.nidem.flush(time.Now()) }()
	within(t, "the save mid-write", inWrite)
	done := make(chan [2]claimReply, 1)
	go func() {
		done <- [2]claimReply{idemNative(ctx, t, tc, "key1", "K2", idemBody("b")), idemNative(ctx, t, tc, "key1", "K1", idemBody("a"))}
	}()
	select {
	case got := <-done:
		if got[0].status != 202 || !bytes.Equal(got[1].body, first.body) {
			t.Fatalf("during the save: new %d %s, replay %s", got[0].status, got[0].body, got[1].body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a create waited for the save")
	}
	releaseOnce()
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	nativeIdemDuringWrite = old
	if err := tc.b.nidem.flush(time.Now()); err != nil {
		t.Fatal(err)
	}
	s2 := loadNativeIdemStore(nativeIdemConfig{}, dir, time.Now())
	if !s2.has(replayKey("g1", "K1"), time.Now()) || !s2.has(replayKey("g1", "K2"), time.Now()) {
		t.Fatalf("after the saves: %d answers on disk, want K1 and K2", len(s2.m))
	}
}

// keepN puts n kept answers of guest into s, keys k<from> on, at times from
// at, one ms apart. Each has its own copy of body, as a live answer has.
func keepN(s *nativeIdemStore, guest string, from, n int, at time.Time, body, receipt []byte) {
	for i := from; i < from+n; i++ {
		keepOne(s, guest, fmt.Sprintf("k%d", i), at.Add(time.Duration(i-from)*time.Millisecond), body, receipt)
	}
}

func keepOne(s *nativeIdemStore, guest, key string, at time.Time, body, receipt []byte) {
	k := guest + "|/v1/sandboxes|" + key
	e, _ := s.begin(k, guest, "f", at)
	if e == nil { // the guest is at max_bytes_per_guest: the store refuses the key
		return
	}
	s.finish(e, 202, append([]byte(nil), body...), http.Header{"X-Room-Receipt": {string(receipt)}, "X-Broker-Hotel": {"a"}}, true, at)
}

// The TTL, live and after a load (a load keeps every answer within it, even
// with a lower cap: the cap only refuses new keys), and a segment goes once
// its successor is older than the TTL.
func TestNativeIdemStoreTTLAndCap(t *testing.T) {
	dir := t.TempDir()
	cfg := nativeIdemConfig{TTLSeconds: 3600, MaxPerGuest: 3}
	s := newNativeIdemStore(nativeIdemConfig{TTLSeconds: 3600}, dir) // the writer before the cap was lowered
	t0 := time.Now().Add(-30 * time.Minute)
	keepN(s, "ga", 0, 5, t0, []byte(`{"id":"x"}`), []byte("r"))
	keepN(s, "gb", 0, 1, t0, []byte(`{"id":"y"}`), []byte("r"))
	want := func(s *nativeIdemStore, when string, now time.Time, held ...string) {
		t.Helper()
		for _, k := range []string{"ga|/v1/sandboxes|k0", "ga|/v1/sandboxes|k1", "ga|/v1/sandboxes|k2", "ga|/v1/sandboxes|k3", "ga|/v1/sandboxes|k4", "gb|/v1/sandboxes|k0"} {
			in := false
			for _, h := range held {
				in = in || h == k
			}
			if s.has(k, now) != in {
				t.Fatalf("%s: %s held %v, want %v", when, k, s.has(k, now), in)
			}
		}
	}
	all := []string{"ga|/v1/sandboxes|k2", "ga|/v1/sandboxes|k3", "ga|/v1/sandboxes|k4", "gb|/v1/sandboxes|k0"}
	want(s, "live", time.Now(), append([]string{"ga|/v1/sandboxes|k0", "ga|/v1/sandboxes|k1"}, all...)...)
	if err := s.flush(t0); err != nil {
		t.Fatal(err)
	}
	want(loadNativeIdemStore(cfg, dir, time.Now()), "loaded", time.Now(), append([]string{"ga|/v1/sandboxes|k0", "ga|/v1/sandboxes|k1"}, all...)...)
	later := t0.Add(61 * time.Minute)
	want(s, "after the TTL", later)
	want(loadNativeIdemStore(cfg, dir, later), "loaded after the TTL", later)
	s.sweep(later)
	if len(s.m) != 0 || len(s.guests) != 0 {
		t.Fatalf("sweep left %d answers, %d guests", len(s.m), len(s.guests))
	}
	// Two more segments; the first goes once the second is older than the TTL.
	keepN(s, "ga", 0, 1, later, []byte(`{"id":"z"}`), []byte("r"))
	if err := s.flush(later); err != nil {
		t.Fatal(err)
	}
	keepN(s, "gb", 0, 1, later.Add(2*time.Hour), []byte(`{"id":"w"}`), []byte("r"))
	if err := s.flush(later.Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	segs, _ := s.segments()
	if len(segs) != 2 || !segs[0].start.Equal(time.Unix(0, later.UnixNano())) {
		t.Fatalf("segments %v, want the last two", segs)
	}
}

// A start reads the store in the background. Every other request serves at
// once; until the read ends, a keyed create of a guest with the switch
// answers 503 idempotency_store_loading with Retry-After 2. After it, the
// key replays the first room.
func TestNativeIdemLoadingAnswers503(t *testing.T) {
	dir := t.TempDir()
	tc := idemChain(t, dir, nativeIdemConfig{}, "g1")
	ctx := context.Background()
	first := idemNative(ctx, t, tc, "key1", "K", idemBody("a"))
	if first.status != 202 {
		t.Fatalf("first: %d %s", first.status, first.body)
	}
	if err := tc.b.nidem.flush(time.Now()); err != nil {
		t.Fatal(err)
	}
	inLoad, release := make(chan struct{}), make(chan struct{})
	releaseOnce := closeOnCleanup(t, release)
	old := nativeIdemDuringLoad
	nativeIdemDuringLoad = func() { close(inLoad); <-release }
	t.Cleanup(func() { nativeIdemDuringLoad = old })
	tc.start(t)
	within(t, "the load", inLoad)
	nativeIdemDuringLoad = old
	for _, key := range []string{"K", "N"} {
		r := idemNative(ctx, t, tc, "key1", key, idemBody("a"))
		if r.status != 503 || nativeCodeOf(r) != "idempotency_store_loading" || r.hdr.Get("Retry-After") != "2" {
			t.Fatalf("keyed create %s while loading: %d %v %s; want 503 idempotency_store_loading, Retry-After 2", key, r.status, r.hdr, r.body)
		}
	}
	if r := idemNative(ctx, t, tc, "key1", "", idemBody("b")); r.status != 202 {
		t.Fatalf("g1 create without a key while loading: %d %s", r.status, r.body)
	}
	if r := idemNative(ctx, t, tc, "key2", "K", idemBody("a")); r.status != 202 {
		t.Fatalf("g2 (no switch) keyed create while loading: %d %s", r.status, r.body)
	}
	if status, doc := tc.call(t, "key1", "GET", "/v1/sandboxes", nil); status != 200 {
		t.Fatalf("list while loading: %d %v", status, doc)
	}
	releaseOnce()
	within(t, "the end of the load", tc.b.nidem.loaded)
	if again := idemNative(ctx, t, tc, "key1", "K", idemBody("a")); again.status != 202 || !bytes.Equal(again.body, first.body) {
		t.Fatalf("after the load: %d %s, want the first answer %s", again.status, again.body, first.body)
	}
	if n := hotelCreatesOf(tc); n != 3 {
		t.Fatalf("%d hotel creates, want 3 (the first, g1 without a key, g2)", n)
	}
}

// A create in flight is never evicted or refused its answer: with the guest's
// count cap hit while a keyed create runs, a new key is refused, the retry of
// the running one still waits and gets its answer, and that answer is kept.
func TestNativeIdemEvictionSparesInFlight(t *testing.T) {
	for name, store := range map[string]nativeIdemConfig{"max_per_guest": {MaxPerGuest: 1}} {
		t.Run(name, func(t *testing.T) {
			tc := idemChain(t, "", store, "g1")
			ctx := context.Background()
			setCreateDelay(tc, 1200*time.Millisecond)
			owner := make(chan claimReply, 1)
			go func() { owner <- idemNative(ctx, t, tc, "key1", "K0", idemBody("a")) }()
			waitFor(t, "the owner's hotel create", func() bool { return hotelPostsOf(tc) == 1 })
			setCreateDelay(tc, 0)
			if r := idemNative(ctx, t, tc, "key1", "K1", idemBody("K1")); r.status != 202 {
				t.Fatalf("K1: %d %s", r.status, r.body)
			}
			if r := idemNative(ctx, t, tc, "key1", "K2", idemBody("K2")); r.status != 503 || nativeCodeOf(r) != "idempotency_store_full" {
				t.Fatalf("K2 at the cap: %d %s; want 503 idempotency_store_full", r.status, r.body)
			}
			if !nidemHas(tc, "g1", "K1") || nidemHas(tc, "g1", "K2") || !nidemHas(tc, "g1", "K0") {
				t.Fatalf("cap hit: K1 %v, K2 %v, K0 in flight %v; want K1 and K0", nidemHas(tc, "g1", "K1"), nidemHas(tc, "g1", "K2"), nidemHas(tc, "g1", "K0"))
			}
			waiting := waitingHook(t)
			retry := make(chan claimReply, 1)
			go func() { retry <- idemNative(ctx, t, tc, "key1", "K0", idemBody("a")) }()
			within(t, "the retry waiting", waiting)
			o, r := <-owner, <-retry
			if o.status != 202 || r.status != 202 || !bytes.Equal(o.body, r.body) || hotelPostsOf(tc) != 2 {
				t.Fatalf("owner %d %s, retry %d %s, %d hotel creates; want the owner's 202 twice and 2 creates", o.status, o.body, r.status, r.body, hotelPostsOf(tc))
			}
			if !nidemHas(tc, "g1", "K0") || !nidemHas(tc, "g1", "K1") {
				t.Fatalf("after: K0 %v, K1 %v; want both kept (no live key dropped)", nidemHas(tc, "g1", "K0"), nidemHas(tc, "g1", "K1"))
			}
		})
	}
}

// A create in flight outlives the TTL, a sweep and both caps: only kept
// answers expire or are evicted.
func TestNativeIdemInFlightNeverEvicted(t *testing.T) {
	s := newNativeIdemStore(nativeIdemConfig{TTLSeconds: 60, MaxPerGuest: 1, MaxBytesPerGuest: 1}, "")
	t0 := time.Now()
	k := "g|/v1/sandboxes|K"
	e, owner := s.begin(k, "g", "f", t0)
	if !owner {
		t.Fatal("begin: not the owner")
	}
	later := t0.Add(time.Hour)
	keepN(s, "g", 0, 3, later, []byte(`{"id":"x"}`), []byte("r"))
	s.sweep(later.Add(time.Hour))
	if again, own := s.begin(k, "g", "f", later.Add(time.Hour)); own || again != e {
		t.Fatalf("after the TTL, a sweep and the caps: owner %v, same entry %v; want the create in flight", own, again == e)
	}
	s.finish(e, 202, []byte(`{"id":"k"}`), nil, true, later.Add(time.Hour))
	if !s.has(k, later.Add(time.Hour)) || len(s.m) != 1 {
		t.Fatalf("after finish: held %v, %d answers; want K alone (cap 1)", s.has(k, later.Add(time.Hour)), len(s.m))
	}
}

// max_bytes_per_guest is a refusal: at the bound a new key gets 503
// idempotency_store_full with Retry-After, a key held still replays, a create
// without a key and another guest are unaffected, and no live answer is
// dropped. Expired answers go first, so the guest frees itself with time. A
// create in flight when the bound is hit is kept when it ends.
func TestNativeIdemStoreFull(t *testing.T) {
	ctx := context.Background()
	tc := idemChain(t, "", nativeIdemConfig{MaxBytesPerGuest: 1}, "g1")
	first := idemNative(ctx, t, tc, "key1", "K0", idemBody("a"))
	if first.status != 202 {
		t.Fatalf("first create under an empty store: %d %s", first.status, first.body)
	}
	full := idemNative(ctx, t, tc, "key1", "K1", idemBody("b"))
	if full.status != 503 || nativeCodeOf(full) != "idempotency_store_full" || full.hdr.Get("Retry-After") == "" {
		t.Fatalf("new key at the bound: %d %v %s; want 503 idempotency_store_full with Retry-After", full.status, full.hdr, full.body)
	}
	if again := idemNative(ctx, t, tc, "key1", "K0", idemBody("a")); again.status != 202 || !bytes.Equal(again.body, first.body) {
		t.Fatalf("held key at the bound: %d %s; want the first answer", again.status, again.body)
	}
	if r := idemNative(ctx, t, tc, "key1", "", idemBody("c")); r.status != 202 {
		t.Fatalf("create without a key at the bound: %d %s", r.status, r.body)
	}
	if !nidemHas(tc, "g1", "K0") || nidemHas(tc, "g1", "K1") {
		t.Fatalf("live answer K0 held %v, refused K1 held %v; want K0 kept, K1 not", nidemHas(tc, "g1", "K0"), nidemHas(tc, "g1", "K1"))
	}
	if n := hotelCreatesOf(tc); n != 2 {
		t.Fatalf("%d hotel creates, want 2 (K0 and the unkeyed one; the refused key made none)", n)
	}
}

// At the bound the guest's expired answers go first, oldest first; a guest
// under it is untouched by another's bound.
func TestNativeIdemStoreFullExpiredGoFirst(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 1000)
	one := answerSize(&nidemEntry{k: "ga|/v1/sandboxes|k0", fp: "f", body: body, header: http.Header{"X-Room-Receipt": {"r"}, "X-Broker-Hotel": {"a"}}})
	s := newNativeIdemStore(nativeIdemConfig{TTLSeconds: 60, MaxBytesPerGuest: 2*one + one/2}, "")
	t0 := time.Now()
	keepN(s, "ga", 0, 2, t0, body, []byte("r"))
	keepN(s, "gb", 0, 2, t0, body, []byte("r"))
	if e, _ := s.begin("ga|/v1/sandboxes|new", "ga", "f", t0.Add(time.Second)); e == nil {
		t.Fatal("two answers fit 2.5: a new key must begin")
	} else {
		s.finish(e, 202, body, http.Header{"X-Room-Receipt": {"r"}, "X-Broker-Hotel": {"a"}}, true, t0.Add(time.Second))
	}
	if e, _ := s.begin("ga|/v1/sandboxes|full", "ga", "f", t0.Add(2*time.Second)); e != nil {
		t.Fatal("ga is over the bound with live answers: want the store full")
	}
	later := t0.Add(61 * time.Second) // k0, k1 expired; new (kept at +1s) too
	if e, _ := s.begin("ga|/v1/sandboxes|after", "ga", "f", later); e == nil {
		t.Fatal("after the TTL the expired answers go first: a new key must begin")
	}
	if s.has("ga|/v1/sandboxes|k0", later) || s.has("ga|/v1/sandboxes|k1", later) {
		t.Fatal("expired answers still held")
	}
	if !s.has("gb|/v1/sandboxes|k0", t0.Add(time.Second)) {
		t.Fatal("gb's answer dropped by ga's bound")
	}
}

// A create in flight is in no list: the bound never evicts it, and its answer
// is kept when it ends even if the guest filled up meanwhile.
func TestNativeIdemStoreFullSparesInFlight(t *testing.T) {
	s := newNativeIdemStore(nativeIdemConfig{MaxBytesPerGuest: 1}, "")
	now := time.Now()
	k := "g|/v1/sandboxes|K"
	e, owner := s.begin(k, "g", "f", now)
	if !owner {
		t.Fatal("not the owner")
	}
	keepOne(s, "g", "other", now, []byte(`{"id":"x"}`), []byte("r")) // fills the guest
	if again, own := s.begin(k, "g", "f", now); own || again != e {
		t.Fatalf("retry of the in-flight key: owner %v, same entry %v; want to wait on it", own, again == e)
	}
	s.finish(e, 202, []byte(`{"id":"k"}`), nil, true, now)
	if !s.has(k, now) || !s.has("g|/v1/sandboxes|other", now) {
		t.Fatal("the in-flight answer or the filled one was dropped")
	}
}

// A load keeps what the live store admitted: with the same bound, answers
// that crossed it (begin checks the bytes already held, finish keeps the
// answer that crosses) all come back, so a restart never drops a live key.
func TestNativeIdemLoadKeepsAdmittedAnswers(t *testing.T) {
	dir := t.TempDir()
	body := bytes.Repeat([]byte("x"), 1000)
	one := answerSize(&nidemEntry{k: "ga|/v1/sandboxes|k0", fp: "f", body: body, header: http.Header{"X-Room-Receipt": {"r"}, "X-Broker-Hotel": {"a"}}})
	cfg := nativeIdemConfig{MaxBytesPerGuest: 2*one + one/2}
	s := newNativeIdemStore(cfg, dir)
	keepN(s, "ga", 0, 4, time.Now(), body, []byte("r")) // k0, k1, k2 admitted (k2 crosses), k3 refused
	if err := s.flush(time.Now()); err != nil {
		t.Fatal(err)
	}
	st := loadNativeIdemStore(cfg, dir, time.Now())
	for k, want := range map[string]bool{"ga|/v1/sandboxes|k0": true, "ga|/v1/sandboxes|k1": true, "ga|/v1/sandboxes|k2": true, "ga|/v1/sandboxes|k3": false} {
		if st.has(k, time.Now()) != want || s.has(k, time.Now()) != want {
			t.Fatalf("%s: loaded %v, live %v, want %v", k, st.has(k, time.Now()), s.has(k, time.Now()), want)
		}
	}
}

// TestNativeIdemBytesPerEntry fills a store with one-room and 1000-room
// answers and reports bytes per entry, counted (answerSize) and in heap, as
// a guide for max_bytes_per_guest. Skipped under -short.
func TestNativeIdemBytesPerEntry(t *testing.T) {
	if testing.Short() {
		t.Skip("bulk bench")
	}
	const n = 50000
	for _, c := range []struct {
		name string
		body []byte
	}{{"one-room", oneRoomAnswer()}, {"count-1000", bulkAnswer(1000)}} {
		count := n
		if c.name == "count-1000" {
			count = 2000
		}
		s := newNativeIdemStore(nativeIdemConfig{MaxPerGuest: count, MaxBytesPerGuest: 1 << 40}, "")
		receipt := []byte(strings.Repeat("R", 1500))
		h0 := heapNow()
		keepN(s, "g", 0, count, time.Now(), c.body, receipt)
		heap := int64(heapNow() - h0)
		if len(s.m) != count {
			t.Fatalf("%s: %d answers held, want %d", c.name, len(s.m), count)
		}
		counted := s.bytes["g"] / int64(count)
		perHeap := heap / int64(count)
		t.Logf("%s: %d entries, body %d B: %d B counted per entry, %d B heap per entry (%.2f heap/counted)",
			c.name, count, len(c.body), counted, perHeap, float64(perHeap)/float64(counted))
		runtime.KeepAlive(s)
	}
}

// A load keeps every answer within the TTL across segments, even under a
// lowered cap (it never drops a key the live store admitted), and an older
// segment's answers past the TTL are not read back.
func TestNativeIdemLoadAppliesCaps(t *testing.T) {
	dir := t.TempDir()
	cfg := nativeIdemConfig{TTLSeconds: 3600, MaxPerGuest: 3}
	s := newNativeIdemStore(nativeIdemConfig{TTLSeconds: 3600}, dir) // the writer before the cap was lowered
	t0 := time.Now().Add(-50 * time.Minute)
	keepN(s, "ga", 0, 3, t0, []byte(`{"id":"x"}`), []byte("r"))
	if err := s.flush(t0); err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(5 * time.Minute) // past TTL/24: the next flush starts a segment
	keepN(s, "ga", 3, 2, t1, []byte(`{"id":"y"}`), []byte("r"))
	if err := s.flush(t1); err != nil {
		t.Fatal(err)
	}
	if segs, _ := s.segments(); len(segs) != 2 {
		t.Fatalf("%d segments, want 2", len(segs))
	}
	held := func(st *nativeIdemStore, now time.Time) []string {
		var out []string
		for i := 0; i < 5; i++ {
			if st.has(fmt.Sprintf("ga|/v1/sandboxes|k%d", i), now) {
				out = append(out, fmt.Sprintf("k%d", i))
			}
		}
		return out
	}
	now := time.Now()
	if got := fmt.Sprint(held(loadNativeIdemStore(cfg, dir, now), now)); got != "[k0 k1 k2 k3 k4]" || got != fmt.Sprint(held(s, now)) {
		t.Fatalf("loaded %s, live %v; want all five both", got, held(s, now))
	}
	past := t0.Add(61 * time.Minute) // the first segment's answers are past the TTL
	if got := fmt.Sprint(held(loadNativeIdemStore(cfg, dir, past), past)); got != "[k3 k4]" {
		t.Fatalf("loaded at the first segment's TTL: %s, want [k3 k4]", got)
	}
}

// The switch is a guest limit a config reload applies: an edit and a reload
// turn it on with no restart.
func TestNativeIdemReloadSwitch(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	raw, err := os.ReadFile(tc.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Guests[1].NativeIdempotency = true // g2
	raw, _ = json.Marshal(cfg)
	if err := os.WriteFile(tc.cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if status, doc := tc.call(t, "operator-key", "POST", "/v1/broker/config/reload", map[string]any{"sha256": sha(string(raw))}); status != 200 {
		t.Fatalf("reload: %d %v", status, doc)
	}
	ctx := context.Background()
	one := idemNative(ctx, t, tc, "key2", "K", idemBody("a"))
	two := idemNative(ctx, t, tc, "key2", "K", idemBody("a"))
	if one.status != 202 || !bytes.Equal(one.body, two.body) || hotelCreatesOf(tc) != 1 {
		t.Fatalf("g2 after the reload: %d %s then %s, %d hotel creates; want one room replayed", one.status, one.body, two.body, hotelCreatesOf(tc))
	}
}

// TestNativeIdemScale measures the store. Heavy: set NATIVE_IDEM_SCALE=1.
//   - one-room: 1.1M one-room answers: create step, save, load, disk, heap,
//     the create step during a save, and a broker start over the store (time
//     to its first served request, and to the end of its load).
//   - mix: 4 guests x 100k answers, 1% of them count=1000 (about 600 KB):
//     max_bytes_per_guest (256 MiB) bounds each guest (a new key is refused at it), live and loaded.
func TestNativeIdemScale(t *testing.T) {
	if os.Getenv("NATIVE_IDEM_SCALE") == "" {
		t.Skip("set NATIVE_IDEM_SCALE=1 (about 4 GB of memory and 4 GB of disk)")
	}
	t.Run("one-room", scaleOneRoom)
	t.Run("mix", scaleMix)
}

// oneRoomAnswer is a native 202 of about 600 bytes.
func oneRoomAnswer() []byte {
	return []byte(`{"expires_at":"2026-12-03T12:00:00Z","hotel":"nc-sealed-3","id":"nc-sealed-3.sbx_7d9a7fd54d39","isolation":{"kind":"sealed","tee":"sev-snp","measurement":"` + strings.Repeat("ab", 48) + `","binding_sha256":"` + strings.Repeat("cd", 32) + `"},"labels":{"job":"job42","cathedral.guest":"g","cathedral.batch":"` + strings.Repeat("e", 36) + `"},"resources":{"vcpu":1,"memory_gib":2,"disk_gib":10},"state":"running"}` + "\n")
}

// bulkAnswer is a native 202 of n rooms.
func bulkAnswer(n int) []byte {
	room := bytes.TrimSpace(oneRoomAnswer())
	parts := make([][]byte, n)
	for i := range parts {
		parts[i] = room
	}
	return []byte(fmt.Sprintf(`{"count":%d,"sandboxes":[%s]}`+"\n", n, bytes.Join(parts, []byte(","))))
}

func segBytes(s *nativeIdemStore) (int64, int) {
	var size int64
	segs, _ := s.segments()
	for _, sg := range segs {
		if fi, err := os.Stat(sg.path); err == nil {
			size += fi.Size()
		}
	}
	return size, len(segs)
}

func heapNow() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

func scaleOneRoom(t *testing.T) {
	const guests, perGuest = 10, 100000
	dir := t.TempDir()
	cfg := nativeIdemConfig{MaxPerGuest: perGuest}
	s := newNativeIdemStore(cfg, dir)
	body, receipt := oneRoomAnswer(), []byte(strings.Repeat("R", 1500))
	h0 := heapNow()
	now := time.Now()
	began := time.Now()
	for g := 0; g < guests; g++ {
		keepN(s, fmt.Sprintf("guest%d", g), 0, perGuest, now, body, receipt)
	}
	fill := time.Since(began)
	began = time.Now()
	if err := s.flush(now); err != nil {
		t.Fatal(err)
	}
	save := time.Since(began)
	heap := heapNow() - h0
	size, nsegs := segBytes(s)
	// The create step (begin + finish, as a create does) with no save, then
	// while a save of a 200k-answer batch runs.
	step := func(i int, tag string) time.Duration {
		t0 := time.Now()
		// A guest per 50k steps: a guest at max_per_guest refuses new keys.
		g := fmt.Sprintf("%s%d", tag, i/50000)
		e, _ := s.begin(fmt.Sprintf("%s|/v1/sandboxes|%s%d", g, tag, i), g, "f", time.Now())
		if e == nil {
			t.Fatalf("step %s %d refused: the store is full", tag, i)
		}
		s.finish(e, 202, body, http.Header{"X-Room-Receipt": {string(receipt)}}, true, time.Now())
		return time.Since(t0)
	}
	pct := func(d []time.Duration) string {
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		return fmt.Sprintf("p50 %s, p99 %s, max %s (%d steps)", d[len(d)/2], d[len(d)*99/100], d[len(d)-1], len(d))
	}
	var quiet []time.Duration
	for i := 0; i < 200000; i++ {
		quiet = append(quiet, step(i, "quiet"))
	}
	if err := s.flush(now); err != nil { // the quiet steps' own records
		t.Fatal(err)
	}
	keepN(s, "guest10", 0, 200000, now, body, receipt) // a 200k-answer batch for the save below
	saveDone := make(chan time.Duration, 1)
	go func() {
		t0 := time.Now()
		if err := s.flush(now); err != nil {
			t.Error(err)
		}
		saveDone <- time.Since(t0)
	}()
	var during []time.Duration
	var batchSave time.Duration
	for running := true; running; {
		select {
		case batchSave = <-saveDone:
			running = false
		default:
			during = append(during, step(len(during), "during"))
		}
	}
	live := len(s.m)
	s = nil
	h1 := heapNow()
	began = time.Now()
	s2 := loadNativeIdemStore(cfg, dir, time.Now())
	load := time.Since(began)
	loaded, loadedHeap := len(s2.m), heapNow()-h1
	s2 = nil
	t.Logf("1M one-room answers (%d guests x %d, %d B body + 1.5 KB receipt): fill %s (%.1f us per create step), heap %d MB",
		guests, perGuest, len(body), fill.Round(time.Millisecond), float64(fill.Microseconds())/float64(guests*perGuest), heap>>20)
	t.Logf("save of 1M in one batch: %s, %d MB on disk in %d segments", save.Round(time.Millisecond), size>>20, nsegs)
	t.Logf("create step, no save: %s", pct(quiet))
	t.Logf("create step, during a %s save of 200k: %s", batchSave.Round(time.Millisecond), pct(during))
	t.Logf("load: %s for %d answers, heap %d MB", load.Round(time.Millisecond), loaded, loadedHeap>>20)
	// A live store refuses at max_per_guest, never evicts: guest10's 200k
	// stopped at 100k, so every guest holds 100k, plus the create steps' guests.
	if want := (guests+1)*perGuest + len(quiet) + len(during); live != want || loaded != live {
		t.Fatalf("live %d, loaded %d answers, want %d both", live, loaded, want)
	}
	firstServed(t, dir, cfg)
}

// firstServed starts a broker over the store in dir and reports the time to
// its first served create, a keyed create while the store loads, and the end
// of the load.
func firstServed(t *testing.T, dir string, store nativeIdemConfig) {
	tc := idemChain(t, "", store, "g1")
	raw, _ := os.ReadFile(tc.cfgPath)
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.StateDir = dir
	raw, _ = json.Marshal(cfg)
	if err := os.WriteFile(tc.cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	t0 := time.Now()
	tc.start(t)
	first := idemNative(ctx, t, tc, "key1", "", idemBody("a"))
	atFirst := time.Since(t0)
	keyed := idemNative(ctx, t, tc, "key1", "K", idemBody("a"))
	atKeyed := time.Since(t0)
	<-tc.b.nidem.loaded
	atLoaded := time.Since(t0)
	after := idemNative(ctx, t, tc, "key1", "K", idemBody("a"))
	t.Logf("broker start over the store: first create %d at %s; keyed create %d %s at %s; store loaded at %s; keyed create then %d",
		first.status, atFirst.Round(time.Millisecond), keyed.status, nativeCodeOf(keyed), atKeyed.Round(time.Millisecond), atLoaded.Round(time.Millisecond), after.status)
	if first.status != 202 || after.status != 202 {
		t.Fatalf("first %d %s, after the load %d %s", first.status, first.body, after.status, after.body)
	}
}

func scaleMix(t *testing.T) {
	const guests, perGuest = 4, 100000
	dir := t.TempDir()
	cfg := nativeIdemConfig{MaxPerGuest: perGuest} // max_bytes_per_guest: the default; a guest at a bound refuses new keys
	s := newNativeIdemStore(cfg, dir)
	one, receipt, bulk := oneRoomAnswer(), []byte(strings.Repeat("R", 1500)), bulkAnswer(1000)
	h0 := heapNow()
	now := time.Now()
	began := time.Now()
	bulks := 0
	for g := 0; g < guests; g++ {
		guest := fmt.Sprintf("guest%d", g)
		for i := 0; i < perGuest; i++ {
			if i%100 == 99 {
				keepOne(s, guest, fmt.Sprintf("b%d", i), now, bulk, nil)
				bulks++
			} else {
				keepOne(s, guest, fmt.Sprintf("k%d", i), now, one, receipt)
			}
			if i%5000 == 4999 { // the writer's batches
				if err := s.flush(now); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := s.flush(now); err != nil {
		t.Fatal(err)
	}
	fill := time.Since(began)
	heap := heapNow() - h0
	size, nsegs := segBytes(s)
	live, liveBytes := len(s.m), map[string]int64{}
	for g, n := range s.bytes {
		liveBytes[g] = n
		if n > nativeIdemDefaultBytes {
			t.Fatalf("%s holds %d bytes, over %d", g, n, nativeIdemDefaultBytes)
		}
	}
	s = nil
	h1 := heapNow()
	began = time.Now()
	s2 := loadNativeIdemStore(cfg, dir, time.Now())
	load := time.Since(began)
	loaded, loadedHeap := len(s2.m), heapNow()-h1
	t.Logf("mix: %d guests x %d answers, %d of them count=1000 (%d KB each), the rest %d B + 1.5 KB receipt; fill and write %s",
		guests, perGuest, bulks, len(bulk)>>10, len(one), fill.Round(time.Millisecond))
	t.Logf("mix: kept %d answers (%d per guest), %d MB per guest counted, heap %d MB; disk %d MB in %d segments",
		live, live/guests, liveBytes["guest0"]>>20, heap>>20, size>>20, nsegs)
	t.Logf("mix: load %s for %d answers, heap %d MB", load.Round(time.Millisecond), loaded, loadedHeap>>20)
	if loaded != live {
		t.Fatalf("loaded %d answers, live held %d", loaded, live)
	}
	for g, n := range liveBytes {
		if s2.bytes[g] != n {
			t.Fatalf("%s: loaded %d bytes, live %d", g, s2.bytes[g], n)
		}
	}
}

// The bulk answer of a keyed count>1 whose rooms a delete by label removed
// mid-create is kept like the single one: a retry cannot undo the delete.
func TestNativeIdemBulkDeletedDuringCreateKept(t *testing.T) {
	body := []byte(`{"count":0,"errors":{"409 deleted_during_create":2},"sandboxes":null}`)
	if !nativeKept(409, body) {
		t.Fatal("bulk 409 deleted_during_create not kept")
	}
	for _, b := range []string{`{"count":0,"errors":{"409 deleted_during_create":1,"500 hotel_error":1},"sandboxes":null}`, `{"count":1,"errors":{"409 deleted_during_create":1},"sandboxes":[{}]}`, `{"count":0,"errors":{"500 hotel_error":2}}`} {
		if nativeKept(409, []byte(b)) {
			t.Fatalf("kept %s", b)
		}
	}
}

// A record over the line limit is not written, and every answer after it
// still loads (a Scanner stopped at the first long line).
func TestNativeIdemLoadSurvivesLongLine(t *testing.T) {
	dir := t.TempDir()
	s := newNativeIdemStore(nativeIdemConfig{}, dir)
	now := time.Now()
	keepOne(s, "g", "small1", now, []byte(`{"id":"a"}`), []byte("r"))
	keepOne(s, "g", "huge", now, bytes.Repeat([]byte("x"), nativeIdemLineMax+1), []byte("r"))
	keepOne(s, "g", "small2", now, []byte(`{"id":"b"}`), []byte("r"))
	if err := s.flush(now); err != nil {
		t.Fatal(err)
	}
	if !s.has("g|/v1/sandboxes|huge", now) {
		t.Fatal("the huge answer is not live")
	}
	// A line over the limit written by something else is skipped, too.
	segs, _ := s.segments()
	f, err := os.OpenFile(segs[0].path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(append(bytes.Repeat([]byte("y"), nativeIdemLineMax+10), '\n'))
	_ = f.Close()
	keepOne(s, "g", "small3", now, []byte(`{"id":"c"}`), []byte("r"))
	if err := s.flush(now); err != nil {
		t.Fatal(err)
	}
	st := loadNativeIdemStore(nativeIdemConfig{}, dir, now)
	for k, want := range map[string]bool{"small1": true, "small2": true, "small3": true, "huge": false} {
		if st.has("g|/v1/sandboxes|"+k, now) != want {
			t.Fatalf("loaded: %s held %v, want %v", k, !want, want)
		}
	}
}

// A writer start deletes the segments past the TTL even when it never
// rotates (a broker that restarts often).
func TestNativeIdemStartRemovesExpiredSegments(t *testing.T) {
	dir := t.TempDir()
	sd := filepath.Join(dir, nativeIdemDirName)
	if err := os.MkdirAll(sd, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, age := range []time.Duration{5 * time.Hour, 3 * time.Hour, 90 * time.Minute, 10 * time.Minute} {
		name := fmt.Sprintf("seg-%d.jsonl", now.Add(-age).UnixNano())
		if err := os.WriteFile(filepath.Join(sd, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := newNativeIdemStore(nativeIdemConfig{TTLSeconds: 3600}, dir)
	ctx, cancel := context.WithCancel(context.Background())
	done := s.start(ctx)
	waitFor(t, "expired segments removed", func() bool { segs, _ := s.segments(); return len(segs) == 2 })
	cancel()
	<-done
	// 5h and 3h go (their successors started over 1h ago); 90m stays (its successor is 10m old), so does 10m.
}

// A guest with both flags: while the store loads, a keyed create answers 503
// loading instead of reaching the ready-room runner, which could make a
// second room for a key the store kept before.
func TestNativeIdemLoadingBeatsReadyRooms(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, func(c *config) { c.Guests[0].NativeIdempotency = true })
	loading := newNativeIdemStore(nativeIdemConfig{}, "")
	loading.loaded = make(chan struct{}) // a load still running
	cc.b.nidem = loading
	r := cc.native(context.Background(), "key1", "K", nativeBody("a"))
	if r.status != 503 || nativeCodeOf(r) != "idempotency_store_loading" {
		t.Fatalf("both flags while loading: %d %s; want 503 idempotency_store_loading", r.status, r.body)
	}
	close(loading.loaded)
	if r := cc.native(context.Background(), "key1", "K", nativeBody("a")); r.status != 202 {
		t.Fatalf("after the load: %d %s", r.status, r.body)
	}
}

// Fail closed: with the state dir unwritable, answers pile up unwritten until
// max_pending_bytes; then a NEW key gets 503 idempotency_store_unwritable
// (Retry-After 30), a held key still replays, unkeyed creates and guests
// without the switch are unaffected, and once a write succeeds new keys are
// accepted again. No answer is dropped.
func TestNativeIdemUnwritableFailsClosed(t *testing.T) {
	dir := t.TempDir()
	tc := idemChain(t, dir, nativeIdemConfig{MaxPendingBytes: 3000}, "g1")
	ctx := context.Background()
	blocker := filepath.Join(dir, nativeIdemDirName)
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil { // MkdirAll fails under a file
		t.Fatal(err)
	}
	first := idemNative(ctx, t, tc, "key1", "K0", idemBody("a"))
	if first.status != 202 {
		t.Fatalf("first: %d %s", first.status, first.body)
	}
	if err := tc.b.nidem.flush(time.Now()); err == nil {
		t.Fatal("flush into an unwritable dir succeeded")
	}
	for i := 1; !tc.b.nidem.unwritable(); i++ {
		if i > 10 {
			t.Fatal("pending never reached the cap")
		}
		if r := idemNative(ctx, t, tc, "key1", fmt.Sprintf("K%d", i), idemBody("a")); r.status != 202 {
			t.Fatalf("K%d below the cap: %d %s", i, r.status, r.body)
		}
	}
	r := idemNative(ctx, t, tc, "key1", "NEW", idemBody("a"))
	if r.status != 503 || nativeCodeOf(r) != "idempotency_store_unwritable" || r.hdr.Get("Retry-After") != "30" {
		t.Fatalf("new key at the cap: %d %v %s; want 503 idempotency_store_unwritable, Retry-After 30", r.status, r.hdr, r.body)
	}
	if again := idemNative(ctx, t, tc, "key1", "K0", idemBody("a")); again.status != 202 || !bytes.Equal(again.body, first.body) {
		t.Fatalf("old key at the cap: %d %s; want the first answer", again.status, again.body)
	}
	if r := idemNative(ctx, t, tc, "key1", "", idemBody("b")); r.status != 202 {
		t.Fatalf("unkeyed at the cap: %d %s", r.status, r.body)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := tc.b.nidem.flush(time.Now()); err != nil {
		t.Fatalf("flush after the dir is writable: %v", err)
	}
	if tc.b.nidem.unwritable() {
		t.Fatal("still unwritable after a successful flush")
	}
	if r := idemNative(ctx, t, tc, "key1", "NEW", idemBody("a")); r.status != 202 {
		t.Fatalf("new key after recovery: %d %s", r.status, r.body)
	}
	if err := tc.b.nidem.flush(time.Now()); err != nil {
		t.Fatal(err)
	}
	st := loadNativeIdemStore(nativeIdemConfig{}, dir, time.Now())
	if !st.has(replayKey("g1", "K0"), time.Now()) || !st.has(replayKey("g1", "NEW"), time.Now()) {
		t.Fatal("answers kept while unwritable were not written after recovery")
	}
}

// max_per_guest is a refusal like the byte bound: at the cap a new key gets
// 503 idempotency_store_full, a held key replays, and no live key is dropped.
func TestNativeIdemStoreFullByCount(t *testing.T) {
	ctx := context.Background()
	tc := idemChain(t, "", nativeIdemConfig{MaxPerGuest: 2}, "g1")
	first := idemNative(ctx, t, tc, "key1", "K0", idemBody("a"))
	if r := idemNative(ctx, t, tc, "key1", "K1", idemBody("b")); first.status != 202 || r.status != 202 {
		t.Fatalf("under the cap: %d, %d", first.status, r.status)
	}
	r := idemNative(ctx, t, tc, "key1", "K2", idemBody("c"))
	if r.status != 503 || nativeCodeOf(r) != "idempotency_store_full" || r.hdr.Get("Retry-After") != "60" {
		t.Fatalf("new key at the cap: %d %v %s; want 503 idempotency_store_full, Retry-After 60", r.status, r.hdr, r.body)
	}
	if again := idemNative(ctx, t, tc, "key1", "K0", idemBody("a")); again.status != 202 || !bytes.Equal(again.body, first.body) {
		t.Fatalf("oldest key at the cap: %d %s; want the first answer, not a new room", again.status, again.body)
	}
	if n := hotelCreatesOf(tc); n != 2 {
		t.Fatalf("%d hotel creates, want 2", n)
	}
}

// A waiter whose owner left runs again, and that run is a new key: with the
// answers unwritable by then, it is refused instead of making a room that a
// crash could forget.
func TestNativeIdemWaiterAfterOwnerLeftHonoursUnwritable(t *testing.T) {
	tc := idemChain(t, "", nativeIdemConfig{}, "g1")
	setCreateDelay(tc, 600*time.Millisecond)
	waiting := waitingHook(t)
	ctx, cancel := context.WithCancel(context.Background())
	gone := make(chan claimReply, 1)
	go func() { gone <- idemNative(ctx, t, tc, "key1", "K", idemBody("a")) }()
	waitFor(t, "the owner's hotel create", func() bool { return hotelPostsOf(tc) == 1 })
	waiter := make(chan claimReply, 1)
	go func() { waiter <- idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")) }()
	within(t, "the waiter", waiting)
	tc.b.nidem.pmu.Lock()
	tc.b.nidem.unsaved = tc.b.nidem.maxUnsaved // the writer fell behind while it waited
	tc.b.nidem.pmu.Unlock()
	cancel()
	<-gone
	w := <-waiter
	if w.status != 503 || nativeCodeOf(w) != "idempotency_store_unwritable" || hotelPostsOf(tc) != 1 {
		t.Fatalf("waiter: %d %s, %d hotel creates; want 503 idempotency_store_unwritable and no second create", w.status, w.body, hotelPostsOf(tc))
	}
}

// A read failure at start is not a finished load: keyed creates keep
// answering 503 idempotency_store_loading until a retry reads every segment,
// and then the kept answer replays (no second room).
func TestNativeIdemLoadRetriesReadFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 file")
	}
	dir := t.TempDir()
	tc := idemChain(t, dir, nativeIdemConfig{}, "g1")
	ctx := context.Background()
	first := idemNative(ctx, t, tc, "key1", "K", idemBody("a"))
	if first.status != 202 {
		t.Fatalf("first: %d %s", first.status, first.body)
	}
	if err := tc.b.nidem.flush(time.Now()); err != nil {
		t.Fatal(err)
	}
	segs, _ := tc.b.nidem.segments()
	if len(segs) != 1 {
		t.Fatalf("%d segments, want 1", len(segs))
	}
	if err := os.Chmod(segs[0].path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(segs[0].path, 0o600) })
	old := nativeIdemLoadRetry
	nativeIdemLoadRetry = 20 * time.Millisecond
	t.Cleanup(func() { nativeIdemLoadRetry = old })
	tc.start(t) // a new broker over the same state dir
	time.Sleep(300 * time.Millisecond)
	if tc.b.nidem.isLoaded() {
		t.Fatal("loaded although a segment could not be read")
	}
	if r := idemNative(ctx, t, tc, "key1", "K", idemBody("a")); r.status != 503 || nativeCodeOf(r) != "idempotency_store_loading" {
		t.Fatalf("retry while a segment is unreadable: %d %s; want 503 idempotency_store_loading", r.status, r.body)
	}
	if err := os.Chmod(segs[0].path, 0o600); err != nil {
		t.Fatal(err)
	}
	within(t, "the load after the fix", tc.b.nidem.loaded)
	if again := idemNative(ctx, t, tc, "key1", "K", idemBody("a")); again.status != 202 || !bytes.Equal(again.body, first.body) {
		t.Fatalf("after the load: %d %s, want the first answer %s", again.status, again.body, first.body)
	}
	if n := hotelCreatesOf(tc); n != 1 {
		t.Fatalf("%d hotel creates, want 1", n)
	}
}
