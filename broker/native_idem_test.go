package main

// Tests of native_idem.go: Idempotency-Key on every native create (Q2b).
// The rig is newChain's: fake sealed hotels a, b and c, guests g1 (key1) and
// g2 (key2), no ready rooms and no pool.

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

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

// hotelCreatesOf is the number of creates every hotel recorded (after its
// createDelay); hotelPostsOf counts them from the moment they arrive.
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

func idemEntryIn(tc *testChain, guest, key string) *idemEntry {
	tc.b.compat.mu.Lock()
	defer tc.b.compat.mu.Unlock()
	return tc.b.compat.idem[replayKey(guest, key)]
}

func setCreateDelay(tc *testChain, d time.Duration) {
	for _, f := range tc.hotels {
		f.mu.Lock()
		f.createDelay = d
		f.mu.Unlock()
	}
}

// The same key and body get the first room's answer, live and after a
// restart, and no second hotel create (so no second meter sighting).
func TestNativeIdemReplaysSameRoom(t *testing.T) {
	tc := newChainState(t, t.TempDir())
	ctx := context.Background()
	first := idemNative(ctx, t, tc, "key1", "K", idemBody("a"))
	if first.status != 202 || first.hdr.Get("X-Room-Receipt") == "" {
		t.Fatalf("first: %d %v %s", first.status, first.hdr, first.body)
	}
	check := func(when string) {
		t.Helper()
		again := idemNative(ctx, t, tc, "key1", "K", idemBody("a"))
		if again.status != 202 || !bytes.Equal(again.body, first.body) || !sameRoomHeaders(first.hdr, again.hdr) {
			t.Fatalf("%s: replay %d %v %s, want %v %s", when, again.status, again.hdr, again.body, first.hdr, first.body)
		}
		if n := hotelCreatesOf(tc); n != 1 {
			t.Fatalf("%s: %d hotel creates, want 1", when, n)
		}
	}
	check("live")
	if err := tc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	tc.start(t)
	check("after a restart")
}

// A request with the key of a create in flight waits for it and gets its
// answer; only the first makes a hotel create.
func TestNativeIdemConcurrentRetryWaits(t *testing.T) {
	tc := newChain(t)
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
	tc := newChain(t)
	bad := mustMarshal(map[string]any{"image": "nosuch/x:1"}) // the fake hotel's 502 image_pull_failed
	for i := 1; i <= 2; i++ {
		r := idemNative(context.Background(), t, tc, "key1", "K", bad)
		if r.status != 502 {
			t.Fatalf("try %d: %d %s, want 502", i, r.status, r.body)
		}
		if e := idemEntryIn(tc, "g1", "K"); e != nil {
			t.Fatalf("try %d: the 502 was kept", i)
		}
		if n := hotelPostsOf(tc); n != i {
			t.Fatalf("try %d: %d hotel creates, want %d (the retry runs again)", i, n, i)
		}
	}
}

// A 4xx is not kept on the native door: it left no room, so the key is free
// for the corrected create, which gets a room (no 422).
func TestNativeIdem4xxFreesKey(t *testing.T) {
	tc := newChain(t)
	r := idemNative(context.Background(), t, tc, "key1", "K", mustMarshal(map[string]any{"image": "alpine:3.20", "count": 0}))
	if r.status != 400 || errCode(docOf(r)) != "invalid_count" || idemEntryIn(tc, "g1", "K") != nil {
		t.Fatalf("count 0: %d %s, entry kept %v; want 400 invalid_count, not kept", r.status, r.body, idemEntryIn(tc, "g1", "K") != nil)
	}
	if ok := idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")); ok.status != 202 || hotelCreatesOf(tc) != 1 {
		t.Fatalf("the corrected create: %d %s, %d hotel creates; want one room", ok.status, ok.body, hotelCreatesOf(tc))
	}
}

// Another body under a kept key answers 422 in the native envelope, and so
// does the compat door under the same key; neither makes a room.
func TestNativeIdemOtherBody422(t *testing.T) {
	tc := newChain(t)
	if first := idemNative(context.Background(), t, tc, "key1", "K", idemBody("a")); first.status != 202 {
		t.Fatalf("first: %d %s", first.status, first.body)
	}
	other := idemNative(context.Background(), t, tc, "key1", "K", idemBody("b"))
	if other.status != 422 || nativeCodeOf(other) != "idempotency_key_reused" {
		t.Fatalf("another body: %d %s, want 422 idempotency_key_reused", other.status, other.body)
	}
	compat := postCreate(context.Background(), t, tc.srv.URL, "key1", "K", mustMarshal(map[string]any{"template": "room-1x4"}))
	if compat.status != 422 || compatCodeOf(compat) != "idempotency_key_reused" {
		t.Fatalf("compat door: %d %s, want 422 in the compat envelope", compat.status, compat.body)
	}
	if n := hotelCreatesOf(tc); n != 1 {
		t.Fatalf("%d hotel creates, want 1", n)
	}
}

// One guest's key is its own: g2 sending g1's key and body gets its own
// room, and each replay returns that guest's room.
func TestNativeIdemPerGuest(t *testing.T) {
	tc := newChain(t)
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

// A keyed bulk create is kept whole and replayed; a keyed count above 1000
// is refused before anything runs, while a create without a key keeps the
// 10000 bound.
func TestNativeIdemBulk(t *testing.T) {
	tc := newChain(t)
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
	big := idemNative(ctx, t, tc, "key1", "C", mustMarshal(map[string]any{"image": "alpine:3.20", "count": 1001}))
	if big.status != 400 || errCode(docOf(big)) != "invalid_count" || !strings.Contains(string(big.body), "Idempotency-Key") || idemEntryIn(tc, "g1", "C") != nil {
		t.Fatalf("keyed count 1001: %d %s, want 400 invalid_count, nothing kept", big.status, big.body)
	}
	if n := hotelCreatesOf(tc); n != 3 {
		t.Fatalf("the refused count made %d hotel creates", n-3)
	}
	over := idemNative(ctx, t, tc, "key1", "", mustMarshal(map[string]any{"image": "alpine:3.20", "count": 10001}))
	if over.status != 400 || !strings.Contains(string(over.body), "between 1 and 10000") {
		t.Fatalf("unkeyed count 10001: %d %s, want today's bound", over.status, over.body)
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

// A guest without ready_rooms keeps today's caller-gone path under a key:
// the caller leaves, its room is reaped, nothing is kept, and the retry
// with the key makes a new room.
func TestNativeIdemCallerGoneReaps(t *testing.T) {
	tc := newChain(t)
	setCreateDelay(tc, 600*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	gone := make(chan claimReply, 1)
	go func() { gone <- idemNative(ctx, t, tc, "key1", "K", idemBody("a")) }()
	waitFor(t, "the create at the hotel", func() bool { return hotelPostsOf(tc) == 1 })
	cancel()
	<-gone
	waitFor(t, "the reap of the first room", func() bool { return hotelRoomDeletesOf(tc) == 1 })
	waitFor(t, "the key freed", func() bool { return idemEntryIn(tc, "g1", "K") == nil })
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
	tc := newChain(t)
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
// deleted_during_create is kept, and the retry with the key gets it rather
// than a new room.
func TestNativeIdemDeletedDuringCreateKept(t *testing.T) {
	tc := newChain(t)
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
