package main

// Tests of spec 2c step 1 (AB#1090; native_claim.go): native creates claim
// ready rooms, native replay, the door and fingerprint in the replay cache,
// the #898 P1 recheck after the claim slot wait, and the would-claim
// counter. The rig is the claim path's (ready_rooms_test.go): fake sealed
// hotels behind claimFronts, g1 with ready_rooms on, g2 with it off.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// nativeBody is a native create of node-22's shape with label job: the
// template expands to node-22's image and resources and sealed, and no
// network becomes deny_all with no allow list.
func nativeBody(job string) []byte {
	return mustMarshal(map[string]any{"template": "node-22", "ttl_seconds": 600, "labels": map[string]string{"job": job}})
}

// nativeBodyWith is nativeBody("a") with extra fields set (nil deletes).
func nativeBodyWith(extra map[string]any) []byte {
	m := map[string]any{"template": "node-22", "ttl_seconds": 600, "labels": map[string]string{"job": "a"}}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
			continue
		}
		m[k] = v
	}
	return mustMarshal(m)
}

// native sends a native create (no compat User-Agent) as guest key, with
// Idempotency-Key idem ("": none) and extra headers as name, value pairs.
// Safe from any goroutine.
func (cc *claimChain) native(ctx context.Context, key, idem string, body []byte, extra ...string) claimReply {
	req, _ := http.NewRequestWithContext(ctx, "POST", cc.srv.URL+"/v1/sandboxes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		req.Header.Set(extra[i], extra[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			cc.t.Errorf("native create: %v", err)
		}
		return claimReply{}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return claimReply{resp.StatusCode, resp.Header, raw}
}

func docOf(r claimReply) map[string]any {
	var doc map[string]any
	_ = json.Unmarshal(r.body, &doc)
	return doc
}

// nativeCodeOf is the code of a native error envelope, "" for any other body.
func nativeCodeOf(r claimReply) string {
	doc := docOf(r)
	if _, compat := doc["detail"]; compat {
		return ""
	}
	return errCode(doc)
}

// compatCodeOf is the code of a compat error envelope, "" for any other body.
func compatCodeOf(r claimReply) string {
	d, _ := docOf(r)["detail"].(map[string]any)
	c, _ := d["error"].(string)
	return c
}

// wons is the number of won records in the claim journal.
func (cc *claimChain) wons() int {
	n := 0
	segs, _ := globSegments(cc.stateDir)
	for _, s := range segs {
		raw, _ := os.ReadFile(s)
		n += bytes.Count(raw, []byte(`"kind":"won"`))
	}
	return n
}

// frontClaimOf is the claim hotel id's front stored for room hid.
func (cc *claimChain) frontClaimOf(id, hid string) frontClaim {
	fr := cc.fronts[id]
	fr.mu.Lock()
	defer fr.mu.Unlock()
	return fr.claimed[hid]
}

// readyHids is hotel id's ready pool rooms, oldest first.
func (cc *claimChain) readyHids(id string) []string {
	cc.b.mu.Lock()
	defer cc.b.mu.Unlock()
	var rs []*poolRoom
	for _, pr := range cc.b.pool.hotel(id).rooms {
		if pr.state == poolReady {
			rs = append(rs, pr)
		}
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].since.Before(rs[j].since) })
	out := []string{}
	for _, pr := range rs {
		out = append(out, pr.hid)
	}
	return out
}

// holdClaim holds the front's next claim of hotel id's room hid until the
// returned func runs (or the test ends).
func (cc *claimChain) holdClaim(id, hid string) func() {
	ch := make(chan struct{})
	fr := cc.fronts[id]
	fr.mu.Lock()
	fr.hold[hid] = ch
	fr.mu.Unlock()
	return closeOnCleanup(cc.t, ch)
}

// idemEntryOf is the replay cache entry of guest's key, or nil.
func (cc *claimChain) idemEntryOf(guest, key string) *idemEntry {
	cc.b.compat.mu.Lock()
	defer cc.b.compat.mu.Unlock()
	return cc.b.compat.idem[replayKey(guest, key)]
}

// waitingHook signals each time a request starts waiting on another
// request's replay entry.
func waitingHook(t *testing.T) chan struct{} {
	ch := make(chan struct{}, 8)
	old := beforeIdemWait
	beforeIdemWait = func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	t.Cleanup(func() { beforeIdemWait = old })
	return ch
}

// Test 1. A native create of a key's shape from a guest with ready_rooms on
// claims: 202 in the cold shape with id <hotel>.<room>, run_id the claim's
// attempt id (the front's cathedral_sandbox_id and the meter's run), the
// claim receipt in X-Room-Receipt, one won, and no hotel create.
func TestNativeCreateClaims(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	hid := cc.readyHids("a")[0]
	creates := cc.hotelCreates("a")
	r := cc.native(context.Background(), "key1", "K1", nativeBody("a"))
	doc := docOf(r)
	run, _ := doc["run_id"].(string)
	fc := cc.frontClaimOf("a", hid)
	if r.status != 202 || doc["id"] != "a."+hid || run == "" || fc.cid != run || cc.claimsOn("a") != 1 {
		t.Fatalf("native create: %d %s; front claimed %q; want 202 with id a.%s and run_id the claim's attempt", r.status, r.body, fc.cid, hid)
	}
	if r.hdr.Get("X-Room-Receipt") != base64.URLEncoding.EncodeToString(fc.receipt) || r.hdr.Get("X-Broker-Hotel") != "a" {
		t.Fatalf("headers %v: want the claim receipt and X-Broker-Hotel a", r.hdr)
	}
	if doc["state"] != "running" || doc["hotel"] != "a" || doc["image"] != nodeImage() {
		t.Fatalf("claim answer %s: want the cold shape of a running node-22 room on a", r.body)
	}
	if cc.ownerOf("a", hid) != "g1" || cc.runOf(run) != run || len(readingsOf(cc.readingsNow(), run)) == 0 {
		t.Fatalf("room %s owned by %q, run %q: want g1's, metered under run_id %s", hid, cc.ownerOf("a", hid), cc.runOf(run), run)
	}
	if n := cc.hotelCreates("a") - creates; n != 0 || cc.wons() != 1 {
		t.Fatalf("%d hotel creates and %d wons, want 0 and 1", n, cc.wons())
	}
}

// Test 2. A keyed native create of a flagged guest that goes cold is kept:
// the same key and body get the same 202 bytes, X-Room-* headers and
// X-Broker-Hotel, live and after a restart, and no second room. The first
// answer's timings are not replayed.
func TestNativeColdKeyedReplay(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 0, nil) // no ready room: the hand-off makes it cold
	first := cc.native(context.Background(), "key1", "K", nativeBody("a"))
	if first.status != 202 || first.hdr.Get("X-Room-Receipt") == "" || docOf(first)["run_id"] != nil {
		t.Fatalf("cold create: %d %v %s", first.status, first.hdr, first.body)
	}
	creates := cc.hotelCreates("a")
	check := func(when string) {
		t.Helper()
		again := cc.native(context.Background(), "key1", "K", nativeBody("a"))
		if again.status != 202 || !bytes.Equal(again.body, first.body) || !sameRoomHeaders(first.hdr, again.hdr) || again.hdr.Get("X-Broker-Hotel") != "a" {
			t.Fatalf("%s: replay %d %v %s, want %v %s", when, again.status, again.hdr, again.body, first.hdr, first.body)
		}
		if again.hdr.Get("X-Broker-Queue-Ms") != "" || again.hdr.Get("X-Broker-Overhead-Ms") != "" {
			t.Fatalf("%s: the replay carries the first create's timings: %v", when, again.hdr)
		}
		if n := cc.hotelCreates("a") - creates; n != 0 {
			t.Fatalf("%s: the replay made %d hotel creates", when, n)
		}
	}
	check("live")
	if err := cc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	cc.restartUp()
	check("after a restart")
}

// Test 3. A request with the key of a native create in flight waits for it
// and gets its answer, whether the owner went cold, claimed, or ended 503;
// the waiter makes no create and no claim of its own.
func TestNativeWaiterGetsOwnerAnswer(t *testing.T) {
	t.Run("cold", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 0, nil)
		gate := make(chan struct{})
		release := closeOnCleanup(t, gate)
		cc.hotels["a"].set(func(f *fakePoolHotel) { f.createGate = gate })
		creates := cc.hotelCreates("a")
		owner := make(chan claimReply, 1)
		go func() { owner <- cc.native(context.Background(), "key1", "K", nativeBody("a")) }()
		waitFor(t, "the owner's hotel create", func() bool { return cc.hotelCreates("a") == creates+1 })
		waiting := waitingHook(t)
		waiter := make(chan claimReply, 1)
		go func() { waiter <- cc.native(context.Background(), "key1", "K", nativeBody("a")) }()
		within(t, "the waiter", waiting)
		release()
		o, w := <-owner, <-waiter
		if o.status != 202 || w.status != 202 || !bytes.Equal(o.body, w.body) || !sameRoomHeaders(o.hdr, w.hdr) {
			t.Fatalf("owner %d %s, waiter %d %v %s: want the owner's 202 twice", o.status, o.body, w.status, w.hdr, w.body)
		}
		if n := cc.hotelCreates("a") - creates; n != 1 {
			t.Fatalf("%d hotel creates, want the owner's one", n)
		}
	})
	t.Run("claimed", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 1, nil)
		release := cc.holdClaim("a", cc.readyHids("a")[0])
		creates := cc.hotelCreates("a")
		owner := make(chan claimReply, 1)
		go func() { owner <- cc.native(context.Background(), "key1", "K", nativeBody("a")) }()
		waitFor(t, "the owner's claim at the front", func() bool { return cc.claimsOn("a") == 1 })
		waiting := waitingHook(t)
		waiter := make(chan claimReply, 1)
		go func() { waiter <- cc.native(context.Background(), "key1", "K", nativeBody("a")) }()
		within(t, "the waiter", waiting)
		release()
		o, w := <-owner, <-waiter
		if o.status != 202 || docOf(o)["run_id"] == nil || w.status != 202 || !bytes.Equal(o.body, w.body) || !sameRoomHeaders(o.hdr, w.hdr) {
			t.Fatalf("owner %d %s, waiter %d %v %s: want the owner's claim twice", o.status, o.body, w.status, w.hdr, w.body)
		}
		if cc.claimsOn("a") != 1 || cc.hotelCreates("a") != creates {
			t.Fatalf("%d claims and %d hotel creates, want the owner's one claim", cc.claimsOn("a"), cc.hotelCreates("a")-creates)
		}
	})
	t.Run("503", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 1, nil)
		gate := &wonGate{}
		gate.fail.Store(true)
		cc.withJournalDisk(gate.disk())
		release := cc.holdClaim("a", cc.readyHids("a")[0])
		creates := cc.hotelCreates("a")
		owner := make(chan claimReply, 1)
		go func() { owner <- cc.native(context.Background(), "key1", "K", nativeBody("a")) }()
		waitFor(t, "the owner's claim at the front", func() bool { return cc.claimsOn("a") == 1 })
		waiting := waitingHook(t)
		waiter := make(chan claimReply, 1)
		go func() { waiter <- cc.native(context.Background(), "key1", "K", nativeBody("a")) }()
		within(t, "the waiter", waiting)
		release()
		o, w := <-owner, <-waiter
		for name, r := range map[string]claimReply{"owner": o, "waiter": w} {
			if r.status != 503 || nativeCodeOf(r) != "sold_out" || r.hdr.Get("Retry-After") != "1" {
				t.Fatalf("%s: %d %v %s, want the owner's 503 sold_out with Retry-After: 1", name, r.status, r.hdr, r.body)
			}
		}
		if cc.claimsOn("a") != 1 || cc.hotelCreates("a") != creates || cc.idemEntryOf("g1", "K") != nil {
			t.Fatalf("%d claims, %d hotel creates, entry kept %v: want the owner's one claim and the 503 not kept",
				cc.claimsOn("a"), cc.hotelCreates("a")-creates, cc.idemEntryOf("g1", "K") != nil)
		}
	})
}

// Test 4. A keyed native create runs to its end after its caller leaves
// (WithoutCancel): the room is made and kept, never reaped, and the retry
// gets it, cold or claimed. Without WithoutCancel the room is reaped as the
// client's, the 499 is not kept, and the retry makes another room.
func TestNativeKeyedCreateOutlivesCaller(t *testing.T) {
	leave := func(t *testing.T, cc *claimChain, started func() bool, release func()) {
		ctx, cancel := context.WithCancel(context.Background())
		gone := make(chan claimReply, 1)
		go func() { gone <- cc.native(ctx, "key1", "K", nativeBody("a")) }()
		waitFor(t, "the create under way", started)
		cancel()
		<-gone
		time.Sleep(300 * time.Millisecond) // the server sees the closed connection
		release()
	}
	t.Run("cold", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 0, nil)
		gate := make(chan struct{})
		release := closeOnCleanup(t, gate)
		cc.hotels["a"].set(func(f *fakePoolHotel) { f.createGate = gate })
		creates := cc.hotelCreates("a")
		leave(t, cc, func() bool { return cc.hotelCreates("a") == creates+1 }, release)
		again := cc.native(context.Background(), "key1", "K", nativeBody("a"))
		hid := strings.TrimPrefix(fmt.Sprint(docOf(again)["id"]), "a.")
		if again.status != 202 || !cc.onHotel("a", hid) || cc.hotelCreates("a") != creates+1 || len(cc.hotels["a"].roomDeletes()) != 0 {
			t.Fatalf("retry: %d %s; room %s on the hotel %v; %d creates, %d deletes; want the first create's room, kept",
				again.status, again.body, hid, cc.onHotel("a", hid), cc.hotelCreates("a")-creates, len(cc.hotels["a"].roomDeletes()))
		}
	})
	t.Run("claimed", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 1, nil)
		hid := cc.readyHids("a")[0]
		release := cc.holdClaim("a", hid)
		creates := cc.hotelCreates("a")
		leave(t, cc, func() bool { return cc.claimsOn("a") == 1 }, release)
		again := cc.native(context.Background(), "key1", "K", nativeBody("a"))
		doc := docOf(again)
		if again.status != 202 || doc["id"] != "a."+hid || doc["run_id"] != cc.frontClaimOf("a", hid).cid || cc.claimsOn("a") != 1 || cc.hotelCreates("a") != creates {
			t.Fatalf("retry: %d %s; %d claims, %d creates; want the claimed room a.%s", again.status, again.body, cc.claimsOn("a"), cc.hotelCreates("a")-creates, hid)
		}
		if cc.ownerOf("a", hid) != "g1" {
			t.Fatalf("claimed room owned by %q, want g1", cc.ownerOf("a", hid))
		}
	})
}

// Test 5. One key per guest at both doors: a key first used by one door
// answers the other 422 idempotency_key_reused in the requester's envelope,
// from today's replay cache (cold answers) and from the claim map (claims),
// live and after a restart. The same door still replays. Dropping the door
// from the saved entry fails the cold cases after the restart; dropping the
// salt fails the claim cases.
func TestCrossDoorGets422(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 2, nil)
	ctx := context.Background()
	nativeCold := mustMarshal(map[string]any{"image": "alpine:3.20", "ttl_seconds": 600})
	compatCold := mustMarshal(map[string]any{"image": "alpine:3.20", "lifetime_seconds": 600})
	firsts := map[string]claimReply{
		"K1": cc.native(ctx, "key1", "K1", nativeCold),
		"K2": cc.create(ctx, "key1", "K2", compatCold),
		"K3": cc.native(ctx, "key1", "K3", nativeBody("a")),
		"K4": cc.create(ctx, "key1", "K4", claimCreateBody("a")),
	}
	if firsts["K1"].status != 202 || firsts["K2"].status != 201 || docOf(firsts["K3"])["run_id"] == nil || firsts["K4"].status != 201 || cc.claimsOn("a") != 2 {
		t.Fatalf("firsts: K1 %d, K2 %d, K3 %s, K4 %d; %d claims", firsts["K1"].status, firsts["K2"].status, firsts["K3"].body, firsts["K4"].status, cc.claimsOn("a"))
	}
	check := func(when string) {
		t.Helper()
		creates := cc.hotelCreates("a")
		for key, nativeFirst := range map[string]bool{"K1": true, "K2": false, "K3": true, "K4": false} {
			var other, same claimReply
			switch key {
			case "K1":
				other, same = cc.create(ctx, "key1", key, compatCold), cc.native(ctx, "key1", key, nativeCold)
			case "K2":
				other, same = cc.native(ctx, "key1", key, nativeCold), cc.create(ctx, "key1", key, compatCold)
			case "K3":
				other, same = cc.create(ctx, "key1", key, claimCreateBody("a")), cc.native(ctx, "key1", key, nativeBody("a"))
			case "K4":
				other, same = cc.native(ctx, "key1", key, nativeBody("a")), cc.create(ctx, "key1", key, claimCreateBody("a"))
			}
			// The other door with the first create's exact bytes: only the
			// door (today's cache) or the salt (the claim map) tells them
			// apart.
			var sameBytes claimReply
			switch key {
			case "K1":
				sameBytes = cc.create(ctx, "key1", key, nativeCold)
			case "K2":
				sameBytes = cc.native(ctx, "key1", key, compatCold)
			case "K3":
				sameBytes = cc.create(ctx, "key1", key, nativeBody("a"))
			case "K4":
				sameBytes = cc.native(ctx, "key1", key, claimCreateBody("a"))
			}
			for _, o := range []claimReply{other, sameBytes} {
				code := compatCodeOf(o)
				if !nativeFirst {
					code = nativeCodeOf(o)
				}
				if o.status != 422 || code != "idempotency_key_reused" {
					t.Fatalf("%s: %s from the other door: %d %s, want 422 idempotency_key_reused in its own envelope", when, key, o.status, o.body)
				}
			}
			if !bytes.Equal(same.body, firsts[key].body) || same.status != firsts[key].status {
				t.Fatalf("%s: %s from its own door: %d %s, want %s", when, key, same.status, same.body, firsts[key].body)
			}
		}
		if n := cc.hotelCreates("a") - creates; n != 0 || cc.claimsOn("a") != 2 {
			t.Fatalf("%s: %d hotel creates and %d claims, want nothing new", when, n, cc.claimsOn("a"))
		}
	}
	check("live")
	if err := cc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	cc.restartUp()
	check("after a restart")
}

// Test 6a. A native key names one body: another body under it answers 422
// in the native envelope, whether the first create claimed or went cold, and
// the first answer stays.
func TestNativeOtherBody422(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	ctx := context.Background()
	for _, key := range []string{"K1", "K2"} { // K1 claims the one ready room; K2 goes cold
		first := cc.native(ctx, "key1", key, nativeBody("a"))
		if first.status != 202 || (key == "K1") != (docOf(first)["run_id"] != nil) {
			t.Fatalf("%s first: %d %s", key, first.status, first.body)
		}
		other := cc.native(ctx, "key1", key, nativeBody("b"))
		if other.status != 422 || nativeCodeOf(other) != "idempotency_key_reused" {
			t.Fatalf("%s other body: %d %s, want 422 idempotency_key_reused in the native envelope", key, other.status, other.body)
		}
		if again := cc.native(ctx, "key1", key, nativeBody("a")); again.status != 202 || !bytes.Equal(again.body, first.body) {
			t.Fatalf("%s after the 422: %d %s, want the first answer", key, again.status, again.body)
		}
	}
}

// Test 6b. Compat on compat is unchanged: a cold compat answer replays to
// any body under its key with status and body only, and its saved entry has
// exactly today's members.
func TestCompatColdReplayUnchanged(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 0, nil)
	ctx := context.Background()
	first := cc.create(ctx, "key1", "K", claimCreateBody("a"))
	if first.status != 201 || first.hdr.Get("X-Room-Receipt") == "" {
		t.Fatalf("cold compat create: %d %v %s", first.status, first.hdr, first.body)
	}
	for _, body := range [][]byte{claimCreateBody("a"), claimCreateBody("b")} {
		again := cc.create(ctx, "key1", "K", body)
		if again.status != 201 || !bytes.Equal(again.body, first.body) {
			t.Fatalf("compat replay: %d %s, want %s", again.status, again.body, first.body)
		}
		for k := range again.hdr {
			if strings.HasPrefix(k, "X-Room-") || k == "X-Broker-Hotel" || k == "X-Broker-Placement-Tier" {
				t.Fatalf("compat replay carries %s: today's cache keeps status and body only", k)
			}
		}
	}
	if err := cc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(cc.stateDir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Idem map[string]map[string]json.RawMessage `json:"idempotency"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	var members []string
	for m := range st.Idem[replayKey("g1", "K")] {
		members = append(members, m)
	}
	sort.Strings(members)
	if strings.Join(members, ",") != "at,body,status" {
		t.Fatalf("saved compat entry has %v, want at, body and status only", members)
	}
}

// Test 7. Binary rollback: the new state file loads into the old savedIdem
// shape (an older broker reads each section with plain json.Unmarshal and
// ignores the new members), and an entry with no door, as an older broker
// saves it, is read as compat: a native retry on it gets 422, a compat
// retry its answer.
func TestOldStateShapeLoadsNewFile(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 0, nil)
	ctx := context.Background()
	first := cc.native(ctx, "key1", "K", nativeBody("a"))
	if first.status != 202 {
		t.Fatalf("cold create: %d %s", first.status, first.body)
	}
	if err := cc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cc.stateDir, stateFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sections); err != nil {
		t.Fatal(err)
	}
	type oldSavedIdem struct { // savedIdem before spec 2c (state.go at 1b3f2c03)
		Status int       `json:"status"`
		Body   []byte    `json:"body"`
		At     time.Time `json:"at"`
	}
	var old map[string]oldSavedIdem
	if err := json.Unmarshal(sections["idempotency"], &old); err != nil {
		t.Fatalf("the old shape does not load the new file: %v", err)
	}
	if e := old[replayKey("g1", "K")]; e.Status != 202 || !bytes.Equal(e.Body, first.body) {
		t.Fatalf("old shape read %d %s, want 202 %s", e.Status, e.Body, first.body)
	}
	var cur map[string]savedIdem
	if err := json.Unmarshal(sections["idempotency"], &cur); err != nil {
		t.Fatal(err)
	}
	if e := cur[replayKey("g1", "K")]; e.Door != idemDoorNative || e.Fingerprint != nativeFingerprintOf(nativeBody("a")) || e.Header.Get("X-Room-Receipt") == "" {
		t.Fatalf("saved native entry %+v: want its door, fingerprint and receipt header", e)
	}
	compatAnswer := []byte(`{"id":"0b6a3b2e-0000-4000-8000-000000000001","state":"running"}` + "\n")
	cur[replayKey("g1", "OLD")] = savedIdem{Status: 201, Body: compatAnswer, At: time.Now()} // as an older broker saves it
	sections["idempotency"] = mustMarshal(cur)
	if err := os.WriteFile(path, mustMarshal(sections), 0o600); err != nil {
		t.Fatal(err)
	}
	cc.restartUp()
	if r := cc.native(ctx, "key1", "OLD", nativeBody("a")); r.status != 422 || nativeCodeOf(r) != "idempotency_key_reused" {
		t.Fatalf("native retry on a door-less entry: %d %s, want 422 in the native envelope", r.status, r.body)
	}
	if r := cc.create(ctx, "key1", "OLD", claimCreateBody("a")); r.status != 201 || !bytes.Equal(r.body, compatAnswer) {
		t.Fatalf("compat retry on a door-less entry: %d %s, want its answer", r.status, r.body)
	}
	if r := cc.native(ctx, "key1", "K", nativeBody("a")); r.status != 202 || !bytes.Equal(r.body, first.body) {
		t.Fatalf("native entry after the restart: %d %s, want %s", r.status, r.body, first.body)
	}
}

// shapeOf is a create answer without the values that differ between two
// creates: room ids, times, the create bytes and the broker's labels.
func shapeOf(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, y := range x {
			switch k {
			case "id", "expires_at", "created_at", "create_request_b64", guestLabel, batchLabel:
				out[k] = "*"
			default:
				out[k] = shapeOf(y)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, y := range x {
			out[i] = shapeOf(y)
		}
		return out
	}
	return v
}

// headerNames is the sorted header names of an answer, without the
// transport's own.
func headerNames(h http.Header) string {
	var out []string
	for k := range h {
		if k != "Date" && k != "Content-Length" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// Test 8. A create that breaks one rule goes cold with today's answer, for a
// guest with ready_rooms on as for one without (g2, the control): the same
// status, document and header names, no claim, the ready room left ready,
// and the counter names the rule. A field whose own check refuses the
// create before admission (workspace, placement, tunables in
// this rig) gets today's refusal and is not counted.
func TestNativeIneligibleColdByteForByte(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	ctx := context.Background()
	cases := []struct {
		name, rule, idem string
		body             []byte
		hdr              []string
	}{
		{"field env", "fields", "", nativeBodyWith(map[string]any{"env": map[string]string{"A": "b"}}), nil},
		{"field entrypoint", "fields", "", nativeBodyWith(map[string]any{"entrypoint": []string{"sleep", "1"}}), nil},
		{"field user", "fields", "", nativeBodyWith(map[string]any{"user": "1000"}), nil},
		{"field workdir", "fields", "", nativeBodyWith(map[string]any{"workdir": "/srv"}), nil},
		{"field registry_auth", "fields", "", nativeBodyWith(map[string]any{"registry_auth": map[string]string{"username": "u", "password": "p"}}), nil},
		{"field workspace", "", "", nativeBodyWith(map[string]any{"workspace": "ws-none"}), nil},
		{"field snapshot_id", "fields", "", nativeBodyWith(map[string]any{"snapshot_id": "a.snap-none"}), nil},
		{"field placement", "", "", nativeBodyWith(map[string]any{"placement": "any"}), nil},
		{"placement prefer", "placement", "", nativeBodyWith(map[string]any{"placement": "prefer"}), nil},
		{"field hotel_labels", "fields", "", nativeBodyWith(map[string]any{"hotel_labels": map[string]string{"sealed": "true"}}), nil},
		{"field tunables", "", "", nativeBodyWith(map[string]any{"tunables": map[string]any{}}), nil},
		{"header create bytes", "header", "", nativeBody("a"), []string{returnCreateHeader, "1"}},
		{"header owner signature", "header", "", nativeBody("a"), []string{"X-Cathedral-Owner-Signature", "sig", "X-Cathedral-Owner-Timestamp", "1"}},
		{"network internet", "network", "", nativeBodyWith(map[string]any{"network": "internet"}), nil},
		{"network allowlist", "network", "", nativeBodyWith(map[string]any{"network": map[string]any{"mode": "allowlist", "allow": []string{"pypi.org"}}}), nil},
		{"count 2", "count", "", nativeBodyWith(map[string]any{"count": 2}), nil},
		{"auto: key", "key_prefix", "auto:mine", nativeBody("a"), nil},
		{"no ttl", "ttl", "", nativeBodyWith(map[string]any{"ttl_seconds": nil}), nil},
		{"label value", "labels", "", nativeBodyWith(map[string]any{"labels": map[string]string{"job": "a b"}}), nil},
		{"start", "start", "", nativeBodyWith(map[string]any{"start": "image"}), nil},
		{"start empty", "start", "", nativeBodyWith(map[string]any{"start": ""}), nil},
		{"resources", "resources", "", nativeBodyWith(map[string]any{"resources": map[string]any{"vcpu": 2, "memory_gib": 4, "disk_gib": 10}}), nil},
		{"image", "image", "", mustMarshal(map[string]any{"image": "alpine:3.20", "ttl_seconds": 600}), nil},
	}
	ready := cc.counts("a").ready
	want := map[string]int64{}
	for _, c := range cases {
		got := cc.native(ctx, "key1", c.idem, c.body, c.hdr...)
		control := cc.native(ctx, "key2", c.idem, c.body, c.hdr...)
		if got.status != control.status || !reflect.DeepEqual(shapeOf(docOf(got)), shapeOf(docOf(control))) || headerNames(got.hdr) != headerNames(control.hdr) {
			t.Fatalf("%s: flagged %d %v %s; control %d %v %s; want the same cold answer", c.name, got.status, got.hdr, got.body, control.status, control.hdr, control.body)
		}
		if cc.claimsOn("a") != 0 || cc.counts("a").ready != ready || docOf(got)["run_id"] != nil {
			t.Fatalf("%s: %d claims, %d ready (want %d): a create that breaks a rule claimed", c.name, cc.claimsOn("a"), cc.counts("a").ready, ready)
		}
		if c.rule != "" { // "": refused before admission, so never counted
			want[c.rule]++
		}
	}
	cold := cc.wouldOf("g1")["body"].(map[string]any)["no_key"].(map[string]any)
	for rule, n := range want {
		var got int64
		for _, v := range cold[rule].(map[string]int64) {
			got += v
		}
		if got != n {
			t.Fatalf("counter: rule %s counted %d, want %d (%v)", rule, got, n, cold)
		}
	}
}

// wouldOf is guest's entry in the would-claim counter, read on GET
// /v1/broker/ready-rooms's own view.
func (cc *claimChain) wouldOf(guest string) map[string]any {
	v := cc.b.pool.would.view()["guests"].(map[string]any)
	g, _ := v[guest].(map[string]any)
	return g
}

// Test 9a. A guest without ready_rooms keeps today's native create, golden:
// the cold shape, today's headers and timings, no run_id, nothing kept, no
// claim, even for a create of a key's shape with ready rooms there.
func TestNativeFlagOffUnchanged(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	r := cc.native(context.Background(), "key2", "K", nativeBody("a"))
	doc := docOf(r)
	var keys []string
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if r.status != 202 || strings.Join(keys, ",") != "expires_at,hotel,id,isolation,labels,resources,state" {
		t.Fatalf("flag off: %d %s, want today's cold document", r.status, r.body)
	}
	for _, h := range []string{"X-Room-Receipt", "X-Broker-Hotel", "X-Broker-Queue-Ms", "X-Broker-Hotel-Ms", "X-Broker-Overhead-Ms"} {
		if r.hdr.Get(h) == "" {
			t.Fatalf("flag off: no %s in %v", h, r.hdr)
		}
	}
	if cc.claimsOn("a") != 0 || cc.idemEntryOf("g2", "K") != nil {
		t.Fatalf("flag off: %d claims, entry kept %v; want neither", cc.claimsOn("a"), cc.idemEntryOf("g2", "K") != nil)
	}
}

// Test 9b. A guest without ready_rooms has its native Idempotency-Key
// ignored, as today: the same key and body make two rooms.
func TestNativeKeyIgnoredWithoutFlag(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	creates := cc.hotelCreates("a")
	one := cc.native(context.Background(), "key2", "K", nativeBody("a"))
	two := cc.native(context.Background(), "key2", "K", nativeBody("a"))
	if one.status != 202 || two.status != 202 || docOf(one)["id"] == docOf(two)["id"] || cc.hotelCreates("a")-creates != 2 {
		t.Fatalf("same key twice without the flag: %s and %s, %d creates; want two rooms", one.body, two.body, cc.hotelCreates("a")-creates)
	}
}

// The rollback by PATCH: a key that claimed (or was kept cold) stays on the
// runner once the guest's flag is off, so its retry replays rather than
// making a second room; a new key takes today's path.
func TestNativeKeyStaysAfterFlagOff(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	ctx := context.Background()
	claimed := cc.native(ctx, "key1", "K1", nativeBody("a"))
	cold := cc.native(ctx, "key1", "K2", nativeBody("a")) // the one ready room is taken
	if docOf(claimed)["run_id"] == nil || cold.status != 202 || docOf(cold)["run_id"] != nil {
		t.Fatalf("claimed %s, cold %s", claimed.body, cold.body)
	}
	if status, doc := cc.operator("PATCH", "/v1/broker/guests/g1", map[string]any{"ready_rooms": false}); status != 200 {
		t.Fatalf("PATCH ready_rooms false: %d %v", status, doc)
	}
	creates := cc.hotelCreates("a")
	for key, first := range map[string]claimReply{"K1": claimed, "K2": cold} {
		if again := cc.native(ctx, "key1", key, nativeBody("a")); again.status != 202 || !bytes.Equal(again.body, first.body) {
			t.Fatalf("%s with the flag off: %d %s, want %s", key, again.status, again.body, first.body)
		}
		if other := cc.native(ctx, "key1", key, nativeBody("b")); other.status != 422 || nativeCodeOf(other) != "idempotency_key_reused" {
			t.Fatalf("%s another body with the flag off: %d %s, want 422", key, other.status, other.body)
		}
	}
	if n := cc.hotelCreates("a") - creates; n != 0 {
		t.Fatalf("kept keys made %d hotel creates with the flag off", n)
	}
	cc.native(ctx, "key1", "K3", nativeBody("a"))
	cc.native(ctx, "key1", "K3", nativeBody("a"))
	if n := cc.hotelCreates("a") - creates; n != 2 {
		t.Fatalf("a new key twice with the flag off: %d hotel creates, want 2 (today's path)", n)
	}
}

// Test 10. An absent resource field matches a key at the hotel's default,
// and the defaults are the hotel's own (cathedral/sandbox_api.py,
// Resources). A field the hotel has no default for, or another value, does
// not match.
func TestAbsentResourcesMatchHotelDefault(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "cathedral", "sandbox_api.py"))
	if err != nil {
		t.Fatal(err)
	}
	cls := regexp.MustCompile(`(?s)\nclass Resources:.*?\n    def `).Find(src)
	if cls == nil {
		t.Fatal("class Resources not found in sandbox_api.py")
	}
	for name, want := range hotelDefaultResources {
		m := regexp.MustCompile(`\n    ` + name + `: int = (\d+)\n`).FindSubmatch(cls)
		if m == nil || string(m[1]) != fmt.Sprint(want) {
			t.Fatalf("hotel default of %s: %q, broker uses %v", name, m, want)
		}
	}
	cc := newClaimChain(t, []string{"a"}, 3, nil)
	key, _ := cc.b.nativeReadyKeyOf(nativeClaimInput{view: map[string]any{}, payload: map[string]any{"image": nodeImage(),
		"network": "deny_all", "ttl_seconds": 600}, count: 1})
	if key == nil || key.name != "node-22" {
		t.Fatalf("no resources: key %v, want node-22", key)
	}
	for _, c := range []struct {
		res  map[string]any
		want string
	}{
		{nil, "node-22"},
		{map[string]any{"vcpu": 1}, "node-22"},
		{map[string]any{"memory_gib": 4, "disk_gib": 10}, "node-22"},
		{map[string]any{"vcpu": 1, "memory_gib": 4, "disk_gib": 10, "gpu": 1}, "resources"},
		{map[string]any{"disk_gib": 50}, "resources"},
	} {
		body := map[string]any{"image": nodeImage(), "ttl_seconds": 600, "labels": map[string]string{"job": "a"}}
		if c.res != nil {
			body["resources"] = c.res
		}
		r := cc.native(context.Background(), "key1", "", mustMarshal(body))
		got := "resources"
		if docOf(r)["run_id"] != nil {
			got = "node-22"
		}
		if r.status != 202 || got != c.want {
			t.Fatalf("resources %v: %d %s, want %s", c.res, r.status, r.body, c.want)
		}
	}
}

// Test 11. The would-claim counter counts every native create that reaches
// admission, flag on or off, by the gates it fails, by key or first failing
// rule and by what it named, on GET /v1/broker/ready-rooms; it changes no
// answer (g2's node-22 create stays cold, the ready room stays for g1).
func TestWouldClaimCounter(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	ctx := context.Background()
	r1 := cc.native(ctx, "key2", "", nativeBody("a"))
	cc.native(ctx, "key2", "", nativeBodyWith(map[string]any{"env": map[string]string{"A": "b"}}))
	cc.native(ctx, "key2", "", mustMarshal(map[string]any{"image": "alpine:3.20", "ttl_seconds": 600}))
	if docOf(r1)["run_id"] != nil || cc.claimsOn("a") != 0 || cc.counts("a").ready != 1 {
		t.Fatalf("g2 (flag off): %s, %d claims: the counter changed an answer", r1.body, cc.claimsOn("a"))
	}
	if r := cc.native(ctx, "key1", "", nativeBody("a")); docOf(r)["run_id"] == nil {
		t.Fatalf("g1 (flag on): %s, want a claim", r.body)
	}
	st, doc := cc.operator("GET", "/v1/broker/ready-rooms", nil)
	wc, _ := doc["would_claim"].(map[string]any)
	guests, _ := wc["guests"].(map[string]any)
	g1, _ := guests["g1"].(map[string]any)
	g2, _ := guests["g2"].(map[string]any)
	if st != 200 || wc["since"] == nil || g1 == nil || g2 == nil {
		t.Fatalf("GET ready-rooms: %d %v", st, doc["would_claim"])
	}
	at := func(g map[string]any, side, result, named string) float64 {
		body, _ := g["body"].(map[string]any)
		m, _ := body[side].(map[string]any)
		n, _ := m[result].(map[string]any)
		v, _ := n[named].(float64)
		return v
	}
	gates := func(g map[string]any) map[string]any { m, _ := g["gates"].(map[string]any); return m }
	if g2["creates"] != 3.0 || g2["would_claim"] != 0.0 || at(g2, "key", "node-22", "template:node-22") != 1 ||
		at(g2, "no_key", "fields", "template:node-22") != 1 || at(g2, "no_key", "image", "image:alpine:3.20") != 1 ||
		!reflect.DeepEqual(gates(g2), map[string]any{"flag_off": 1.0, "flag_off+no_key": 2.0}) {
		t.Fatalf("g2 counted %v", g2)
	}
	if g1["creates"] != 1.0 || g1["would_claim"] != 1.0 || at(g1, "key", "node-22", "template:node-22") != 1 ||
		!reflect.DeepEqual(gates(g1), map[string]any{"would_claim": 1.0}) {
		t.Fatalf("g1 counted %v", g1)
	}
}

// The counter names which gate a create fails, per guest, so the fix that
// matters shows. Spock's case: a guest with no flag whose only hotel is
// reserved for it (the pool skips reserved hotels) counts
// flag_off+no_pool_hotel even for a body of a key's shape. A flagged guest
// in the same place counts no_pool_hotel; a create that passes all three
// counts would_claim. The answers are today's. No room is ready: supply is
// not a gate.
func TestWouldClaimCounterGates(t *testing.T) {
	cc := newClaimChain(t, []string{"a", "b"}, 0, nil)
	ctx := context.Background()
	if st, doc := cc.operator("PATCH", "/v1/broker/hotels/b", map[string]any{"reserved_for": "g2"}); st != 200 {
		t.Fatalf("reserve b for g2: %d %v", st, doc)
	}
	gatesOfGuest := func(g string) map[string]int64 {
		m, _ := cc.wouldOf(g)["gates"].(map[string]int64)
		return m
	}
	// a is a pool hotel both reach; b, g2's own, is not a pool hotel.
	cc.native(ctx, "key2", "", nativeBodyWith(map[string]any{"hotels": []string{"b"}}))
	cc.native(ctx, "key2", "", nativeBody("a"))
	cc.native(ctx, "key1", "", nativeBody("a"))
	cc.native(ctx, "key1", "", nativeBodyWith(map[string]any{"env": map[string]string{"A": "b"}}))
	if got, want := gatesOfGuest("g2"), map[string]int64{"flag_off+no_pool_hotel": 1, "flag_off": 1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("g2 gates %v, want %v", got, want)
	}
	if got, want := gatesOfGuest("g1"), map[string]int64{"would_claim": 1, "no_key": 1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("g1 gates %v, want %v", got, want)
	}
	// Now a is g1's own: each guest reaches only its own reserved hotel.
	ha := cc.b.hotelByID("a")
	ha.cfgMu.Lock()
	ha.cfg.ReservedFor = "g1" // set directly: a holds g2's rooms, which a PATCH refuses
	ha.cfgMu.Unlock()
	t.Cleanup(func() {
		ha.cfgMu.Lock()
		ha.cfg.ReservedFor = ""
		ha.cfgMu.Unlock()
	})
	r2 := cc.native(ctx, "key2", "", nativeBody("a"))
	r1 := cc.native(ctx, "key1", "", nativeBody("a"))
	if r2.status != 202 || docOf(r2)["hotel"] != "b" || r1.status != 202 || docOf(r1)["hotel"] != "a" {
		t.Fatalf("creates: g2 %d %s, g1 %d %s; want each cold on its own hotel", r2.status, r2.body, r1.status, r1.body)
	}
	// The hotels [b] create above (hotels is on the native allowlist, so its
	// body matches the key) and this one.
	if got := gatesOfGuest("g2")["flag_off+no_pool_hotel"]; got != 2 {
		t.Fatalf("g2 (Spock's case) gates %v, want flag_off+no_pool_hotel twice", gatesOfGuest("g2"))
	}
	if got := gatesOfGuest("g1")["no_pool_hotel"]; got != 1 {
		t.Fatalf("g1 gates %v, want no_pool_hotel once", gatesOfGuest("g1"))
	}
}

// The counter keeps at most wouldNamedMax names per guest, cut to
// wouldNamedLen bytes; later names count as "other".
func TestWouldClaimCounterBounds(t *testing.T) {
	var c wouldClaims
	for i := 0; i < wouldNamedMax+5; i++ {
		c.record("g", gateNoKey, nil, "image", fmt.Sprintf("image:%d", i))
	}
	c.record("g", gateNoKey, nil, "image", "image:"+strings.Repeat("x", 4*wouldNamedLen))
	g := c.view()["guests"].(map[string]any)["g"].(map[string]any)
	names := g["body"].(map[string]any)["no_key"].(map[string]any)["image"].(map[string]int64)
	if len(names) != wouldNamedMax+1 || names["other"] != 6 || g["creates"] != int64(wouldNamedMax+6) {
		t.Fatalf("%d names, other %d, creates %v; want %d names and 6 others", len(names), names["other"], g["creates"], wouldNamedMax+1)
	}
	for n := range names {
		if len(n) > wouldNamedLen {
			t.Fatalf("a name of %d bytes kept", len(n))
		}
	}
}

// Test 12 (#898 P1). A claim queued behind 40 in flight on a hotel waits for
// a slot; if the hotel's attestation lapses, or its admissible free drops to
// 0, while it waits, the claim is never sent there: the slot goes back, the
// room is ready again, and the create goes to the next hotel or cold.
// Removing the recheck after the slot wait fails both cases.
func TestClaimRechecksAfterSlotWait(t *testing.T) {
	for _, c := range []struct {
		name  string
		lapse func(h *hotel)
	}{
		{"attestation lapses", func(h *hotel) { h.adm.amdBinding = "lapsed" }},
		{"admissible free drops to 0", func(h *hotel) { h.backoffUntil = time.Now().Add(time.Minute) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			cc := newClaimChain(t, []string{"a", "b"}, 1, nil)
			cc.setAside("b", cc.readyHids("b")...) // a holds the only ready room
			b, h := cc.b, cc.b.hotelByID("a")
			b.mu.Lock()
			ph := b.pool.hotel("a")
			ph.claims = claimInFlightMax
			b.mu.Unlock()
			creates := cc.hotelCreates("a", "b")
			got := make(chan claimReply, 1)
			go func() { got <- cc.create(context.Background(), "key1", "K", claimCreateBody("a")) }()
			waitFor(t, "the claim queued for a slot on a", func() bool {
				b.mu.Lock()
				defer b.mu.Unlock()
				return len(ph.claimQueue) == 1
			})
			b.mu.Lock()
			c.lapse(h)
			b.mu.Unlock()
			b.poolClaimEnd(h) // one slot frees: the queued claim gets it
			r := <-got
			b.mu.Lock()
			inFlight, queued := ph.claims, len(ph.claimQueue)
			b.mu.Unlock()
			if cc.claimsOn("a") != 0 {
				t.Fatalf("a claim was sent to a after the slot wait: %d", cc.claimsOn("a"))
			}
			if cc.counts("a").ready != 1 || inFlight != claimInFlightMax-1 || queued != 0 {
				t.Fatalf("a: %d ready, %d claims in flight, %d queued; want the room ready again and the slot back (%d)", cc.counts("a").ready, inFlight, queued, claimInFlightMax-1)
			}
			if r.status != 201 || cc.claimsOn("b") != 0 || cc.hotelCreates("a", "b") != creates+1 {
				t.Fatalf("create: %d %s, %d cold creates; want it cold", r.status, r.body, cc.hotelCreates("a", "b")-creates)
			}
			b.mu.Lock()
			ph.claims = 0
			b.mu.Unlock()
		})
	}
}

// Test 13a. On the native door the claim path's errors use the native
// envelope ({"error": {"code", "message"}}, Retry-After as a header): the
// journal gate, a won not recorded, a delete by label during the claim, the
// 422, and the fixed 409 request_outcome_unknown.
func TestNativeErrorsUseNativeEnvelope(t *testing.T) {
	ctx := context.Background()
	t.Run("journal gate", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 1, nil)
		old := poolOpenJournal
		poolOpenJournal = func(string) (*claimJournal, claimJournalHeads, error) {
			return nil, claimJournalHeads{}, errors.New("claim journal: a head file cannot be read: input/output error")
		}
		t.Cleanup(func() { poolOpenJournal = old })
		cc.restartUp()
		r := cc.native(ctx, "key1", "K", nativeBody("a"))
		if r.status != 503 || nativeCodeOf(r) != "sold_out" || r.hdr.Get("Retry-After") != "1" {
			t.Fatalf("keyed create before the journal is read: %d %v %s", r.status, r.hdr, r.body)
		}
	})
	t.Run("won not recorded", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 1, nil)
		gate := &wonGate{}
		gate.fail.Store(true)
		cc.withJournalDisk(gate.disk())
		r := cc.native(ctx, "key1", "", nativeBody("a"))
		if r.status != 503 || nativeCodeOf(r) != "sold_out" || r.hdr.Get("Retry-After") != "1" {
			t.Fatalf("won not recorded: %d %v %s", r.status, r.hdr, r.body)
		}
	})
	t.Run("deleted during create", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 1, nil)
		hook(t, &claimBeforeWon, once(cc.tombstone))
		r := cc.native(ctx, "key1", "K", nativeBody("a"))
		if r.status != 409 || nativeCodeOf(r) != "deleted_during_create" {
			t.Fatalf("a delete by label during the claim: %d %s", r.status, r.body)
		}
		if again := cc.native(ctx, "key1", "K", nativeBody("a")); again.status != 409 || !bytes.Equal(again.body, r.body) {
			t.Fatalf("its retry: %d %s, want the same 409", again.status, again.body)
		}
	})
	t.Run("key reused", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 1, nil)
		cc.native(ctx, "key1", "K", nativeBody("a"))
		if r := cc.native(ctx, "key1", "K", nativeBody("b")); r.status != 422 || nativeCodeOf(r) != "idempotency_key_reused" {
			t.Fatalf("another body: %d %s", r.status, r.body)
		}
	})
	t.Run("request outcome unknown", func(t *testing.T) {
		c := &capture{hdr: http.Header{}, status: 200}
		compatErr(c, 409, "request_outcome_unknown", claimUnknownMessage, 0)
		a := &claimAnswer{status: 409, body: c.buf.Bytes(), fingerprint: "f", unknown: true}
		nw := httptest.NewRecorder()
		writeClaimReplayDoor(nw, a, "f", true)
		if r := (claimReply{nw.Code, nw.Header(), nw.Body.Bytes()}); r.status != 409 || nativeCodeOf(r) != "request_outcome_unknown" {
			t.Fatalf("native: %d %s", r.status, r.body)
		}
		cw := httptest.NewRecorder()
		writeClaimReplayDoor(cw, a, "f", false)
		if cw.Code != 409 || !bytes.Equal(cw.Body.Bytes(), a.body) {
			t.Fatalf("compat: %d %s, want the recorded answer", cw.Code, cw.Body.Bytes())
		}
	})
}

// Test 13b. A room a native create claimed answers the native routes as
// the guest's room: GET, list and exec; another guest gets 404; a network
// change goes to its hotel and expose answers 409 ready_room_network_fixed
// (spec 2a); delete ends it.
func TestNativeClaimedRoomRoutes(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	r := cc.native(context.Background(), "key1", "K", nativeBody("a"))
	bid, _ := docOf(r)["id"].(string)
	if r.status != 202 || docOf(r)["run_id"] == nil {
		t.Fatalf("claim: %d %s", r.status, r.body)
	}
	cc.sync("a")
	hid := strings.TrimPrefix(bid, "a.")
	gets := func() int { return cc.fronts["a"].seen("GET /v1/sandboxes/" + hid) }
	before := gets()
	if st, _ := cc.as("key2", "GET", "/v1/sandboxes/"+bid, false); st != 404 || gets() != before {
		t.Fatalf("g2 GET %s: %d, %d hotel calls; want 404 from the broker", bid, st, gets()-before)
	}
	// The rig's front has no room GET (the mapped-room tests cover the
	// document): the owner's GET reaching the room on its hotel is the
	// routing under test.
	if cc.as("key1", "GET", "/v1/sandboxes/"+bid, false); gets() != before+1 {
		t.Fatalf("g1 GET %s: %d hotel calls, want the room's hotel asked once", bid, gets()-before)
	}
	_, doc := cc.as("key1", "GET", "/v1/sandboxes", false)
	if s := listIDs(doc)[bid]; s == nil || !sameLabels(labelsOf(s), map[string]string{"job": "a"}) {
		t.Fatalf("list of g1: %v, want %s with label job=a", doc, bid)
	}
	if st, doc := cc.as("key1", "POST", "/v1/sandboxes/"+bid+"/exec", false); st != 200 {
		t.Fatalf("exec on %s: %d %v", bid, st, doc)
	}
	// Spec 2a option A (#945): a claimed room changes its network like any
	// room (the hotel sets it), and only expose is refused. Before 2a both
	// answered 409.
	allow := map[string]any{"mode": "allowlist", "allow": []string{"pypi.org"}}
	puts := cc.fronts["a"].seen("PUT /v1/sandboxes/" + hid + "/network")
	if n := cc.call("key1", "PUT", "/v1/sandboxes/"+bid+"/network", false, allow); n.status != 200 || cc.fronts["a"].seen("PUT /v1/sandboxes/"+hid+"/network") != puts+1 {
		t.Fatalf("network change: %d %s, want 200 from the room's hotel", n.status, n.body)
	}
	if x := cc.call("key1", "POST", "/v1/sandboxes/"+bid+"/expose", false, map[string]any{"port": 8080}); x.status != 409 || x.code() != "ready_room_network_fixed" {
		t.Fatalf("expose: %d %s", x.status, x.body)
	}
	if st, doc := cc.as("key1", "DELETE", "/v1/sandboxes/"+bid, false); st != 204 && st != 202 {
		t.Fatalf("DELETE %s: %d %v", bid, st, doc)
	}
}

// A claim path that used up the create's deadline (create_timeout_seconds)
// sends no further claim and starts no cold room: a's claim queues behind
// 40 in flight until the deadline, so the create ends 503 create_timeout
// instead of claiming on b, whose claim slot is free (or, with no other
// ready room, handing off to a cold create). As on the cold path, only the
// first try may start past the deadline. Both doors.
func TestClaimHonoursCreateDeadline(t *testing.T) {
	for _, c := range []struct {
		name   string
		bReady bool
		native bool
	}{
		{"next hotel, native", true, true},
		{"next hotel, compat", true, false},
		{"hand-off, native", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cc := newClaimChain(t, []string{"a", "b"}, 3, nil)
			// a: 3 ready and every claim slot taken; b: 1 ready (or none)
			// and one slot free. a ranks first (3-40 against 1-39).
			if c.bReady {
				cc.setAside("b", cc.readyHids("b")[:2]...)
			} else {
				cc.setAside("b", cc.readyHids("b")...)
			}
			b := cc.b
			b.mu.Lock()
			pa, pb := b.pool.hotel("a"), b.pool.hotel("b")
			pa.claims, pb.claims = claimInFlightMax, claimInFlightMax-1
			b.mu.Unlock()
			t.Cleanup(func() {
				b.mu.Lock()
				pa.claims, pb.claims = 0, 0
				b.mu.Unlock()
			})
			creates := cc.hotelCreates("a", "b")
			var r claimReply
			if c.native {
				r = cc.native(context.Background(), "key1", "K", nativeBodyWith(map[string]any{"create_timeout_seconds": 1}))
			} else {
				body := map[string]any{}
				_ = json.Unmarshal(claimCreateBody("a"), &body)
				body["create_timeout_seconds"] = 1
				r = cc.create(context.Background(), "key1", "K", mustMarshal(body))
			}
			code := compatCodeOf(r)
			if c.native {
				code = nativeCodeOf(r)
			}
			if r.status != 503 || code != "create_timeout" || r.hdr.Get("Retry-After") == "" {
				t.Fatalf("create past its deadline: %d %v %s, want 503 create_timeout", r.status, r.hdr, r.body)
			}
			if cc.claimsOn("a") != 0 || cc.claimsOn("b") != 0 || cc.hotelCreates("a", "b") != creates {
				t.Fatalf("claims a %d, b %d, cold creates %d: want none", cc.claimsOn("a"), cc.claimsOn("b"), cc.hotelCreates("a", "b")-creates)
			}
			if cc.counts("a").ready != 3 || (c.bReady && cc.counts("b").ready != 1) {
				t.Fatalf("ready a %d, b %d: want every room left ready", cc.counts("a").ready, cc.counts("b").ready)
			}
		})
	}
}

// With spec 2a's per-key start, a native create takes a key's room only
// with the key's start: none for node-22, "image" for a start key. A start
// that is not a string, or empty, or that no key of the image has, goes
// cold as start; a start some key of the image has, at another size, as
// resources. Native internet stays cold. (t-desk runs node-22's image.)
func TestNativeReadyKeyOfStart(t *testing.T) {
	withStartTemplate(t, "")
	pc := newPoolChain(t, []string{"a"}, func(c *config) {
		c.ReadyRooms.Keys = []readyRoomKeyEntry{{Template: "node-22"}, {Template: "t-desk", ClaimInternet: true}}
	})
	desk, _ := templateByName("t-desk")
	nodeRes := map[string]any{"vcpu": 1.0, "memory_gib": 4.0, "disk_gib": 10.0}
	deskRes := map[string]any{"vcpu": 2.0, "memory_gib": 8.0, "disk_gib": 10.0}
	for _, c := range []struct {
		name              string
		image             string
		res               map[string]any
		start             any
		network           any
		wantKey, wantRule string
	}{
		{"node-22", nodeImage(), nodeRes, nil, "deny_all", "node-22", "node-22"},
		{"node-22 size with t-desk's start", nodeImage(), nodeRes, "image", "deny_all", "", "resources"},
		{"desk with its start", desk.Image, deskRes, "image", "deny_all", "t-desk", "t-desk"},
		{"desk size without its start", desk.Image, deskRes, nil, "deny_all", "", "resources"},
		{"desk with another start", desk.Image, deskRes, "sleep", "deny_all", "", "start"},
		{"start not a string", desk.Image, deskRes, 1.0, "deny_all", "", "start"},
		{"empty start", desk.Image, deskRes, "", "deny_all", "", "start"},
		{"desk internet", desk.Image, deskRes, "image", "internet", "", "network"},
	} {
		view := map[string]any{"image": c.image, "resources": c.res, "ttl_seconds": 600.0}
		if c.start != nil {
			view["start"] = c.start
		}
		payload := map[string]any{"image": c.image, "resources": c.res, "ttl_seconds": 600.0, "network": c.network}
		k, rule := pc.b.nativeReadyKeyOf(nativeClaimInput{view: view, payload: payload, count: 1})
		got := ""
		if k != nil {
			got = k.name
		}
		if got != c.wantKey || rule != c.wantRule {
			t.Fatalf("%s: key %q rule %q, want %q %q", c.name, got, rule, c.wantKey, c.wantRule)
		}
	}
}

// End to end on a start key (spec 2a's gated switch, Spock F2; the test
// pair): a native create of template t-desk, whose expansion adds start
// "image", claims the key's room; a create of the same image and size with
// no start goes cold and leaves the room ready. Its counter rule is
// resources: node-22, the key of that image with no start, has another
// size.
func TestNativeClaimsAStartKey(t *testing.T) {
	name := withStartTemplate(t, "")
	cc := newClaimChain(t, []string{"a"}, 0, func(c *config) {
		c.ReadyRooms.Keys = []readyRoomKeyEntry{{Template: "node-22"}, {Template: name}}
	})
	cc.hotels["a"].set(func(f *fakePoolHotel) { f.poolStart = true })
	cc.sync("a")
	if st, doc := cc.operator("PUT", "/v1/broker/ready-rooms", map[string]any{"per_hotel": map[string]int{name: 1},
		"refill_per_second": 4, "refill_during_claims": 1, "reserve_share": 0.25}); st != 200 {
		t.Fatalf("PUT: %d %v", st, doc)
	}
	cc.fill("a", 1)
	hid := cc.readyHids("a")[0]
	desk, _ := templateByName(name)
	noStart := mustMarshal(map[string]any{"image": desk.Image, "resources": map[string]any{"vcpu": 2, "memory_gib": 8, "disk_gib": 10},
		"ttl_seconds": 600, "labels": map[string]string{"job": "a"}})
	if r := cc.native(context.Background(), "key1", "", noStart); r.status != 202 || docOf(r)["run_id"] != nil || cc.claimsOn("a") != 0 || cc.counts("a").ready != 1 {
		t.Fatalf("no start: %d %s, %d claims: want cold, the start key's room left ready", r.status, r.body, cc.claimsOn("a"))
	}
	r := cc.native(context.Background(), "key1", "", mustMarshal(map[string]any{"template": name, "ttl_seconds": 600, "labels": map[string]string{"job": "a"}}))
	if r.status != 202 || docOf(r)["id"] != "a."+hid || docOf(r)["run_id"] == nil || cc.claimsOn("a") != 1 {
		t.Fatalf("template %s: %d %s, %d claims: want a claim of a.%s", name, r.status, r.body, cc.claimsOn("a"), hid)
	}
	if got := cc.wouldOf("g1")["body"].(map[string]any)["no_key"].(map[string]any)["resources"]; got == nil {
		t.Fatalf("counter %v: want the no-start create under rule resources", cc.wouldOf("g1"))
	}
}

// N1 (Spock, spec 2d r2): the API sends {"mode": "deny_all"} with no allow
// list. The hotel reads a missing allow as an empty one, the same policy
// (cathedral/sandbox_server.py _network_spec, _allow_list), so the string,
// the object without allow and the object with allow [] each match a key;
// a non-empty or null allow, another member, or another mode goes cold as
// network. End to end, a native create with {"mode": "deny_all"} claims.
func TestNativeDenyAllForms(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	nodeRes := map[string]any{"vcpu": 1.0, "memory_gib": 4.0, "disk_gib": 10.0}
	for _, c := range []struct {
		name     string
		network  any
		wantRule string
	}{
		{"string", "deny_all", "node-22"},
		{"object without allow", map[string]any{"mode": "deny_all"}, "node-22"},
		{"object with allow []", map[string]any{"mode": "deny_all", "allow": []any{}}, "node-22"},
		{"allow not empty", map[string]any{"mode": "deny_all", "allow": []any{"x"}}, "network"},
		{"allow null", map[string]any{"mode": "deny_all", "allow": nil}, "network"},
		{"another member", map[string]any{"mode": "deny_all", "allow": []any{}, "credentials": []any{}}, "network"},
		{"another mode", map[string]any{"mode": "internet"}, "network"},
	} {
		view := map[string]any{"image": nodeImage(), "resources": nodeRes, "ttl_seconds": 600.0, "network": c.network}
		payload := map[string]any{"image": nodeImage(), "resources": nodeRes, "ttl_seconds": 600.0, "network": c.network}
		_, rule := cc.b.nativeReadyKeyOf(nativeClaimInput{view: view, payload: payload, count: 1})
		if rule != c.wantRule {
			t.Fatalf("%s: rule %q, want %q", c.name, rule, c.wantRule)
		}
	}
	hid := cc.readyHids("a")[0]
	r := cc.native(context.Background(), "key1", "", nativeBodyWith(map[string]any{"network": map[string]any{"mode": "deny_all"}}))
	if r.status != 202 || docOf(r)["id"] != "a."+hid || docOf(r)["run_id"] == nil {
		t.Fatalf("API Desktop shape: %d %s, want a claim of a.%s", r.status, r.body, hid)
	}
}

// receipt1Of is the receipt 1 of hotel id's room hid, as its front signed
// it, base64url as X-Room-Receipt carries it.
func (cc *claimChain) receipt1Of(id, hid string) string {
	f := cc.hotels[id]
	f.mu.Lock()
	defer f.mu.Unlock()
	rm := f.rooms[hid]
	if rm == nil || len(rm.receipts) == 0 {
		cc.t.Fatalf("room %s.%s has no receipt 1", id, hid)
	}
	return base64.URLEncoding.EncodeToString(rm.receipts[0])
}

// G4 (spec 2d). A native claim answer carries X-Room-Pool-Receipt, the
// claimed room's receipt 1, next to the claim receipt in X-Room-Receipt:
// live, on the in-process replay and on the replay after a restart. A
// hotel that sends its own X-Room-Pool-Receipt is overwritten. A room
// proven again after a restart (receipt 1 from the receipts list) carries
// it too.
func TestNativeClaimCarriesPoolReceipt(t *testing.T) {
	for _, c := range []struct {
		name                    string
		hotelSends, provenAgain bool
	}{
		{"hotel sends none", false, false},
		{"hotel sends its own", true, false},
		{"room proven after a restart", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cc := newClaimChain(t, []string{"a"}, 1, nil)
			hid := cc.readyHids("a")[0]
			want := cc.receipt1Of("a", hid)
			if c.provenAgain {
				cc.restartUp()
				cc.fill("a", 1)
				if got := cc.readyHids("a"); len(got) != 1 || got[0] != hid {
					t.Fatalf("after the restart ready %v, want %s proven again", got, hid)
				}
			}
			if c.hotelSends {
				fr := cc.fronts["a"]
				fr.mu.Lock()
				fr.poolHeader = base64.URLEncoding.EncodeToString([]byte(`{"forged":true}`))
				fr.mu.Unlock()
			}
			first := cc.native(context.Background(), "key1", "K", nativeBody("a"))
			fc := cc.frontClaimOf("a", hid)
			if first.status != 202 || docOf(first)["id"] != "a."+hid || fc.cid == "" {
				t.Fatalf("native create: %d %s, want a claim of a.%s", first.status, first.body, hid)
			}
			check := func(when string, r claimReply) {
				t.Helper()
				if got := r.hdr.Values("X-Room-Pool-Receipt"); len(got) != 1 || got[0] != want {
					t.Fatalf("%s: X-Room-Pool-Receipt %q, want the room's receipt 1 %q", when, got, want)
				}
				if r.hdr.Get("X-Room-Receipt") != base64.URLEncoding.EncodeToString(fc.receipt) {
					t.Fatalf("%s: X-Room-Receipt %q, want the claim receipt", when, r.hdr.Get("X-Room-Receipt"))
				}
				if r.status != 202 || !bytes.Equal(r.body, first.body) {
					t.Fatalf("%s: %d %s, want %s", when, r.status, r.body, first.body)
				}
			}
			check("live", first)
			check("in-process replay", cc.native(context.Background(), "key1", "K", nativeBody("a")))
			if err := cc.b.saveCompat(); err != nil {
				t.Fatal(err)
			}
			cc.restartUp()
			check("replay after a restart", cc.native(context.Background(), "key1", "K", nativeBody("a")))
			if cc.claimsOn("a") != 1 || cc.wons() != 1 {
				t.Fatalf("%d claims and %d wons, want one each", cc.claimsOn("a"), cc.wons())
			}
		})
	}
}

// Spec 2d, with G4: a native create may name hotels, with placement
// "require" or none. The claim takes a ready room only on a listed hotel,
// and a miss goes cold only to a listed hotel. Placement "prefer" goes cold
// as "placement" and claims nothing.
func TestNativeClaimObeysHotels(t *testing.T) {
	cc := newClaimChain(t, []string{"a", "b"}, 1, nil)
	ctx := context.Background()
	ha, hb := cc.readyHids("a")[0], cc.readyHids("b")[0]
	r := cc.native(ctx, "key1", "", nativeBodyWith(map[string]any{"hotels": []string{"b"}}))
	if r.status != 202 || docOf(r)["id"] != "b."+hb || docOf(r)["run_id"] == nil || cc.claimsOn("a") != 0 {
		t.Fatalf("hotels [b]: %d %s; %d claims on a; want a claim of b.%s", r.status, r.body, cc.claimsOn("a"), hb)
	}
	// prefer: cold, though a still holds a ready room.
	createsA := cc.hotelCreates("a", "b")
	r = cc.native(ctx, "key1", "", nativeBodyWith(map[string]any{"hotels": []string{"a"}, "placement": "prefer"}))
	if r.status != 202 || docOf(r)["run_id"] != nil || cc.claimsOn("a") != 0 || cc.hotelCreates("a", "b")-createsA != 1 {
		t.Fatalf("placement prefer: %d %s; %d claims on a; want a cold create", r.status, r.body, cc.claimsOn("a"))
	}
	// b has no ready room left: the miss goes cold to b, never to a.
	creates := cc.hotelCreates("a")
	createsB := cc.hotelCreates("b")
	r = cc.native(ctx, "key1", "", nativeBodyWith(map[string]any{"hotels": []string{"b"}, "placement": "require"}))
	if r.status != 202 || docOf(r)["run_id"] != nil || docOf(r)["hotel"] != "b" || cc.hotelCreates("b")-createsB != 1 {
		t.Fatalf("hotels [b], b empty: %d %s; %d creates on b; want a cold create on b", r.status, r.body, cc.hotelCreates("b")-createsB)
	}
	if cc.claimsOn("a") != 0 || cc.hotelCreates("a") != creates || len(cc.readyHids("a")) != 1 || cc.readyHids("a")[0] != ha {
		t.Fatalf("a: %d claims, %d new creates, ready %v; want its room %s left ready", cc.claimsOn("a"), cc.hotelCreates("a")-creates, cc.readyHids("a"), ha)
	}
	// require on a claims a's room.
	r = cc.native(ctx, "key1", "", nativeBodyWith(map[string]any{"hotels": []string{"a"}, "placement": "require"}))
	if r.status != 202 || docOf(r)["id"] != "a."+ha || docOf(r)["run_id"] == nil {
		t.Fatalf("hotels [a] require: %d %s, want a claim of a.%s", r.status, r.body, ha)
	}
	cold := cc.wouldOf("g1")["body"].(map[string]any)["no_key"].(map[string]any)
	if _, ok := cold["placement"]; !ok {
		t.Fatalf("counter no_key %v: want the prefer create counted as placement", cold)
	}
}
