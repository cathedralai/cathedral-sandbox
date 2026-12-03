package main

// Spec 2a (AB#894), PR A: a pool room's key is the key whose create body its
// receipt 1 hashed (bug 1), and a ready room whose container ended is never
// counted or handed out (bug 2).

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The node-22 pool create body and its hash, as main sent them before spec
// 2a: a healthy node-22 pool keeps every ready room across the change.
const (
	node22PoolBody    = `{"image":"node@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee","labels":{"broker_guest":"cathedral-pool","cathedral_pool":"1"},"network":{"allow":[],"mode":"deny_all"},"resources":{"disk_gib":10,"memory_gib":4,"vcpu":1},"ttl_seconds":14400}`
	node22PoolBodySHA = "fb425687cd59de7e221f3a9f0cc54a0ed6ece59fafb95efc0c48fe2da8ed3f2d"
)

func TestPoolBodyOfNode22IsUnchanged(t *testing.T) {
	k := testPoolKey("node-22")
	if got := string(poolCreateBody(k)); got != node22PoolBody {
		t.Fatalf("node-22 pool body\n got %s\nwant %s", got, node22PoolBody)
	}
	if k.bodySHA != node22PoolBodySHA {
		t.Fatalf("node-22 body sha256 %s, want %s", k.bodySHA, node22PoolBodySHA)
	}
	pc := newPoolChain(t, []string{"a"}, nil)
	if got := pc.b.pool.key("node-22").bodySHA; got != node22PoolBodySHA {
		t.Fatalf("loaded node-22 key hashes %s, want %s", got, node22PoolBodySHA)
	}
}

// withSizeTemplates adds, for the test's life, three live, sealed-ready
// templates pinned to node-22's image, one per size: the shape of room-1x4,
// room-2x8 and room-4x16 once they share one desktop image (spec 2a 3.6).
func withSizeTemplates(t *testing.T) []string {
	t.Helper()
	img := nodeImage()
	old := catalogTemplates
	catalogTemplates = append(append([]catalogTemplate(nil), old...),
		catalogTemplate{Name: "t-1x4", CPU: 1, MemoryGiB: 4, DiskGiB: 10, Image: img, Live: true, Sealed: sealedReady},
		catalogTemplate{Name: "t-2x8", CPU: 2, MemoryGiB: 8, DiskGiB: 10, Image: img, Live: true, Sealed: sealedReady},
		catalogTemplate{Name: "t-4x16", CPU: 4, MemoryGiB: 16, DiskGiB: 10, Image: img, Live: true, Sealed: sealedReady},
	)
	t.Cleanup(func() { catalogTemplates = old })
	return []string{"t-1x4", "t-2x8", "t-4x16"}
}

// sizeKeysChain is a pool chain whose keys are the three size templates, the
// smallest listed first (the order in which keyByImage filed every room as
// 1x4), each with a target of 1.
func sizeKeysChain(t *testing.T, ids []string, before func(pc *poolChain)) (*poolChain, []string) {
	t.Helper()
	names := withSizeTemplates(t)
	pc := newPoolChain(t, ids, func(c *config) {
		c.ReadyRooms.Keys = nil
		for _, n := range names {
			c.ReadyRooms.Keys = append(c.ReadyRooms.Keys, readyRoomKeyEntry{Template: n})
		}
	})
	if before != nil {
		before(pc)
	}
	for _, id := range ids {
		pc.up(id)
	}
	per := map[string]int{}
	for _, n := range names {
		per[n] = 1
	}
	if st, doc := pc.operator("PUT", "/v1/broker/ready-rooms", map[string]any{"per_hotel": per,
		"refill_per_second": 4, "refill_during_claims": 1, "reserve_share": 0.25}); st != 200 {
		t.Fatalf("PUT ready-rooms: %d %v", st, doc)
	}
	return pc, names
}

// Bug 1: after a restart, each ready room is filed under the key whose body
// its receipt 1 hashed, not the first key of its image; a claim of one size
// takes only that size's room.
func TestPoolRecoveryFilesRoomsByBodyHash(t *testing.T) {
	pc, names := sizeKeysChain(t, []string{"a"}, func(pc *poolChain) {
		f := pc.hotels["a"]
		for _, n := range []string{"t-4x16", "t-2x8", "t-1x4"} {
			f.addRoomBody("r-"+n, poolCreateBody(testPoolKey(n)), "pool")
		}
	})
	pc.steps("a", 3)
	pc.b.mu.Lock()
	ph := pc.b.pool.hotel("a")
	h := pc.b.hotelByID("a")
	for _, n := range names {
		pr := ph.rooms["r-"+n]
		if pr == nil || pr.state != poolReady || pr.key != n {
			pc.b.mu.Unlock()
			t.Fatalf("room r-%s: %+v, want ready under key %s\n%s", n, pr, n, pc.debug("a"))
		}
		if got := pc.b.pool.readyOfLocked(h, ph, n); got != 1 {
			pc.b.mu.Unlock()
			t.Fatalf("key %s counts %d ready, want 1", n, got)
		}
	}
	pc.b.mu.Unlock()
	if n := len(pc.hotels["a"].creates()); n != 0 {
		t.Fatalf("%d pool creates: every key is at its target already, so refill must not churn", n)
	}
	g := pc.b.guests["g1"]
	for _, n := range names {
		take := pc.b.takeReadyRoom(g, pc.b.pool.key(n), placement{}, map[*hotel]bool{})
		if take == nil || take.hid != "r-"+n {
			t.Fatalf("a %s claim took %+v, want room r-%s", n, take, n)
		}
	}
}

// Bug 1, one key: a pool room of node-22's image whose receipt 1 hashed
// another body is no node-22 room. keyByImage filed it as one.
func TestPoolRecoveryOfAForeignBodyIsStale(t *testing.T) {
	pc := newPoolChain(t, []string{"a"}, nil)
	f := pc.hotels["a"]
	other := testPoolKey("node-22")
	other.resources = map[string]any{"vcpu": 2, "memory_gib": 8, "disk_gib": 10}
	f.addRoomBody("r-foreign", poolCreateBody(other), "pool")
	pc.up("a")
	pc.target(1) // a node-22 room would be kept: only its body makes it stale
	pc.steps("a", 3)
	dels := f.roomDeletes()
	if len(dels) != 1 || dels[0].path != "/v1/sandboxes/r-foreign" {
		t.Fatalf("deletes %v, want r-foreign (proven, of no key)\n%s", dels, pc.debug("a"))
	}
}

// Bug 1 at create: the room is ready only when the front signed the body the
// broker sent. This replaces the image check.
func TestPoolCreateNeedsReceiptForTheBodySent(t *testing.T) {
	pc := newPoolChain(t, []string{"a"}, nil)
	f := pc.hotels["a"]
	f.set(func(f *fakePoolHotel) { f.signOtherRequest = true })
	pc.up("a")
	pc.target(1)
	pc.step("a")
	if c := pc.counts("a"); c.ready != 0 {
		t.Fatalf("%+v: a receipt for another body made a ready room\n%s", c, pc.debug("a"))
	}
	if dels := f.roomDeletes(); len(dels) != 1 || dels[0].path != "/v1/sandboxes/sbx-1" {
		t.Fatalf("deletes %v, want sbx-1", dels)
	}
	f.set(func(f *fakePoolHotel) { f.signOtherRequest = false })
	pc.b.mu.Lock()
	pc.b.pool.hotel("a").backoff = time.Time{}
	pc.b.mu.Unlock()
	pc.fill("a", 1)
}

// Two keys whose pool creates are the same body cannot both load: a room's
// receipt 1 could not name its key.
func TestReadyRoomsKeysWithOneBodyAreRefused(t *testing.T) {
	img := nodeImage()
	old := catalogTemplates
	catalogTemplates = append(append([]catalogTemplate(nil), old...),
		catalogTemplate{Name: "t-twin", CPU: 1, MemoryGiB: 4, DiskGiB: 10, Image: img, Live: true, Sealed: sealedReady})
	t.Cleanup(func() { catalogTemplates = old })
	b := &broker{cfg: config{StateDir: t.TempDir(), ReadyRooms: &readyRoomsConfig{Guest: poolGuestID,
		Keys: []readyRoomKeyEntry{{Template: "node-22"}, {Template: "t-twin"}}}}, guests: map[string]*guestState{}}
	err := b.loadReadyRooms()
	if err == nil || !strings.Contains(err.Error(), "make the same pool create") {
		t.Fatalf("load: %v, want a refusal of two keys with one body", err)
	}
}

// Bug 2: the sync keeps the listed state on new and known rooms.
func TestPoolListedStateIsKeptOnNewAndKnownRooms(t *testing.T) {
	pc := newPoolChain(t, []string{"a"}, nil)
	f := pc.hotels["a"]
	f.addRoom("x", "pool")
	f.setListed("x", "failed", "container_exited")
	pc.up("a")
	state := func() string {
		pc.b.mu.Lock()
		defer pc.b.mu.Unlock()
		return pc.b.hotelByID("a").rooms["x"].listedState
	}
	if got := state(); got != "failed" {
		t.Fatalf("new room: listedState %q, want failed", got)
	}
	f.setListed("x", "", "")
	pc.sync("a")
	if got := state(); got != "running" {
		t.Fatalf("known room: listedState %q, want running", got)
	}
}

// Bug 2: a ready room the hotel lists as ended (any end reason), or as
// running with a container death, is not counted and never picked before the
// next plan step, and that step turns it stale and deletes it.
func TestPoolDeadReadyRoomIsNeitherCountedNorPicked(t *testing.T) {
	for _, c := range []struct{ state, reason string }{
		{"failed", "container_exited"},
		{"failed", "ttl_expired"},
		{"failed", ""},
		{"frozen", ""},
		{"running", "oom_killed"},
	} {
		t.Run(c.state+"/"+c.reason, func(t *testing.T) {
			pc := newPoolChain(t, []string{"a"}, nil)
			f := pc.hotels["a"]
			pc.up("a")
			pc.target(2)
			pc.fill("a", 2)
			f.setListed("sbx-1", c.state, c.reason) // the older room: the one the pick would take
			pc.sync("a")
			pc.b.mu.Lock()
			n := pc.b.pool.readyOfLocked(pc.b.hotelByID("a"), pc.b.pool.hotel("a"), "node-22")
			pc.b.mu.Unlock()
			if n != 1 {
				t.Fatalf("ready count %d, want 1: the dead room counts", n)
			}
			take := pc.b.takeReadyRoom(pc.b.guests["g1"], pc.b.pool.key("node-22"), placement{}, map[*hotel]bool{})
			if take == nil || take.hid != "sbx-2" {
				t.Fatalf("pick %+v, want sbx-2, the live room", take)
			}
			pc.b.untakeReadyRoom(take)
			pc.step("a")
			pc.b.mu.Lock()
			pr := pc.b.pool.hotel("a").rooms["sbx-1"]
			pc.b.mu.Unlock()
			if pr != nil {
				t.Fatalf("dead room still held: %+v\n%s", pr, pc.debug("a"))
			}
			dels := f.roomDeletes()
			if len(dels) != 1 || dels[0].path != "/v1/sandboxes/sbx-1" {
				t.Fatalf("deletes %v, want sbx-1", dels)
			}
		})
	}
}

// Bug 2, Spock's r2 re-check: a hotel whose only ready room of the key died
// since the last plan step is not chosen. The claim takes another hotel's
// room, or none (cold) with no panic.
func TestPoolDeadLastReadyRoomIsNotChosen(t *testing.T) {
	pc := newPoolChain(t, []string{"a", "b"}, nil)
	pc.up("a")
	pc.up("b")
	pc.target(1)
	pc.fill("a", 1)
	pc.fill("b", 1)
	pc.hotels["a"].setListed("sbx-1", "failed", "container_exited")
	pc.sync("a")
	g, k := pc.b.guests["g1"], pc.b.pool.key("node-22")
	if take := pc.b.takeReadyRoom(g, k, placement{}, map[*hotel]bool{}); take == nil || take.h.cfg.ID != "b" {
		t.Fatalf("pick %+v, want hotel b's room", take)
	}
	if take := pc.b.takeReadyRoom(g, k, placement{}, map[*hotel]bool{pc.b.hotelByID("b"): true}); take != nil {
		t.Fatalf("pick %+v on a, whose only ready room is dead; want none", take)
	}
}

// Bug 2 end to end: a create whose only ready room died goes cold, and the
// dead room is never claimed.
func TestClaimOfADeadReadyRoomGoesCold(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	cc.hotels["a"].setListed("sbx-1", "failed", "container_exited")
	cc.sync("a")
	r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	if r.status != 201 {
		t.Fatalf("create %d %s, want a cold 201", r.status, r.body)
	}
	if got := cc.claimedRooms("a"); len(got) != 0 {
		t.Fatalf("claims %v: the dead room was claimed", got)
	}
}
