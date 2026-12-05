package main

// Spec 2a (AB#894), PR B: start keys, idle_mib, claim_internet and the
// network at the claim. Inert until configured: no key sets claim_internet.
// The switch (spec 2a 3.6, chain step 8) moves room-1x4 alone to the pool
// desktop with Start "image"; no template sets DefaultNetwork.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// D_pre: main's catalog digest before the switch (spec 2a 3.6), unchanged by
// the build PR (3.3 item 1). The rollback swaps to the switch commit's
// parent with ALLOW_CATALOG_DIGEST=D_pre.
const catalogDigestBeforeSwitch = "sha256:f06611e898219a1593d7d6f49b1864c8ee46100917049d96c13a37af661be1a6"

// The switch changes room-1x4's line alone: room-1x4 back on alpine with no
// start hashes to D_pre. room-1x4 is the pool desktop pinned by digest with
// start "image", shown in the catalog; no other template sets Start, and none
// sets DefaultNetwork.
func TestCatalogSwitchChangesOnlyRoom1x4(t *testing.T) {
	pre := append([]catalogTemplate(nil), catalogTemplates...)
	for i := range pre {
		if pre[i].Name == "room-1x4" {
			pre[i].Image, pre[i].Start = "alpine:3.20", ""
		}
	}
	if got := catalogDigestOf(pre); got != catalogDigestBeforeSwitch {
		t.Fatalf("the catalog without the switch hashes to %s, want D_pre %s: the switch commit must change only room-1x4", got, catalogDigestBeforeSwitch)
	}
	if catalogDigest() == catalogDigestBeforeSwitch {
		t.Fatal("the catalog digest is still D_pre: the switch did not change it")
	}
	for _, tp := range catalogTemplates {
		view := tp.catalogView()
		if tp.DefaultNetwork != "" || view["default_network"] != nil {
			t.Fatalf("template %s sets default_network %q", tp.Name, tp.DefaultNetwork)
		}
		if tp.Name == "room-1x4" {
			want := "ghcr.io/cathedralai/cathedral-desktop@sha256:2bbb6194a63caba5448ff5d42bca369100aa77cc275725cef094cc4e53eca24c"
			if tp.Image != want || tp.Start != "image" || view["start"] != "image" || !tp.Live || tp.Sealed != sealedReady {
				t.Fatalf("room-1x4: image %s start %q view %v, want the pool desktop %s with start image, live and sealed-ready", tp.Image, tp.Start, view["start"], want)
			}
			continue
		}
		if _, ok := view["start"]; ok || tp.Start != "" {
			t.Fatalf("template %s sets start %q", tp.Name, tp.Start)
		}
	}
}

func TestCatalogDigestLineAppendsStartAndDefaultNetworkOnlyWhenSet(t *testing.T) {
	base := catalogDigestLine("room-2x8", "alpine:3.20", true, "ready", false, 2, 8, 10, "", "")
	if base != "room-2x8\talpine:3.20\ttrue\tready\tfalse\t2\t8\t10\n" {
		t.Fatalf("line %q changed for a template without the new fields", base)
	}
	for _, c := range []struct{ start, network, tail string }{
		{"image", "", "\tstart=image\n"},
		{"", "internet", "\tdefault_network=internet\n"},
		{"image", "internet", "\tstart=image\tdefault_network=internet\n"},
	} {
		got := catalogDigestLine("room-2x8", "alpine:3.20", true, "ready", false, 2, 8, 10, c.start, c.network)
		if want := strings.TrimSuffix(base, "\n") + c.tail; got != want {
			t.Fatalf("line %q, want %q", got, want)
		}
	}
}

// withStartTemplate adds, for the test's life, a live, sealed-ready template
// pinned to node-22's image whose creates carry start "image": the shape of a
// room-* template after the switch (spec 2a 3.6), at 2x8 so its body is not
// node-22's.
func withStartTemplate(t *testing.T, defaultNetwork string) string {
	t.Helper()
	img := nodeImage()
	old := catalogTemplates
	catalogTemplates = append(append([]catalogTemplate(nil), old...),
		catalogTemplate{Name: "t-desk", CPU: 2, MemoryGiB: 8, DiskGiB: 10, Image: img, Live: true, Sealed: sealedReady,
			Start: "image", DefaultNetwork: defaultNetwork})
	t.Cleanup(func() { catalogTemplates = old })
	return "t-desk"
}

func TestApplyCatalogTemplateStartAndDefaultNetwork(t *testing.T) {
	withStartTemplate(t, "internet")
	for _, c := range []struct {
		name string
		req  map[string]any
		want any // the network after; nil: none set
	}{
		{"no network", map[string]any{"template": "t-desk"}, "internet"},
		{"deny_all", map[string]any{"template": "t-desk", "network": "deny_all"}, "deny_all"},
		{"allow list", map[string]any{"template": "t-desk", "network_allow": []any{"pypi.org"}}, nil},
	} {
		if e := applyCatalogTemplate(c.req); e != nil {
			t.Fatalf("%s: %v", c.name, e)
		}
		if c.req["start"] != "image" {
			t.Fatalf("%s: start %v, want image", c.name, c.req["start"])
		}
		if c.req["network"] != c.want {
			t.Fatalf("%s: network %v, want %v", c.name, c.req["network"], c.want)
		}
	}
	for _, name := range []string{"room-1x4", "room-2x8", "room-4x16", "node-22"} {
		req := map[string]any{"template": name}
		if e := applyCatalogTemplate(req); e != nil {
			t.Fatal(e)
		}
		if name == "room-1x4" {
			if req["start"] != "image" {
				t.Fatalf("room-1x4: start %v, want image (the pool desktop)", req["start"])
			}
		} else if _, ok := req["start"]; ok {
			t.Fatalf("%s got a start", name)
		}
		if _, ok := req["network"]; ok {
			t.Fatalf("%s got a network", name)
		}
	}
}

var batchLabelValue = regexp.MustCompile(`"broker_batch":"[0-9a-f-]+"`)

// newestCreateBody is the create body of the most recent create any hotel
// of tc got, its batch label masked: it differs per request.
func newestCreateBody(t *testing.T, tc *testChain, before map[string]int) string {
	t.Helper()
	var got []byte
	for id, f := range tc.hotels {
		f.mu.Lock()
		if n := len(f.createBodies); n > before[id] {
			got = f.createBodies[n-1]
		}
		f.mu.Unlock()
	}
	return batchLabelValue.ReplaceAllString(string(got), `"broker_batch":"B"`)
}

func createCounts(tc *testChain) map[string]int {
	out := map[string]int{}
	for id, f := range tc.hotels {
		f.mu.Lock()
		out[id] = len(f.createBodies)
		f.mu.Unlock()
	}
	return out
}

// The hotel bodies of room-* compat and native creates, byte for byte (batch
// label masked). room-2x8 and room-4x16 are today's: alpine, no start,
// deny_all when no network is named. room-1x4 (the switch) is the pool
// desktop by digest with start "image", still deny_all when no network is
// named (no DefaultNetwork).
func TestRoomTemplateHotelBodies(t *testing.T) {
	tc := newChain(t)
	for _, c := range []struct{ name, compat, native string }{
		{"room-1x4",
			`{"image":"ghcr.io/cathedralai/cathedral-desktop@sha256:2bbb6194a63caba5448ff5d42bca369100aa77cc275725cef094cc4e53eca24c","labels":{"broker_batch":"B","broker_guest":"g1"},"network":{"allow":[],"mode":"deny_all"},"resources":{"disk_gib":10,"memory_gib":4,"vcpu":1},"start":"image","ttl_seconds":3600}`,
			`{"image":"ghcr.io/cathedralai/cathedral-desktop@sha256:2bbb6194a63caba5448ff5d42bca369100aa77cc275725cef094cc4e53eca24c","labels":{"broker_batch":"B","broker_guest":"g1"},"network":{"allow":[],"mode":"deny_all"},"resources":{"disk_gib":10,"memory_gib":4,"vcpu":1},"start":"image"}`},
		{"room-2x8",
			`{"image":"alpine:3.20","labels":{"broker_batch":"B","broker_guest":"g1"},"network":{"allow":[],"mode":"deny_all"},"resources":{"disk_gib":10,"memory_gib":8,"vcpu":2},"ttl_seconds":3600}`,
			`{"image":"alpine:3.20","labels":{"broker_batch":"B","broker_guest":"g1"},"network":{"allow":[],"mode":"deny_all"},"resources":{"disk_gib":10,"memory_gib":8,"vcpu":2}}`},
		{"room-4x16",
			`{"image":"alpine:3.20","labels":{"broker_batch":"B","broker_guest":"g1"},"network":{"allow":[],"mode":"deny_all"},"resources":{"disk_gib":10,"memory_gib":16,"vcpu":4},"ttl_seconds":3600}`,
			`{"image":"alpine:3.20","labels":{"broker_batch":"B","broker_guest":"g1"},"network":{"allow":[],"mode":"deny_all"},"resources":{"disk_gib":10,"memory_gib":16,"vcpu":4}}`},
	} {
		before := createCounts(tc)
		if st, doc := tc.clientCall(t, "POST", "/v1/sandboxes", mustMarshal(map[string]any{"template": c.name}), nil); st != 201 {
			t.Fatalf("compat %s: %d %v", c.name, st, doc)
		}
		if got := newestCreateBody(t, tc, before); got != c.compat {
			t.Fatalf("compat %s hotel body\n got %s\nwant %s", c.name, got, c.compat)
		}
		before = createCounts(tc)
		if resp, doc := createWithAsk(t, tc, map[string]any{"template": c.name}, false, ""); resp.StatusCode != 202 {
			t.Fatalf("native %s: %d %v", c.name, resp.StatusCode, doc)
		}
		if got := newestCreateBody(t, tc, before); got != c.native {
			t.Fatalf("native %s hotel body\n got %s\nwant %s", c.name, got, c.native)
		}
	}
}

// Compat builds the hotel body field by field; it now carries start, as the
// native path always did.
func TestCompatCreateCarriesStart(t *testing.T) {
	tc := newChain(t)
	before := createCounts(tc)
	if st, doc := tc.clientCall(t, "POST", "/v1/sandboxes", mustMarshal(map[string]any{"image": "alpine:3.20", "start": "image"}), nil); st != 201 {
		t.Fatalf("compat: %d %v", st, doc)
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(newestCreateBody(t, tc, before)), &sent); err != nil {
		t.Fatal(err)
	}
	if sent["start"] != "image" {
		t.Fatalf("hotel body %v: no start", sent)
	}
}

// loadPoolKeys loads ready_rooms with keys and reports the load error.
func loadPoolKeys(t *testing.T, keys ...readyRoomKeyEntry) (*broker, error) {
	t.Helper()
	b := &broker{cfg: config{StateDir: t.TempDir(), ReadyRooms: &readyRoomsConfig{Guest: poolGuestID, Keys: keys}}, guests: map[string]*guestState{}}
	err := b.loadReadyRooms()
	if b.pool != nil {
		t.Cleanup(b.pool.close)
	}
	return b, err
}

func TestReadyRoomsKeyEntrySpec2a(t *testing.T) {
	// room-2x8 and room-4x16 are alpine by tag until their switch: a config
	// naming one fails to load, so their keys enter the config only at their
	// swap.
	for _, name := range []string{"room-2x8", "room-4x16"} {
		if _, err := loadPoolKeys(t, readyRoomKeyEntry{Template: name}); err == nil || !strings.Contains(err.Error(), "pinned by digest") {
			t.Fatalf("%s: %v, want the pinned-template refusal", name, err)
		}
	}
	// room-1x4 (the switch) loads as the swap's config names it: a start key
	// on the pool desktop, with its own idle memory and internet at the
	// claim. Its pool body is distinct from node-22's and stable: the bytes
	// the front hashes into receipt 1, so a change retires every ready room.
	desk, err := loadPoolKeys(t, readyRoomKeyEntry{Template: "node-22"}, readyRoomKeyEntry{Template: "room-1x4", IdleMiB: 400, ClaimInternet: true})
	if err != nil {
		t.Fatalf("the switch config: %v", err)
	}
	k1 := desk.pool.key("room-1x4")
	if k1 == nil || k1.start != "image" || k1.idleMiB != 400 || !k1.claimInternet || k1.image != pinnedImage(desktopRepo, desktopPoolDigest) {
		t.Fatalf("room-1x4 key %+v: want the pool desktop, start image, idle 400, claim_internet", k1)
	}
	wantBody := `{"image":"ghcr.io/cathedralai/cathedral-desktop@sha256:2bbb6194a63caba5448ff5d42bca369100aa77cc275725cef094cc4e53eca24c","labels":{"broker_guest":"cathedral-pool","cathedral_pool":"1"},"network":{"allow":[],"mode":"deny_all"},"resources":{"disk_gib":10,"memory_gib":4,"vcpu":1},"start":"image","ttl_seconds":14400}`
	if got := string(poolCreateBody(*k1)); got != wantBody {
		t.Fatalf("room-1x4 pool body\n got %s\nwant %s", got, wantBody)
	}
	if k1.bodySHA == desk.pool.key("node-22").bodySHA {
		t.Fatal("room-1x4 and node-22 share a pool body")
	}
	for _, n := range []int{-1, poolIdleMiBMax + 1} {
		if _, err := loadPoolKeys(t, readyRoomKeyEntry{Template: "node-22", IdleMiB: n}); err == nil || !strings.Contains(err.Error(), "idle_mib") {
			t.Fatalf("idle_mib %d: %v, want a refusal", n, err)
		}
	}
	b, err := loadPoolKeys(t, readyRoomKeyEntry{Template: "node-22"})
	if err != nil {
		t.Fatal(err)
	}
	k := b.pool.key("node-22")
	if k.idleMiB != poolIdleRoomMiB || k.claimInternet || k.start != "" {
		t.Fatalf("node-22 key %+v: want idle 35, no claim_internet, no start", *k)
	}
	withStartTemplate(t, "")
	b, err = loadPoolKeys(t, readyRoomKeyEntry{Template: "t-desk", IdleMiB: 400, ClaimInternet: true})
	if err != nil {
		t.Fatal(err)
	}
	if k := b.pool.key("t-desk"); k.idleMiB != 400 || !k.claimInternet || k.start != "image" {
		t.Fatalf("t-desk key %+v", *k)
	}
}

// A start key's pool body is a key's five fields plus start; node-22's bytes
// are what they were.
func TestPoolStartKeyBodyAddsOnlyStart(t *testing.T) {
	node := poolKey{name: "node-22", image: nodeImage(), resources: map[string]any{"vcpu": 1, "memory_gib": 4, "disk_gib": 10}}
	const nodeBody = `{"image":"node@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee","labels":{"broker_guest":"cathedral-pool","cathedral_pool":"1"},"network":{"allow":[],"mode":"deny_all"},"resources":{"disk_gib":10,"memory_gib":4,"vcpu":1},"ttl_seconds":14400}`
	if got := string(poolCreateBody(node)); got != nodeBody {
		t.Fatalf("node-22 pool body\n got %s\nwant %s", got, nodeBody)
	}
	start := node
	start.start = "image"
	var doc map[string]any
	if err := json.Unmarshal(poolCreateBody(start), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc) != 6 || doc["start"] != "image" {
		t.Fatalf("start key body %v", doc)
	}
}

// startKeyChain is a pool chain whose only key is the start template t-desk,
// at idle_mib idle (0: the default), with target 1 on hotel a.
func startKeyChain(t *testing.T, idle int, before func(f *fakePoolHotel)) *poolChain {
	t.Helper()
	name := withStartTemplate(t, "")
	pc := newPoolChain(t, []string{"a"}, func(c *config) {
		c.ReadyRooms.Keys = []readyRoomKeyEntry{{Template: name, IdleMiB: idle}}
	})
	if before != nil {
		pc.hotels["a"].set(before)
	}
	pc.up("a")
	if st, doc := pc.operator("PUT", "/v1/broker/ready-rooms", map[string]any{"per_hotel": map[string]int{name: 1},
		"refill_per_second": 4, "refill_during_claims": 1, "reserve_share": 0.25}); st != 200 {
		t.Fatalf("PUT: %d %v", st, doc)
	}
	return pc
}

// Start keys go only to hotels whose health says pool_start (spec 2a 3.3
// item 6): an older hotel would refuse every such create.
func TestPoolStartKeyOnlyOnPoolStartHotels(t *testing.T) {
	pc := startKeyChain(t, 0, nil)
	f := pc.hotels["a"]
	pc.steps("a", 3)
	if n := len(f.creates()); n != 0 {
		t.Fatalf("%d pool creates on a hotel without pool_start", n)
	}
	_, view := pc.operator("GET", "/v1/broker/ready-rooms", nil)
	hv, _ := view["hotels"].(map[string]any)["a"].(map[string]any)
	if off, _ := hv["no_pool_start_keys"].([]any); len(off) != 1 || off[0] != "t-desk" {
		t.Fatalf("view %v: want t-desk under no_pool_start_keys", hv)
	}
	f.set(func(f *fakePoolHotel) { f.poolStart = true })
	pc.sync("a")
	pc.fill("a", 1)
	creates := f.creates()
	var sent map[string]any
	_ = json.Unmarshal(creates[len(creates)-1].body, &sent)
	if sent["start"] != "image" {
		t.Fatalf("pool create body %v: no start", sent)
	}
}

// A start key's room is ready only when its receipt 1 names the start
// command the hotel ran, at create and at recovery.
func TestPoolStartKeyNeedsAStartCommand(t *testing.T) {
	pc := startKeyChain(t, 0, func(f *fakePoolHotel) { f.poolStart, f.noStartCommand = true, true })
	f := pc.hotels["a"]
	pc.step("a")
	if c := pc.counts("a"); c.ready != 0 {
		t.Fatalf("%+v: a receipt 1 with no start_command made a ready room\n%s", c, pc.debug("a"))
	}
	if dels := f.roomDeletes(); len(dels) != 1 {
		t.Fatalf("deletes %v, want the room", dels)
	}
	// Recovery: a pool room of the key's image whose receipt 1 names no
	// start command is stale and deleted.
	f.addRoom("r-old", "pool")
	pc.start()
	pc.up("a")
	pc.steps("a", 3)
	found := false
	for _, d := range f.roomDeletes() {
		found = found || d.path == "/v1/sandboxes/r-old"
	}
	if !found {
		t.Fatalf("r-old not deleted\n%s", pc.debug("a"))
	}
}

// The memory bound counts each room at its key's idle_mib (spec 2a 3.3
// item 2): 5% of a 16 GiB hotel is 819.2 MiB, so 2 rooms at 350 MiB, where
// 35 MiB rooms would make 23.
func TestPoolBoundCountsIdleMiB(t *testing.T) {
	pc := startKeyChain(t, 350, func(f *fakePoolHotel) { f.poolStart, f.memPct, f.memGiB = true, 10, 1.6 })
	name := "t-desk"
	if st, doc := pc.operator("PUT", "/v1/broker/ready-rooms", map[string]any{"per_hotel": map[string]int{name: 5},
		"refill_per_second": 4, "refill_during_claims": 1, "reserve_share": 0.25}); st != 200 {
		t.Fatalf("PUT: %d %v", st, doc)
	}
	pc.steps("a", 8)
	if c := pc.counts("a"); c.ready != 2 {
		t.Fatalf("%+v, want 2 ready rooms at 350 MiB each in 819.2 MiB\n%s", c, pc.debug("a"))
	}
	pc.b.mu.Lock()
	h, ph := pc.b.hotelByID("a"), pc.b.pool.hotel("a")
	bs := pc.b.poolBoundsLocked(h)
	fits35, fits350 := pc.b.poolFitsLocked(h, ph, 35), pc.b.poolFitsLocked(h, ph, 350)
	pc.b.mu.Unlock()
	if bs.byMemory != 2 {
		t.Fatalf("bound by memory %d, want 2", bs.byMemory)
	}
	if !fits35 || fits350 {
		t.Fatalf("beside 700 MiB held: a 35 MiB room fits %v (want true), a 350 MiB room %v (want false)", fits35, fits350)
	}
}

// A hotel that refuses every pool create alarms after 3 in a row (spec 2a
// 3.3 item 6); before, it only backed off.
func TestPoolCreateFailuresAlarm(t *testing.T) {
	pc := newPoolChain(t, []string{"a"}, nil)
	pc.hotels["a"].set(func(f *fakePoolHotel) { f.createFail = true })
	pc.up("a")
	pc.target(1)
	for i := 0; i < 3; i++ {
		pc.b.mu.Lock()
		pc.b.pool.hotel("a").backoff = time.Time{}
		pc.b.mu.Unlock()
		pc.step("a")
	}
	pc.b.mu.Lock()
	ph := pc.b.pool.hotel("a")
	fails, alarm := ph.createFails, ph.alarm
	pc.b.mu.Unlock()
	// The text names the last failure (Spock, PR-945 F1).
	if fails != 3 || !strings.Contains(alarm, "3 pool creates in a row were refused") || !strings.Contains(alarm, "(last: status 503 pool_state_unknown)") {
		t.Fatalf("%d failures, alarm %q", fails, alarm)
	}
	pc.hotels["a"].set(func(f *fakePoolHotel) { f.createFail = false })
	pc.b.mu.Lock()
	ph.backoff = time.Time{}
	pc.b.mu.Unlock()
	pc.fill("a", 1)
	pc.b.mu.Lock()
	fails = ph.createFails
	pc.b.mu.Unlock()
	if fails != 0 {
		t.Fatalf("createFails %d after a create succeeded", fails)
	}
}

// readyKeyOf: image, resources and start must be the key's; deny_all claims
// on every key, internet only on a claim_internet key; allow lists go cold.
func TestReadyKeyOfStartAndNetwork(t *testing.T) {
	withStartTemplate(t, "")
	pc := newPoolChain(t, []string{"a"}, func(c *config) {
		c.ReadyRooms.Keys = []readyRoomKeyEntry{{Template: "node-22"}, {Template: "t-desk", ClaimInternet: true}}
	})
	desk, _ := templateByName("t-desk")
	nodeRes := map[string]any{"vcpu": 1.0, "memory_gib": 4.0, "disk_gib": 10.0}
	deskRes := map[string]any{"vcpu": 2.0, "memory_gib": 8.0, "disk_gib": 10.0}
	deny := map[string]any{"mode": "deny_all", "allow": []any{}}
	inet := map[string]any{"mode": "internet", "allow": []any{}}
	allow := map[string]any{"mode": "allowlist", "allow": []any{"pypi.org"}}
	req := map[string]any{"sealed": true}
	for _, c := range []struct {
		name   string
		native map[string]any
		want   string
	}{
		{"node-22 deny_all", map[string]any{"image": nodeImage(), "resources": nodeRes, "network": deny}, "node-22"},
		{"node-22 internet: no claim_internet", map[string]any{"image": nodeImage(), "resources": nodeRes, "network": inet}, ""},
		{"node-22 with a start", map[string]any{"image": nodeImage(), "resources": nodeRes, "network": deny, "start": "image"}, ""},
		{"desk deny_all", map[string]any{"image": desk.Image, "resources": deskRes, "network": deny, "start": "image"}, "t-desk"},
		{"desk internet", map[string]any{"image": desk.Image, "resources": deskRes, "network": inet, "start": "image"}, "t-desk"},
		{"desk without its start", map[string]any{"image": desk.Image, "resources": deskRes, "network": deny}, ""},
		{"desk allow list", map[string]any{"image": desk.Image, "resources": deskRes, "network": allow, "start": "image"}, ""},
		{"start not a string", map[string]any{"image": desk.Image, "resources": deskRes, "network": deny, "start": 1.0}, ""},
	} {
		got := ""
		if k := pc.b.readyKeyOf(req, c.native); k != nil {
			got = k.name
		}
		if got != c.want {
			t.Fatalf("%s: key %q, want %q", c.name, got, c.want)
		}
	}
}

// internetClaimBody is claimCreateBody asking for internet.
func internetClaimBody(job string) []byte {
	return mustMarshal(map[string]any{"template": "node-22", "lifetime_seconds": 600, "network": "internet", "sealed": true,
		"labels": map[string]string{"job": job}})
}

func claimInternetOn(c *config) { c.ReadyRooms.Keys[0].ClaimInternet = true }

// An internet create on a claim_internet key claims, and its room's network is
// switched once, before the win; the 201 shows the switch's network.
func TestClaimInternetSwitchesBeforeTheWin(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, claimInternetOn)
	var atWin atomic.Int32
	hook(t, &claimBeforeWon, func(context.Context) {
		atWin.Store(int32(cc.fronts["a"].seen("PUT /v1/sandboxes/sbx-1/network")))
	})
	r := cc.create(context.Background(), "key1", "K", internetClaimBody("a"))
	if r.status != 201 || cc.claimsOn("a") != 1 {
		t.Fatalf("create %d %s, claims %d", r.status, r.body, cc.claimsOn("a"))
	}
	if atWin.Load() != 1 || cc.fronts["a"].seen("PUT /v1/sandboxes/sbx-1/network") != 1 {
		t.Fatalf("network switches: %d before the win, %d in all; want 1 and 1", atWin.Load(), cc.fronts["a"].seen("PUT /v1/sandboxes/sbx-1/network"))
	}
	var doc struct {
		Network map[string]any `json:"network"`
	}
	_ = json.Unmarshal(r.body, &doc)
	if doc.Network["mode"] != "internet" {
		t.Fatalf("201 network %v, want internet", doc.Network)
	}
	// A deny_all create on the same key claims with no switch, as before.
	cc.target(2)
	cc.fill("a", 2)
	before := cc.fronts["a"].seen("PUT /v1/sandboxes/")
	if r := cc.create(context.Background(), "key1", "K2", claimCreateBody("a")); r.status != 201 || cc.claimsOn("a") != 2 {
		t.Fatalf("deny_all create %d %s", r.status, r.body)
	}
	if n := cc.fronts["a"].seen("PUT /v1/sandboxes/") - before; n != 0 {
		t.Fatalf("%d network calls for a deny_all claim", n)
	}
}

// A failed switch loses the attempt: the room is abandoned and deleted, never
// handed out, with no network read first; the next attempt goes elsewhere.
// That hotel then takes no internet claim for 30 s, while deny_all claims go
// on.
func TestClaimInternetFailedSwitchLosesTheAttemptAndBrakes(t *testing.T) {
	cc := newClaimChain(t, []string{"a", "b"}, 2, claimInternetOn)
	cc.setAside("b", "sbx-2") // ready rooms: a 2, b 1: a is first
	cc.hotels["a"].set(func(f *fakePoolHotel) { f.networkFail = true })
	r := cc.create(context.Background(), "key1", "K1", internetClaimBody("a"))
	cc.b.claimDeletes.Wait()
	if r.status != 201 || cc.hotelOf(r) != "b" {
		t.Fatalf("answer %d %s on %q; want the second attempt's claim on b", r.status, r.body, cc.hotelOf(r))
	}
	lost := cc.claimedRooms("a")
	if len(lost) != 1 || cc.onHotel("a", lost[0]) || cc.ownerOf("a", lost[0]) == "g1" {
		t.Fatalf("a's claimed rooms %v: want one, deleted and never g1's", lost)
	}
	if n := cc.fronts["a"].seen("GET /v1/sandboxes/" + lost[0] + "/network"); n != 0 {
		t.Fatalf("%d network reads after the failed switch", n)
	}
	// No reserve share: what follows is the brake's doing, not the share's.
	if st, doc := cc.operator("PUT", "/v1/broker/ready-rooms", map[string]any{"per_hotel": map[string]int{"node-22": 2},
		"refill_per_second": 4, "refill_during_claims": 1, "reserve_share": 0}); st != 200 {
		t.Fatalf("PUT: %d %v", st, doc)
	}
	// The brake: a still holds a ready room, but an internet create does not
	// claim there (b has none left): it goes cold.
	if r := cc.create(context.Background(), "key1", "K2", internetClaimBody("a")); r.status != 201 || cc.claimsOn("a") != 1 {
		t.Fatalf("internet create during the brake: %d %s, %d claims on a; want cold", r.status, r.body, cc.claimsOn("a"))
	}
	// deny_all claims go on there.
	if r := cc.create(context.Background(), "key1", "K3", claimCreateBody("a")); r.status != 201 || cc.claimsOn("a") != 2 {
		t.Fatalf("deny_all create during the brake: %d %s, %d claims on a; want a claim", r.status, r.body, cc.claimsOn("a"))
	}
	for run := range billable(cc.readingsNow()) {
		if strings.HasPrefix(run, "a."+lost[0]) {
			t.Fatalf("the lost room billed: %s", run)
		}
	}
}

// A switch that outlives the attempt's deadline is lost, never read back.
func TestClaimInternetTimedOutSwitchIsLost(t *testing.T) {
	old := claimAttemptDeadline
	claimAttemptDeadline = 400 * time.Millisecond
	t.Cleanup(func() { claimAttemptDeadline = old })
	cc := newClaimChain(t, []string{"a"}, 1, claimInternetOn)
	cc.hotels["a"].set(func(f *fakePoolHotel) { f.networkDelay = time.Second })
	r := cc.create(context.Background(), "key1", "K", internetClaimBody("a"))
	cc.b.claimDeletes.Wait()
	if r.status != 201 || cc.claimsOn("a") != 1 || cc.onHotel("a", "sbx-1") || cc.ownerOf("a", "sbx-1") == "g1" {
		t.Fatalf("answer %d %s; the claimed room on the hotel %v, owner %q; want a cold 201 and the room deleted",
			r.status, r.body, cc.onHotel("a", "sbx-1"), cc.ownerOf("a", "sbx-1"))
	}
	if n := cc.fronts["a"].seen("GET /v1/sandboxes/sbx-1/network"); n != 0 {
		t.Fatalf("%d network reads after the timed-out switch", n)
	}
}

// The client goes away during the switch: the request ends as today's would,
// and the room is deleted, never the customer's.
func TestClaimInternetClientGoneDuringTheSwitch(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, claimInternetOn)
	cc.hotels["a"].set(func(f *fakePoolHotel) { f.networkDelay = 500 * time.Millisecond })
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		pollUntil(func() bool { return cc.fronts["a"].seen("PUT /v1/sandboxes/sbx-1/network") > 0 })
		cancel()
	}()
	cc.create(ctx, "key1", "K", internetClaimBody("a"))
	pollUntil(func() bool { return !cc.onHotel("a", "sbx-1") })
	cc.b.claimDeletes.Wait()
	if cc.onHotel("a", "sbx-1") || cc.ownerOf("a", "sbx-1") == "g1" || cc.pending("g1") != 0 {
		t.Fatalf("room on the hotel %v, owner %q, pending %d; want deleted, never g1's, reservation released",
			cc.onHotel("a", "sbx-1"), cc.ownerOf("a", "sbx-1"), cc.pending("g1"))
	}
	cc.b.mu.Lock()
	braked := !cc.b.pool.hotel("a").internetBrake.IsZero()
	cc.b.mu.Unlock()
	if braked {
		t.Fatalf("a client that went away braked the hotel's internet claims")
	}
}

// A broker that dies after the switch and before the won: the room has its
// create, its claim and its switch, no mapping, and is set aside after the
// restart, never adopted, deleted or billed (spec 2a 3.5).
func TestClaimInternetCrashAfterTheSwitchQuarantines(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, claimInternetOn)
	g := &wonGate{}
	g.fail.Store(true)
	cc.withJournalDisk(g.disk())
	cc.hotels["a"].set(func(f *fakePoolHotel) { f.deleteFail = true }) // the process died: nothing deletes the room
	cc.create(context.Background(), "key1", "K", internetClaimBody("a"))
	if n := cc.fronts["a"].seen("PUT /v1/sandboxes/sbx-1/network"); n != 1 {
		t.Fatalf("%d switches, want 1 before the won", n)
	}
	g.fail.Store(false)
	cc.restartUp()
	for i := 0; i < 3; i++ {
		cc.sync("a")
		cc.step("a")
	}
	cc.b.mu.Lock()
	pr := cc.b.pool.hotel("a").rooms["sbx-1"]
	st := poolRoomState("")
	if pr != nil {
		st = pr.state
	}
	cc.b.mu.Unlock()
	if st != poolQuarantined || cc.ownerOf("a", "sbx-1") == "g1" || !cc.onHotel("a", "sbx-1") {
		t.Fatalf("the room after the restart: %q, owner %q; want set aside, never adopted or deleted", st, cc.ownerOf("a", "sbx-1"))
	}
}

// Spock's condition 2 on r3: this build reaches production through a broker
// swap whose rehearsal loads it in -trial mode on a copy of the live state.
// After that load the pool keys and targets are what they were: GET
// ready-rooms before and after, node-22's target equal. The keys keep main's
// fields (template, image, resources); this build adds idle_mib and
// claim_internet, which load as 35 and false for a key that names neither.
func TestReadyRoomsKeysAndTargetsSurviveATrialLoadWithNewKeyFields(t *testing.T) {
	pc := newPoolChain(t, []string{"a"}, nil)
	pc.up("a")
	pc.target(2)
	path := filepath.Join(pc.stateDir, readyRoomsFile)
	file, err := os.ReadFile(path)
	if err != nil || string(file) != readyRoomsFileOfMain {
		t.Fatalf("targets file %q (%v), want main's bytes", file, err)
	}
	mainFields := func(view map[string]any) string {
		var keys []map[string]any
		for _, k := range view["keys"].([]any) {
			km := k.(map[string]any)
			keys = append(keys, map[string]any{"template": km["template"], "image": km["image"], "resources": km["resources"]})
		}
		raw, _ := json.Marshal(map[string]any{"guest": view["guest"], "keys": keys, "settings": view["settings"]})
		return string(raw)
	}
	_, before := pc.operator("GET", "/v1/broker/ready-rooms", nil)
	setTrial(t)
	pc.start()
	st, after := pc.operator("GET", "/v1/broker/ready-rooms", nil)
	if st != 200 {
		t.Fatalf("GET ready-rooms in trial mode: %d %v", st, after)
	}
	if b, a := mainFields(before), mainFields(after); b != a {
		t.Fatalf("pool keys and targets before the trial load %s, after %s", b, a)
	}
	if per := after["settings"].(map[string]any)["per_hotel"].(map[string]any); per["node-22"] != float64(2) {
		t.Fatalf("node-22 target after the trial load %v, want 2", per["node-22"])
	}
	k := after["keys"].([]any)[0].(map[string]any)
	if k["template"] != "node-22" || k["idle_mib"] != float64(poolIdleRoomMiB) || k["claim_internet"] != false {
		t.Fatalf("node-22 key after the trial load %v, want idle_mib 35 and claim_internet false", k)
	}
	if again, _ := os.ReadFile(path); string(again) != readyRoomsFileOfMain {
		t.Fatalf("the trial load changed the targets file: %q", again)
	}
}

// Spock's condition 4 on r3: node-22's claim_internet stays false in every
// default and example config until Fred answers "all or desktop". A key that
// names no claim_internet loads false (TestReadyRoomsKeyEntrySpec2a); no
// example or doc in the repository sets it true; the switch-on doc's
// ready_rooms block loads with node-22 not claiming internet.
func TestNode22ClaimInternetStaysOffInEveryExample(t *testing.T) {
	on := regexp.MustCompile(`"claim_internet"\s*:\s*true`)
	var files []string
	for _, glob := range []string{"../docs/*.md", "../docs/*/*.md", "*.md", "*.json", "../examples/*/*.json", "../scripts/*"} {
		m, err := filepath.Glob(glob)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) < 10 {
		t.Fatalf("only %d files scanned: the globs no longer match the repository", len(files))
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue // a directory
		}
		if on.Match(raw) {
			t.Fatalf("%s sets claim_internet true: it stays false until Fred answers", f)
		}
	}
	doc, err := os.ReadFile("../docs/READY_ROOMS_SWITCH_ON.md")
	if err != nil {
		t.Fatal(err)
	}
	blocks := 0
	for _, line := range strings.Split(string(doc), "\n") {
		if !strings.HasPrefix(line, `"ready_rooms": {`) {
			continue
		}
		var c struct {
			ReadyRooms readyRoomsConfig `json:"ready_rooms"`
		}
		if err := json.Unmarshal([]byte("{"+line+"}"), &c); err != nil {
			t.Fatalf("the doc's ready_rooms block %q: %v", line, err)
		}
		b, err := loadPoolKeys(t, c.ReadyRooms.Keys...)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range b.pool.keys {
			if k.claimInternet {
				t.Fatalf("the doc's ready_rooms block gives %s claim_internet", k.name)
			}
		}
		blocks++
	}
	if blocks == 0 {
		t.Fatal("no ready_rooms block found in docs/READY_ROOMS_SWITCH_ON.md")
	}
}

// deskKey is the start key t-desk as loadReadyRooms builds it.
func deskKey(t *testing.T) poolKey {
	t.Helper()
	b, err := loadPoolKeys(t, readyRoomKeyEntry{Template: "t-desk"})
	if err != nil {
		t.Fatal(err)
	}
	return *b.pool.key("t-desk")
}

// Spock on the rebase (PR-945 B1): a start key's body hash covers its start,
// because the key's start is set before the hash. Set after it, every room of
// the key would prove stale (its receipt 1 hashes the body sent, start
// included) and be deleted.
func TestPoolStartKeyBodyHashCoversStart(t *testing.T) {
	withStartTemplate(t, "")
	k := deskKey(t)
	body := poolCreateBody(k)
	if !strings.Contains(string(body), `"start":"image"`) {
		t.Fatalf("t-desk pool body %s has no start", body)
	}
	if k.bodySHA != poolBodySHA(k) {
		t.Fatalf("t-desk bodySHA %s is not the hash of the body sent (%s)", k.bodySHA, poolBodySHA(k))
	}
	bare := k
	bare.start = ""
	if k.bodySHA == poolBodySHA(bare) {
		t.Fatalf("t-desk bodySHA is the hash of the body without start: start was set after the hash")
	}
}

// Spock on the rebase (PR-945 B1): after a restart, a start key's room whose
// receipt 1 hashes the start key's body and names a start command recovers
// ready under the key. A room of the same image and size whose body had no
// start, and one whose receipt 1 names no start command, do not prove it:
// both are stale and deleted.
func TestPoolStartKeyRoomRecoversAndANoStartBodyDoesNot(t *testing.T) {
	withStartTemplate(t, "")
	k := deskKey(t)
	bare := k
	bare.start = ""
	pc := newPoolChain(t, []string{"a"}, func(c *config) {
		c.ReadyRooms.Keys = []readyRoomKeyEntry{{Template: "t-desk"}}
	})
	f := pc.hotels["a"]
	f.set(func(f *fakePoolHotel) { f.poolStart = true })
	f.addRoomBody("r-start", poolCreateBody(k), "pool")
	f.addRoomBody("r-nostart-body", poolCreateBody(bare), "pool")
	f.set(func(f *fakePoolHotel) { f.noStartCommand = true })
	f.addRoomBody("r-no-command", poolCreateBody(k), "pool")
	f.set(func(f *fakePoolHotel) { f.noStartCommand = false })
	pc.start() // the restart
	pc.up("a")
	if st, doc := pc.operator("PUT", "/v1/broker/ready-rooms", map[string]any{"per_hotel": map[string]int{"t-desk": 3},
		"refill_per_second": 4, "refill_during_claims": 1, "reserve_share": 0.25}); st != 200 {
		t.Fatalf("PUT: %d %v", st, doc)
	}
	pc.steps("a", 3)
	pc.b.mu.Lock()
	ph := pc.b.pool.hotel("a")
	got := map[string]string{}
	for _, id := range []string{"r-start", "r-nostart-body", "r-no-command"} {
		if pr := ph.rooms[id]; pr != nil {
			got[id] = string(pr.state) + "/" + pr.key
		}
	}
	pc.b.mu.Unlock()
	if got["r-start"] != string(poolReady)+"/t-desk" {
		t.Fatalf("r-start %q, want ready under t-desk\n%s", got["r-start"], pc.debug("a"))
	}
	deleted := map[string]bool{}
	for _, d := range f.roomDeletes() {
		deleted[strings.TrimPrefix(d.path, "/v1/sandboxes/")] = true
	}
	for _, id := range []string{"r-nostart-body", "r-no-command"} {
		if s := got[id]; s == string(poolReady)+"/t-desk" || (!deleted[id] && !strings.HasPrefix(s, string(poolStale))) {
			t.Fatalf("%s %q, deleted %v: want stale and deleted, never ready\n%s", id, s, deleted[id], pc.debug("a"))
		}
	}
}
