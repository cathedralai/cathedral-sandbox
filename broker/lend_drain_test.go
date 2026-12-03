package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The reclaim of a lent hotel is anchored on the drain (lend.go, #952): the
// launch a fresh attestation shows right after the drain is applied is
// drain_launch_id, and the reclaim needs a drain set since, no rooms, no
// creates, and another launch.

func reclaimHotel(t *testing.T, tc *testChain, id string) (int, map[string]any) {
	t.Helper()
	return tc.call(t, "operator-key", "PATCH", "/v1/broker/hotels/"+id, map[string]any{"reserved_for": "g2", "drain": false})
}

func setDrain(t *testing.T, tc *testChain, id string, on bool) map[string]any {
	t.Helper()
	status, doc := tc.call(t, "operator-key", "PATCH", "/v1/broker/hotels/"+id, map[string]any{"drain": on})
	if status != 200 {
		t.Fatalf("drain %v on %s: %d %v", on, id, status, doc)
	}
	return doc
}

func deleteRoom(t *testing.T, tc *testChain, hotelID, room string) {
	t.Helper()
	if status, _ := tc.call(t, "key1", "DELETE", "/v1/sandboxes/"+room, nil); status != 204 {
		t.Fatalf("delete %s: %d", room, status)
	}
	dropRoom(tc, hotelID, room)
}

func poolRoomOnNC(t *testing.T, tc *testChain) string {
	t.Helper()
	setHotel(tc, "a", func(h *hotel) { h.slots = 0 })
	hotelID, _, room := createdOn(t, tc, map[string]any{"image": "alpine:3.20", "sealed": true})
	if hotelID != "nc" {
		t.Fatalf("pool room on %s, want nc", hotelID)
	}
	return room
}

func wantReclaim(t *testing.T, tc *testChain, id string, status int, code string) {
	t.Helper()
	got, doc := reclaimHotel(t, tc, id)
	if got != status || (code != "" && errCode(doc) != code) {
		t.Fatalf("reclaim: %d %v, want %d %s", got, doc, status, code)
	}
}

// A relaunch the broker never saw, rooms in it, a drain, the room gone, a
// second unseen relaunch and a broker restart: the reclaim passes. The
// anchor is on disk, the drain comes back from disk, and no fetch order or
// sighting history is needed. Config hotel "a" (state in hotel-lends.json).
func TestDrainAnchorSurvivesAnUnseenRelaunchAndARestart(t *testing.T) {
	dir := t.TempDir()
	tc := configReserved(t, dir)
	listSync(tc, "a")
	setLaunch(t, tc, "a", 0x11)
	lend(t, tc, "a")
	setLaunch(t, tc, "a", 0x22) // relaunched while lent, no down seen
	for _, id := range []string{"b", "c"} {
		setHotel(tc, id, func(h *hotel) { h.slots = 0 })
	}
	hotelID, _, room := createdOn(t, tc, map[string]any{"image": "alpine:3.20", "sealed": true})
	if hotelID != "a" { // a pool room in 0x22
		t.Fatalf("pool room on %s, want a", hotelID)
	}
	if doc := setDrain(t, tc, "a", true); doc["drain_launch_id"] != launchID(0x22) {
		t.Fatalf("drain doc: %v", doc)
	}
	deleteRoom(t, tc, "a", room)
	wantReclaim(t, tc, "a", 409, "reseal_required") // still 0x22: the pool room's machine

	setLaunch(t, tc, "a", 0x33) // a relaunch after the drain, unseen too
	tc.start(t)                 // broker restart
	if h := tc.b.hotelByID("a"); h.drainLaunchID() != launchID(0x22) || !h.cfgDrain() || h.lentFrom() != "g2" {
		t.Fatalf("anchor after the restart: %+v", h.cfg)
	}
	wantReclaim(t, tc, "a", 200, "")
	if h := tc.b.hotelByID("a"); h.lentFrom() != "" || h.drainLaunchID() != "" || h.reservedFor() != "g2" {
		t.Fatalf("after the reclaim: %+v", h.cfg)
	}
}

// No relaunch after the drain: the reclaim is refused, whatever came before.
func TestReclaimWithoutARelaunchAfterTheDrainIsRefused(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	setLaunch(t, tc, "nc", 0x22) // the launch pool rooms ran in; lent_report_id stays 0x11
	room := poolRoomOnNC(t, tc)
	setDrain(t, tc, "nc", true)
	deleteRoom(t, tc, "nc", room)
	// 0x22 is not the lend-time launch, so the old rule passed here.
	wantReclaim(t, tc, "nc", 409, "reseal_required")
	if h := tc.b.hotelByID("nc"); h.lentFrom() != "g2" || h.reservedFor() != "" {
		t.Fatalf("refused reclaim changed the hotel: %+v", h.cfg)
	}
}

// A reclaim with no drain, or a drain set before this check existed, is
// refused until the drain is set again.
func TestReclaimNeedsADrainWithAKnownLaunch(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	setLaunch(t, tc, "nc", 0x22)
	wantReclaim(t, tc, "nc", 409, "drain_required")
	setDrain(t, tc, "nc", true)
	h := tc.b.hotelByID("nc")
	h.cfgMu.Lock()
	h.cfg.DrainLaunchID = "" // the state of a hotel drained before this rule
	h.cfgMu.Unlock()
	setLaunch(t, tc, "nc", 0x33)
	wantReclaim(t, tc, "nc", 409, "drain_required")
	setDrain(t, tc, "nc", true) // sent again: the launch is recorded
	if h.drainLaunchID() != launchID(0x33) {
		t.Fatalf("anchor: %q", h.drainLaunchID())
	}
	setLaunch(t, tc, "nc", 0x44)
	wantReclaim(t, tc, "nc", 200, "")
}

// The drain applies when the attestation fetch fails; the anchor is unknown
// and the reclaim refuses until the drain is set again with a fetch that works.
func TestDrainWithAFailedAttestationRefusesTheReclaim(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	f := tc.hotels["nc"]
	f.mu.Lock()
	f.attestation = []byte("not an attestation")
	f.mu.Unlock()
	doc := setDrain(t, tc, "nc", true)
	if doc["drain"] != true || doc["drain_launch_id"] != drainLaunchUnknown {
		t.Fatalf("drain with a failed fetch: %v", doc)
	}
	setLaunch(t, tc, "nc", 0x22) // a new launch, but the anchor is unknown
	wantReclaim(t, tc, "nc", 409, "drain_required")
	if h := tc.b.hotelByID("nc"); !h.cfgDrain() || h.lentFrom() != "g2" {
		t.Fatalf("hotel: %+v", h.cfg)
	}
	setDrain(t, tc, "nc", true) // again, fetch works: anchored on 0x22
	wantReclaim(t, tc, "nc", 409, "reseal_required")
	setLaunch(t, tc, "nc", 0x33)
	wantReclaim(t, tc, "nc", 200, "")
}

// A create admitted before the drain and finishing after it: the reclaim
// refuses while it runs, and the drain it was set under has no anchor.
func TestCreateAdmittedBeforeTheDrainBlocksTheAnchorAndTheReclaim(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	for _, id := range []string{"a", "b", "c"} {
		setHotel(tc, id, func(h *hotel) { h.slots = 0 })
	}
	f := tc.hotels["nc"]
	f.mu.Lock()
	f.createDelay = 1500 * time.Millisecond
	f.mu.Unlock()
	done := make(chan int, 1)
	go func() {
		raw, _ := json.Marshal(map[string]any{"image": "alpine:3.20", "sealed": true})
		req, _ := http.NewRequest("POST", tc.srv.URL+"/v1/sandboxes", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer key1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	h := tc.b.hotelByID("nc")
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		tc.b.mu.Lock()
		n := h.creating
		tc.b.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the create never reached the hotel")
		}
	}
	if doc := setDrain(t, tc, "nc", true); doc["drain_launch_id"] != drainLaunchUnknown {
		t.Fatalf("drain with a create in flight: %v", doc)
	}
	setLaunch(t, tc, "nc", 0x22)
	wantReclaim(t, tc, "nc", 409, "rooms_active")
	if status := <-done; status != 202 {
		t.Fatalf("the create in flight: %d", status)
	}
	// The create ended and its room runs: still refused, and the drain
	// needs setting again once the room is gone.
	tc.b.mu.Lock()
	var room string
	for _, rm := range h.rooms {
		room = rm.id
	}
	tc.b.mu.Unlock()
	if room == "" {
		t.Fatal("the create left no room")
	}
	wantReclaim(t, tc, "nc", 409, "rooms_active")
	deleteRoom(t, tc, "nc", room)
	wantReclaim(t, tc, "nc", 409, "drain_required")
	setDrain(t, tc, "nc", true)
	if h.drainLaunchID() != launchID(0x22) {
		t.Fatalf("anchor: %q", h.drainLaunchID())
	}
	setLaunch(t, tc, "nc", 0x33)
	wantReclaim(t, tc, "nc", 200, "")
}

// A create queued for a slot when the drain comes does not start its room:
// it is placed again (createOne checks the drain at dispatch on a lent hotel).
func TestQueuedCreateDoesNotStartOnADrainedLentHotel(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	setHotel(tc, "a", func(h *hotel) { h.slots = 0 })
	h := tc.b.hotelByID("nc")
	tc.b.mu.Lock()
	h.cfgMu.Lock()
	h.cfg.Drain = true // drained between the pick and the dispatch
	h.cfgMu.Unlock()
	tc.b.mu.Unlock()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "sealed": true}); status == 202 && doc["hotel"] == "nc" {
		t.Fatalf("a create started a room on the drained lent hotel: %v", doc)
	}
	if n := creates(tc, "nc"); n != 0 {
		t.Fatalf("the hotel got %d creates", n)
	}
}

// Un-drain clears the anchor, and a new drain records a new one: the old
// launch, with rooms started in between, does not stand.
func TestUndrainThenRedrainResetsTheAnchor(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	if doc := setDrain(t, tc, "nc", true); doc["drain_launch_id"] != launchID(0x11) {
		t.Fatalf("first drain: %v", doc)
	}
	if doc := setDrain(t, tc, "nc", false); doc["drain_launch_id"] != nil {
		t.Fatalf("un-drain kept the anchor: %v", doc)
	}
	setLaunch(t, tc, "nc", 0x22)
	room := poolRoomOnNC(t, tc) // open again: a pool room in 0x22
	setDrain(t, tc, "nc", true)
	deleteRoom(t, tc, "nc", room)
	// With the first anchor (0x11) this passed: 0x22 is not 0x11.
	wantReclaim(t, tc, "nc", 409, "reseal_required")
	setLaunch(t, tc, "nc", 0x33)
	wantReclaim(t, tc, "nc", 200, "")
}

// A repeated drain=true on a drained hotel keeps its anchor.
func TestRepeatedDrainKeepsTheAnchor(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	setDrain(t, tc, "nc", true)
	setLaunch(t, tc, "nc", 0x22)
	if doc := setDrain(t, tc, "nc", true); doc["drain_launch_id"] != launchID(0x11) {
		t.Fatalf("repeated drain moved the anchor: %v", doc)
	}
	wantReclaim(t, tc, "nc", 200, "")
}

// Files written by the per-room tracking carry lent_rooms_pending: ignored.
// A config hotel whose drain was lost with hotel-drains.json drops its
// anchor at start.
func TestOldLendStateLoadsAndALostDrainDropsTheAnchor(t *testing.T) {
	dir := t.TempDir()
	tc := configReserved(t, dir)
	listSync(tc, "a")
	setLaunch(t, tc, "a", 0x11)
	lend(t, tc, "a")
	setDrain(t, tc, "a", true)
	path := filepath.Join(dir, lendsFile)
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `"drain_launch_id": "`+launchID(0x11)+`"`) {
		t.Fatalf("anchor not on disk: %s", raw)
	}
	old := strings.Replace(string(raw), `"lent_report_id"`, `"lent_rooms_pending": true, "lent_report_id"`, 1)
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	tc.start(t)
	if h := tc.b.hotelByID("a"); h.lentFrom() != "g2" || h.drainLaunchID() != launchID(0x11) {
		t.Fatalf("old lend state: %+v", h.cfg)
	}
	// The drain record is gone: the hotel is open, so the anchor is too.
	if err := os.Remove(filepath.Join(dir, drainsFile)); err != nil {
		t.Fatal(err)
	}
	tc.start(t)
	if h := tc.b.hotelByID("a"); h.cfgDrain() || h.drainLaunchID() != "" {
		t.Fatalf("anchor without a drain: drain %v id %q", h.cfgDrain(), h.drainLaunchID())
	}
	if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "drain_launch_id") {
		t.Fatalf("dropped anchor still on disk: %s", raw)
	}
}

// A call that can still start a room (a probe holds h.claims) is in flight
// when the drain is set: no anchor (Codex P1 on 430e35ee).
func TestDrainWithAClaimInFlightLeavesTheAnchorUnknown(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	h := tc.b.hotelByID("nc")
	tc.b.mu.Lock()
	h.claim()
	tc.b.mu.Unlock()
	if doc := setDrain(t, tc, "nc", true); doc["drain_launch_id"] != drainLaunchUnknown {
		t.Fatalf("drain with a claim in flight: %v", doc)
	}
	tc.b.mu.Lock()
	h.claims--
	tc.b.mu.Unlock()
	setDrain(t, tc, "nc", true)
	if h.drainLaunchID() != launchID(0x11) {
		t.Fatalf("anchor after the claim ended: %q", h.drainLaunchID())
	}
}

// A reload that un-drains a lent hotel clears its anchor first. When that
// cannot be written, the hotel stays drained and anchored: it must not
// reopen with the old anchor still on disk (Codex P1 on 468f3639).
func TestReloadUndrainKeepsTheHotelClosedWhenTheAnchorCannotBeCleared(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	c.Hotels[0].Drain = true
	rg := newReloadRig(t, c)
	h := rg.b.hotelByID("h1")
	rg.b.mu.Lock()
	h.cfgMu.Lock()
	h.cfg.LentFrom, h.cfg.LentReportID, h.cfg.DrainLaunchID = "g1", "r1", "d1"
	h.cfgMu.Unlock()
	err := rg.b.saveConfigLendsLocked()
	rg.b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	block := filepath.Join(c.StateDir, lendsFile+".tmp")
	if err := os.Mkdir(block, 0o700); err != nil {
		t.Fatal(err)
	}
	c.Hotels[0].Drain = false
	if code, doc := rg.reload(c, "operator-key"); code != 200 {
		t.Fatalf("reload: %d %v", code, doc)
	}
	if !h.cfgDrain() || h.drainLaunchID() != "d1" {
		t.Fatalf("hotel reopened or lost its anchor: drain %v id %q", h.cfgDrain(), h.drainLaunchID())
	}
	// The write works again: a PATCH un-drain clears the anchor and persists it.
	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	patchDrain(t, rg.b, "h1", false)
	raw, _ := os.ReadFile(filepath.Join(c.StateDir, lendsFile))
	if h.cfgDrain() || h.drainLaunchID() != "" || strings.Contains(string(raw), "d1") {
		t.Fatalf("after the PATCH: drain %v id %q file %s", h.cfgDrain(), h.drainLaunchID(), raw)
	}
}

// A create that got no answer may still start its room (a proxy keeps the
// POST). The reaper forgets it after an empty list on a hotel that is not
// pin_only, so the drain must not record an anchor while it can still start
// (Codex P1 on 468f3639).
func TestLostCreateKeepsTheDrainAnchorUnknown(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	setHotel(tc, "a", func(h *hotel) { h.slots = 0 })
	hn := tc.b.hotelByID("nc")
	upstream := hn.cfg.API
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		status, hdr, out := forwardTo(upstream, r, body)
		if r.Method == "POST" && r.URL.Path == "/v1/sandboxes" {
			hijackClose(w) // the hotel has the room; the answer never reaches the broker
			return
		}
		passThrough(w, status, hdr, out)
	}))
	t.Cleanup(proxy.Close)
	hn.cfg.API = proxy.URL
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"nc"}}); status != 502 {
		t.Fatalf("the create was meant to lose its answer: %d %v", status, doc)
	}
	h := tc.b.hotelByID("nc")
	tc.b.mu.Lock()
	n := h.creating + h.queued
	tc.b.mu.Unlock()
	if n != 0 {
		t.Fatalf("create still counted: %d", n)
	}
	if doc := setDrain(t, tc, "nc", true); doc["drain_launch_id"] != drainLaunchUnknown {
		t.Fatalf("drain right after a lost create: %v", doc)
	}
}

// A probe create whose POST a proxy holds: handleProbe releases its claim,
// and the room may still start. The transport records it, so the anchor
// stays unknown (Codex P1 on 8cb52941).
func TestProbeCreateWithNoAnswerKeepsTheDrainAnchorUnknown(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	hn := tc.b.hotelByID("nc")
	hold := make(chan struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/v1/sandboxes" {
			select { // the proxy keeps the POST after the broker gave up
			case <-hold:
			case <-r.Context().Done():
			}
			hijackClose(w)
			return
		}
		body, _ := io.ReadAll(r.Body)
		status, hdr, out := forwardTo(hn.cfg.API, r, body)
		passThrough(w, status, hdr, out)
	}))
	t.Cleanup(func() { close(hold); proxy.Close() })
	upstream := hn.cfg.API
	hn.cfg.API = proxy.URL
	_ = upstream
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	g := tc.b.guestFromKey(keyedRequest("key1"))
	if _, err := tc.b.probeCreate(ctx, hn, g, "alpine:3.20"); err == nil {
		t.Fatal("the probe create was meant to get no answer")
	}
	if doc := setDrain(t, tc, "nc", true); doc["drain_launch_id"] != drainLaunchUnknown {
		t.Fatalf("drain right after a probe create with no answer: %v", doc)
	}
}

// Startup: a stale anchor that cannot be cleared on disk keeps the hotel
// drained (Codex P1 on 8cb52941), and an anchor with no saved drain behind
// it is dropped.
func TestStartupKeepsTheHotelDrainedWhenTheStaleAnchorCannotBeCleared(t *testing.T) {
	dir := t.TempDir()
	tc := configReserved(t, dir)
	listSync(tc, "a")
	setLaunch(t, tc, "a", 0x11)
	lend(t, tc, "a")
	setDrain(t, tc, "a", true)                                        // anchor on disk, drain record saved
	if err := os.Remove(filepath.Join(dir, drainsFile)); err != nil { // the saved drain is lost
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, lendsFile+".tmp"), 0o700); err != nil { // the rewrite fails
		t.Fatal(err)
	}
	tc.start(t)
	h := tc.b.hotelByID("a")
	if !h.cfgDrain() || h.drainLaunchID() != "" || h.lentFrom() != "g2" {
		t.Fatalf("hotel after the restart: drain %v id %q lent %q", h.cfgDrain(), h.drainLaunchID(), h.lentFrom())
	}
	if status, doc := ownerOnA(tc, t); status == 202 {
		t.Fatalf("a create started on the hotel: %v", doc)
	}
}

// A broker restart loses the in-memory mark of a create whose answer never
// came, and a proxy may still hold that POST: a drain inside one create
// deadline after the start records no anchor (Codex P1 on d2ad82f2).
func TestDrainRightAfterAStartIsUnknown(t *testing.T) {
	dir := t.TempDir()
	tc := configReserved(t, dir)
	listSync(tc, "a")
	setLaunch(t, tc, "a", 0x11)
	lend(t, tc, "a")
	old := restartCreateWindow
	restartCreateWindow = func() time.Duration { return 400 * time.Millisecond }
	t.Cleanup(func() { restartCreateWindow = old })
	tc.start(t)
	if doc := setDrain(t, tc, "a", true); doc["drain_launch_id"] != drainLaunchUnknown {
		t.Fatalf("drain right after the start: %v", doc)
	}
	time.Sleep(450 * time.Millisecond)
	if doc := setDrain(t, tc, "a", true); doc["drain_launch_id"] != launchID(0x11) {
		t.Fatalf("drain after the window: %v", doc)
	}
}

// A config hotel whose file already says drain:true: the PATCH that records
// an anchor keeps its drain record, so a restart keeps the anchor (Codex P2
// on d2ad82f2).
func TestAnchorOnAFileDrainedHotelSurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	tc := configReserved(t, dir)
	editConfig(t, tc, func(c *config) { c.Hotels[0].Drain = true })
	listSync(tc, "a")
	setLaunch(t, tc, "a", 0x11)
	lend(t, tc, "a")
	if doc := setDrain(t, tc, "a", true); doc["drain_launch_id"] != launchID(0x11) {
		t.Fatalf("drain: %v", doc)
	}
	tc.start(t)
	if h := tc.b.hotelByID("a"); h.drainLaunchID() != launchID(0x11) || !h.cfgDrain() {
		t.Fatalf("after the restart: drain %v id %q", h.cfgDrain(), h.drainLaunchID())
	}
}

// A 2xx create answer with no room id is no confirmation: the room may have
// started. The drain inside the window gives no anchor (Codex P1 on e572e423).
func TestCreateAnswerWithNoRoomIDKeepsTheDrainAnchorUnknown(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	hn := tc.b.hotelByID("nc")
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/v1/sandboxes" {
			writeJSON(w, 202, map[string]any{}) // accepted, no room id
			return
		}
		body, _ := io.ReadAll(r.Body)
		status, hdr, out := forwardTo(hn.cfg.API, r, body)
		passThrough(w, status, hdr, out)
	}))
	t.Cleanup(proxy.Close)
	hn.cfg.API = proxy.URL
	g := tc.b.guestFromKey(keyedRequest("key1"))
	if _, err := tc.b.probeCreate(context.Background(), hn, g, "alpine:3.20"); err == nil {
		t.Fatal("a 202 with no room id was taken for a room")
	}
	if doc := setDrain(t, tc, "nc", true); doc["drain_launch_id"] != drainLaunchUnknown {
		t.Fatalf("drain after a 202 with no room id: %v", doc)
	}
}

// A create refused before it was sent (every data connection busy) never
// reached the hotel: it opens no uncertainty window, and an idle lent hotel
// anchors its drain at once (Codex P2 on 137fcb2f).
func TestCreateRefusedBeforeTheSendLeavesTheDrainAnchorKnown(t *testing.T) {
	tc := lendChain(t)
	lend(t, tc, "nc")
	hn := tc.b.hotelByID("nc")
	hn.conns.wait = 20 * time.Millisecond
	for i := 0; i < cap(hn.conns.slots); i++ {
		hn.conns.slots <- struct{}{}
	}
	g := tc.b.guestFromKey(keyedRequest("key1"))
	if _, err := tc.b.probeCreate(context.Background(), hn, g, "alpine:3.20"); err == nil {
		t.Fatal("the create was meant to be refused")
	}
	if n := hn.conns.refused.Load(); n == 0 {
		t.Fatal("no errHotelBusy refusal happened")
	}
	for len(hn.conns.slots) > 0 {
		<-hn.conns.slots
	}
	if doc := setDrain(t, tc, "nc", true); doc["drain_launch_id"] != launchID(0x11) {
		t.Fatalf("drain after a create refused before the send: %v", doc)
	}
}
