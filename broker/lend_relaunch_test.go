package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Reclaim of a hotel relaunched while lent (#952): lent_report_id follows
// the launch pool rooms ran in, so a reclaim on that launch is refused and
// only a launch with no room start after it passes.

// gateHotel puts id behind the SEV-SNP admission gate, as every production
// sealed hotel is, and admits it on the launch it serves now.
func gateHotel(t *testing.T, tc *testChain, id string) {
	t.Helper()
	h := tc.b.hotelByID(id)
	h.cfgMu.Lock()
	h.cfg.SealedAdmission = sealedAdmissionGate
	h.cfgMu.Unlock()
	admitNow(t, tc, id)
}

// relaunchHotel destroys and relaunches id's sealed machine the way the sync
// loop sees it: no health or room answer past okWindow (down), then the
// hotel answers again with a new REPORT_ID and no rooms.
func relaunchHotel(t *testing.T, tc *testChain, id string, fill byte) {
	t.Helper()
	f := tc.hotels[id]
	f.mu.Lock()
	f.healthFail, f.listFail = true, true
	f.mu.Unlock()
	setHotel(tc, id, func(h *hotel) {
		old := time.Now().Add(-okWindow - time.Second)
		h.lastOK = old
		h.lastAnswer.Store(old.UnixNano())
	})
	syncNow(tc, id)
	setHotel(tc, id, func(h *hotel) {
		if h.ok {
			t.Fatalf("hotel %s still up after the relaunch began", id)
		}
	})
	setLaunch(t, tc, id, fill)
	f.mu.Lock()
	f.healthFail, f.listFail, f.rooms = false, false, nil // a new launch has no rooms
	f.mu.Unlock()
	listSync(tc, id)
	setHotel(tc, id, func(h *hotel) {
		if !h.ok {
			t.Fatalf("hotel %s not up after the relaunch", id)
		}
	})
}

func lentBaseline(tc *testChain, id string) string {
	return tc.b.hotelByID(id).lentReportID()
}

// onDisk reads the lend state file of id: hotels.json for a joined hotel,
// hotel-lends.json for one from the config file.
func onDisk(t *testing.T, tc *testChain, id string) string {
	t.Helper()
	name := lendsFile
	if tc.b.hotelByID(id).runtime {
		name = runtimeHotelsFile
	}
	raw, err := os.ReadFile(filepath.Join(tc.b.cfg.StateDir, name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(raw)
}

func reclaimHotel(t *testing.T, tc *testChain, id string) (int, map[string]any) {
	t.Helper()
	return tc.call(t, "operator-key", "PATCH", "/v1/broker/hotels/"+id, map[string]any{"reserved_for": "g2", "drain": false})
}

func drainHotel(t *testing.T, tc *testChain, id string) {
	t.Helper()
	if status, doc := tc.call(t, "operator-key", "PATCH", "/v1/broker/hotels/"+id, map[string]any{"drain": true}); status != 200 {
		t.Fatalf("drain %s: %d %v", id, status, doc)
	}
}

func deleteRoom(t *testing.T, tc *testChain, hotelID, room string) {
	t.Helper()
	if status, _ := tc.call(t, "key1", "DELETE", "/v1/sandboxes/"+room, nil); status != 204 {
		t.Fatalf("delete %s: %d", room, status)
	}
	dropRoom(tc, hotelID, room)
}

// The failure sequence of #952 on a gated hotel: lent at L1, relaunched to
// L2 while lent, a pool room in L2, drained. Before the fix the reclaim
// passed on L2 (L2 is not L1). Now it is refused; a relaunch to L3 with no
// room start lets it pass.
func TestReclaimAfterARelaunchWhileLentNeedsANewerLaunch(t *testing.T) {
	tc := lendChain(t) // nc serves launch 0x11
	gateHotel(t, tc, "nc")
	lend(t, tc, "nc")
	if b := lentBaseline(tc, "nc"); b != launchID(0x11) {
		t.Fatalf("baseline after lend: %s", b)
	}

	relaunchHotel(t, tc, "nc", 0x22)
	if b := lentBaseline(tc, "nc"); b != launchID(0x11) {
		t.Fatalf("a relaunch with no room moved the baseline to %s", b)
	}
	setHotel(tc, "a", func(h *hotel) { h.slots = 0 })
	hotelID, _, room := createdOn(t, tc, map[string]any{"image": "alpine:3.20", "sealed": true})
	if hotelID != "nc" {
		t.Fatalf("pool room on %s, want nc", hotelID)
	}
	if b := lentBaseline(tc, "nc"); b != launchID(0x22) {
		t.Fatalf("baseline after a pool room in launch 0x22: %s", b)
	}
	if raw := onDisk(t, tc, "nc"); !strings.Contains(raw, launchID(0x22)) {
		t.Fatalf("the new baseline is not on disk before the room ran: %s", raw)
	}

	drainHotel(t, tc, "nc")
	deleteRoom(t, tc, "nc", room)
	if status, doc := reclaimHotel(t, tc, "nc"); status != 409 || errCode(doc) != "reseal_required" {
		t.Fatalf("reclaim on the launch pool rooms ran in: %d %v", status, doc)
	}
	if h := tc.b.hotelByID("nc"); h.lentFrom() != "g2" || h.reservedFor() != "" {
		t.Fatalf("refused reclaim changed the hotel: %+v", h.cfg)
	}

	relaunchHotel(t, tc, "nc", 0x33) // drained: no room starts in 0x33
	if b := lentBaseline(tc, "nc"); b != launchID(0x22) {
		t.Fatalf("the reclaim's own relaunch moved the baseline to %s", b)
	}
	if status, doc := reclaimHotel(t, tc, "nc"); status != 200 || doc["reserved_for"] != "g2" || doc["lent_from"] != nil {
		t.Fatalf("reclaim after a launch with no rooms: %d %v", status, doc)
	}
}

// A launch change the sync loop never saw as a down (a relaunch inside one
// stalled sync step): the attestation that finds it records it when rooms
// started since the last pass, because they may run in it.
func TestUnseenRelaunchWithRoomsMovesTheBaseline(t *testing.T) {
	tc := lendChain(t)
	gateHotel(t, tc, "nc")
	lend(t, tc, "nc")
	setHotel(tc, "a", func(h *hotel) { h.slots = 0 })
	_, _, room := createdOn(t, tc, map[string]any{"image": "alpine:3.20", "sealed": true})
	if b := lentBaseline(tc, "nc"); b != launchID(0x11) {
		t.Fatalf("baseline after a room in the lend launch: %s", b)
	}
	setLaunch(t, tc, "nc", 0x22) // no down seen
	admitNow(t, tc, "nc")
	syncNow(tc, "nc") // writes what the attestation moved
	if b := lentBaseline(tc, "nc"); b != launchID(0x22) {
		t.Fatalf("baseline after an unseen relaunch with rooms: %s", b)
	}
	if raw := onDisk(t, tc, "nc"); !strings.Contains(raw, launchID(0x22)) {
		t.Fatalf("not on disk: %s", raw)
	}
	drainHotel(t, tc, "nc")
	deleteRoom(t, tc, "nc", room)
	if status, doc := reclaimHotel(t, tc, "nc"); status != 409 || errCode(doc) != "reseal_required" {
		t.Fatalf("reclaim on the unseen launch: %d %v", status, doc)
	}
	// Another change with no room start since the last pass: no move.
	setLaunch(t, tc, "nc", 0x33)
	admitNow(t, tc, "nc")
	if b := lentBaseline(tc, "nc"); b != launchID(0x22) {
		t.Fatalf("a launch with no room start moved the baseline to %s", b)
	}
	if status, doc := reclaimHotel(t, tc, "nc"); status != 200 {
		t.Fatalf("reclaim after a launch with no rooms: %d %v", status, doc)
	}
}

// The same flow on a gated config hotel across a broker restart: the
// baseline the pool room moved is in hotel-lends.json, so the restarted
// broker still refuses the reclaim on that launch.
func TestRelaunchBaselineSurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	tc := configReserved(t, dir)
	editConfig(t, tc, func(c *config) { c.Hotels[0].SealedAdmission = sealedAdmissionGate })
	setLaunch(t, tc, "a", 0x11)
	admitNow(t, tc, "a")
	listSync(tc, "a")
	lend(t, tc, "a")
	relaunchHotel(t, tc, "a", 0x22)
	room := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}})
	if raw := onDisk(t, tc, "a"); !strings.Contains(raw, launchID(0x22)) {
		t.Fatalf("%s before the restart: %s", lendsFile, raw)
	}

	tc.start(t) // restart: the room is still on the hotel
	if b := lentBaseline(tc, "a"); b != launchID(0x22) {
		t.Fatalf("baseline after restart: %s", b)
	}
	listSync(tc, "a") // adopts the room and attests launch 0x22
	if b := lentBaseline(tc, "a"); b != launchID(0x22) {
		t.Fatalf("baseline after the first sync: %s", b)
	}
	drainHotel(t, tc, "a")
	deleteRoom(t, tc, "a", room)
	if status, doc := reclaimHotel(t, tc, "a"); status != 409 || errCode(doc) != "reseal_required" {
		t.Fatalf("reclaim after restart on the room's launch: %d %v", status, doc)
	}
	relaunchHotel(t, tc, "a", 0x33)
	if status, doc := reclaimHotel(t, tc, "a"); status != 200 || doc["reserved_for"] != "g2" {
		t.Fatalf("reclaim after a launch with no rooms: %d %v", status, doc)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, lendsFile)); strings.Contains(string(raw), `"a"`) {
		t.Fatalf("%s keeps a reclaimed hotel: %s", lendsFile, raw)
	}
}

// Fail closed: a room that starts while the broker does not know the running
// launch (here a hotel without the admission gate, after a down) makes the
// baseline "unknown", on disk before the room runs. Reclaim waits until an
// attestation records the running launch, then needs a newer one. A restart
// in between keeps "unknown".
func TestRoomInAnUnknownLaunchFailsClosed(t *testing.T) {
	dir := t.TempDir()
	tc := configReserved(t, dir) // "a" has the admission escape: no attestation pass
	listSync(tc, "a")
	setLaunch(t, tc, "a", 0x11)
	lend(t, tc, "a")
	relaunchHotel(t, tc, "a", 0x22)
	room := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}})
	if b := lentBaseline(tc, "a"); b != lentReportUnknown {
		t.Fatalf("baseline after a room in an unknown launch: %s", b)
	}
	if raw := onDisk(t, tc, "a"); !strings.Contains(raw, `"`+lentReportUnknown+`"`) {
		t.Fatalf("%s: %s", lendsFile, raw)
	}

	tc.start(t) // restart before any attestation
	if status, doc := reclaimHotel(t, tc, "a"); status != 409 || errCode(doc) != "reseal_required" {
		t.Fatalf("reclaim with an unknown baseline: %d %v", status, doc)
	}
	listSync(tc, "a") // the fill step fetches the running launch
	if b := lentBaseline(tc, "a"); b != launchID(0x22) {
		t.Fatalf("baseline after the fill: %s", b)
	}
	if raw := onDisk(t, tc, "a"); !strings.Contains(raw, launchID(0x22)) {
		t.Fatalf("%s after the fill: %s", lendsFile, raw)
	}
	drainHotel(t, tc, "a")
	deleteRoom(t, tc, "a", room)
	if status, doc := reclaimHotel(t, tc, "a"); status != 409 || errCode(doc) != "reseal_required" {
		t.Fatalf("reclaim on the room's launch: %d %v", status, doc)
	}
	relaunchHotel(t, tc, "a", 0x33)
	if status, doc := reclaimHotel(t, tc, "a"); status != 200 {
		t.Fatalf("reclaim after a launch with no rooms: %d %v", status, doc)
	}
}

// The unseen relaunch with no attestation pass between the room and the
// reclaim: a room starts in L1, the hotel is relaunched to L2 with no down
// seen, and the operator drains and reclaims at once. The reclaim's own
// attestation fetch applies the rule (a room started after L1 was last
// seen), so the baseline moves to L2, on disk, and the reclaim is refused.
func TestUnseenRelaunchThenImmediateReclaimIsRefused(t *testing.T) {
	tc := lendChain(t) // nc serves launch 0x11
	gateHotel(t, tc, "nc")
	lend(t, tc, "nc")
	setHotel(tc, "a", func(h *hotel) { h.slots = 0 })
	_, _, room := createdOn(t, tc, map[string]any{"image": "alpine:3.20", "sealed": true})
	if b := lentBaseline(tc, "nc"); b != launchID(0x11) {
		t.Fatalf("baseline after a room in the lend launch: %s", b)
	}
	setLaunch(t, tc, "nc", 0x22) // no down seen, and no attestation pass from here to the reclaim
	drainHotel(t, tc, "nc")
	deleteRoom(t, tc, "nc", room)
	if status, doc := reclaimHotel(t, tc, "nc"); status != 409 || errCode(doc) != "reseal_required" {
		t.Fatalf("reclaim on the unseen launch the room may have run in: %d %v", status, doc)
	}
	if b := lentBaseline(tc, "nc"); b != launchID(0x22) {
		t.Fatalf("baseline after the refused reclaim: %s", b)
	}
	if raw := onDisk(t, tc, "nc"); !strings.Contains(raw, launchID(0x22)) {
		t.Fatalf("the moved baseline is not on disk: %s", raw)
	}
	if h := tc.b.hotelByID("nc"); h.lentFrom() != "g2" || h.reservedFor() != "" {
		t.Fatalf("refused reclaim changed the hotel: %+v", h.cfg)
	}
	// A relaunch with no room start since: the reclaim passes.
	setLaunch(t, tc, "nc", 0x33)
	if status, doc := reclaimHotel(t, tc, "nc"); status != 200 || doc["reserved_for"] != "g2" || doc["lent_from"] != nil {
		t.Fatalf("reclaim after a launch with no rooms: %d %v", status, doc)
	}
}

// A create in flight on the lent hotel (sent, not answered) blocks the
// reclaim: it counts in h.used() from the queue to the answer.
func TestReclaimRefusesWhileACreateIsInFlight(t *testing.T) {
	tc := lendChain(t)
	gateHotel(t, tc, "nc")
	lend(t, tc, "nc")
	setHotel(tc, "a", func(h *hotel) { h.slots = 0 })
	f := tc.hotels["nc"]
	f.mu.Lock()
	f.createDelay = 2 * time.Second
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
	if status, doc := reclaimHotel(t, tc, "nc"); status != 409 || errCode(doc) != "rooms_active" {
		t.Fatalf("reclaim with a create in flight: %d %v", status, doc)
	}
	if status := <-done; status != 202 {
		t.Fatalf("the create in flight: %d", status)
	}
	if h.lentFrom() != "g2" {
		t.Fatalf("the refused reclaim changed the hotel: %+v", h.cfg)
	}
}

// The rule's edges, on observeLaunchLocked directly. A late answer naming
// a launch already replaced, or a new launch its fetch saw before the
// sighting on record, never moves the baseline back and never retires the
// running launch. A broker that has seen no launch since it started counts
// only the rooms started since then (lent_rooms_pending covers the rest):
// a restart between a drain relaunch and the reclaim costs no extra
// relaunch.
func TestLaunchSightingEdges(t *testing.T) {
	tc := lendChain(t)
	gateHotel(t, tc, "nc")
	lend(t, tc, "nc")
	h := tc.b.hotelByID("nc")
	see := func(fill byte, at time.Time) bool {
		tc.b.mu.Lock()
		defer tc.b.mu.Unlock()
		return tc.b.observeLaunchLocked(h, launchID(fill), at, h.downs)
	}
	running := func() string {
		tc.b.mu.Lock()
		defer tc.b.mu.Unlock()
		return h.launchObs.id
	}
	t0 := time.Now()
	tc.b.mu.Lock()
	h.lentPlacedAt = t0 // a room started
	tc.b.mu.Unlock()
	see(0x22, t0.Add(time.Second)) // a launch change after the room: it moves
	if b := lentBaseline(tc, "nc"); b != launchID(0x22) {
		t.Fatalf("baseline after a new launch with a room since: %s", b)
	}
	if see(0x11, t0.Add(2*time.Second)) || lentBaseline(tc, "nc") != launchID(0x22) || running() != launchID(0x22) {
		t.Fatalf("a late sighting of a replaced launch counted: baseline %s, running %s", lentBaseline(tc, "nc"), running())
	}
	see(0x33, t0.Add(4*time.Second)) // no room since 0x22 was seen: no move
	if b := lentBaseline(tc, "nc"); b != launchID(0x22) {
		t.Fatalf("a launch with no room start since moved the baseline to %s", b)
	}
	if see(0x55, t0.Add(3*time.Second)) || running() != launchID(0x33) || lentBaseline(tc, "nc") != launchID(0x22) {
		t.Fatalf("a late sighting from an older fetch counted: baseline %s, running %s", lentBaseline(tc, "nc"), running())
	}
	if !see(0x33, t0.Add(5*time.Second)) {
		t.Fatal("the running launch was retired by a late sighting")
	}

	tc.b.mu.Lock()
	h.launchObs, h.lentPlacedAt = launchObs{}, time.Time{} // as after a restart, no rooms pending
	tc.b.mu.Unlock()
	see(0x44, time.Now())
	if b := lentBaseline(tc, "nc"); b != launchID(0x22) {
		t.Fatalf("first sighting after a start, no room since: baseline %s", b)
	}
	tc.b.mu.Lock()
	h.launchObs, h.lentPlacedAt = launchObs{}, time.Now() // a restart, then a room
	tc.b.mu.Unlock()
	see(0x66, time.Now().Add(time.Second))
	if b := lentBaseline(tc, "nc"); b != launchID(0x66) {
		t.Fatalf("first sighting after a start, a room since: baseline %s", b)
	}
}

// A create whose new reclaim baseline cannot be written starts no room on
// the lent hotel: not sent, 503 state_write_failed with Retry-After. The
// write stays due, and the sync loop makes it once it can. A directory where
// the write's temp file goes blocks it, as in
// TestLendThatCannotBeSavedChangesNothing (works as root too).
func TestUnsavedBaselineStartsNoRoom(t *testing.T) {
	tc := lendChain(t)
	gateHotel(t, tc, "nc")
	lend(t, tc, "nc")
	relaunchHotel(t, tc, "nc", 0x22) // no room: the baseline stays 0x11; a room now moves it
	h := tc.b.hotelByID("nc")
	name := lendsFile
	if h.runtime {
		name = runtimeHotelsFile
	}
	block := filepath.Join(tc.b.cfg.StateDir, name+".tmp")
	if err := os.Mkdir(block, 0o700); err != nil {
		t.Fatal(err)
	}
	before := creates(tc, "nc")
	req, _ := http.NewRequest("POST", tc.srv.URL+"/v1/sandboxes", strings.NewReader(`{"image":"alpine:3.20","sealed":true,"hotels":["nc"]}`))
	req.Header.Set("Authorization", "Bearer key1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	resp.Body.Close()
	if resp.StatusCode != 503 || errCode(doc) != "state_write_failed" || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("create with an unsaved baseline: %d %q %v", resp.StatusCode, resp.Header.Get("Retry-After"), doc)
	}
	if n := creates(tc, "nc"); n != before {
		t.Fatalf("the create was sent to the hotel: %d creates, want %d", n, before)
	}
	tc.b.mu.Lock()
	used := h.used()
	tc.b.mu.Unlock()
	if used != 0 || !h.lendSaveDue.Load() {
		t.Fatalf("after the refused create: used %d, save due %v", used, h.lendSaveDue.Load())
	}
	if raw := onDisk(t, tc, "nc"); strings.Contains(raw, launchID(0x22)) {
		t.Fatalf("written although the write was blocked: %s", raw)
	}

	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	syncNow(tc, "nc")
	if raw := onDisk(t, tc, "nc"); !strings.Contains(raw, launchID(0x22)) || h.lendSaveDue.Load() {
		t.Fatalf("the sync step did not write the due baseline: %s", raw)
	}
	if hotelID, _, _ := createdOn(t, tc, map[string]any{"image": "alpine:3.20", "sealed": true, "hotels": []string{"nc"}}); hotelID != "nc" {
		t.Fatalf("create after the write: on %s", hotelID)
	}
}

// A relaunch the broker never saw, a room in it, the room gone, and a broker
// restart before any attestation (Codex on e507ea0). lent_rooms_pending is
// on disk from the room start, so the first sighting after the restart
// moves the baseline to the new launch and the reclaim is refused. Without
// rooms, a sighting clears the bit.
func TestPendingRoomsSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	tc := configReserved(t, dir)
	editConfig(t, tc, func(c *config) { c.Hotels[0].SealedAdmission = sealedAdmissionGate })
	setLaunch(t, tc, "a", 0x11)
	admitNow(t, tc, "a")
	listSync(tc, "a")
	lend(t, tc, "a")
	if raw := onDisk(t, tc, "a"); strings.Contains(raw, "lent_rooms_pending") {
		t.Fatalf("pending before any room: %s", raw)
	}
	setLaunch(t, tc, "a", 0x22) // no down seen, no attestation
	room := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}})
	if raw := onDisk(t, tc, "a"); !strings.Contains(raw, `"lent_rooms_pending": true`) || !strings.Contains(raw, launchID(0x11)) {
		t.Fatalf("%s after the room start: %s", lendsFile, raw)
	}
	drainHotel(t, tc, "a")
	deleteRoom(t, tc, "a", room)

	tc.start(t) // restart before any attestation sees 0x22
	listSync(tc, "a")
	admitNow(t, tc, "a")
	if b := lentBaseline(tc, "a"); b != launchID(0x22) {
		t.Fatalf("baseline after the first sighting since the restart: %s", b)
	}
	if status, doc := reclaimHotel(t, tc, "a"); status != 409 || errCode(doc) != "reseal_required" {
		t.Fatalf("reclaim on the launch the room may have run in: %d %v", status, doc)
	}
	if raw := onDisk(t, tc, "a"); !strings.Contains(raw, launchID(0x22)) || strings.Contains(raw, "lent_rooms_pending") {
		t.Fatalf("%s after the refused reclaim: %s", lendsFile, raw)
	}
	relaunchHotel(t, tc, "a", 0x33)
	if status, doc := reclaimHotel(t, tc, "a"); status != 200 || doc["reserved_for"] != "g2" {
		t.Fatalf("reclaim after a launch with no rooms: %d %v", status, doc)
	}
}
