package main

import (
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
