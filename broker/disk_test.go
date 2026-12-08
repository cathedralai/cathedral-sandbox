package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Disk budget of a hotel (disk.go, AB#831).

func intp(n int) *int { return &n }

// setDiskBudget sets h's budget and marks its room list as read, as the
// sync loop does on its first good list (the chain runs no sync loop).
func setDiskBudget(tc *testChain, id string, gib *int) {
	setHotel(tc, id, func(h *hotel) { h.cfg.DiskExtraGiB, h.roomsUnchecked = gib, false })
}

func diskBody(diskGiB int, more map[string]any) map[string]any {
	body := map[string]any{"image": "alpine:3.20", "resources": map[string]any{"vcpu": 1, "memory_gib": 4, "disk_gib": diskGiB}}
	for k, v := range more {
		body[k] = v
	}
	return body
}

func diskUsed(tc *testChain, id string) (used, pending int) {
	setHotel(tc, id, func(h *hotel) { used, pending = h.diskExtraUsed(), h.diskPending })
	return
}

// diskCall is tc.call with the response headers, and an optional User-Agent
// that sends the call to the compat API.
func diskCall(t *testing.T, tc *testChain, key, method, path string, body any, ua string) (int, http.Header, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, tc.srv.URL+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	return resp.StatusCode, resp.Header, doc
}

// wantDiskRefused creates body natively and wants 429 disk_sold_out.
func wantDiskRefused(t *testing.T, tc *testChain, body map[string]any) {
	t.Helper()
	status, hdr, doc := diskCall(t, tc, "key1", "POST", "/v1/sandboxes", body, "")
	wantDiskSoldOut(t, status, hdr, doc)
}

func wantDiskSoldOut(t *testing.T, status int, hdr http.Header, doc map[string]any) {
	t.Helper()
	if status != 429 || errCode(doc) != "disk_sold_out" || hdr.Get("Retry-After") != "60" {
		t.Fatalf("want 429 disk_sold_out with Retry-After 60, got %d %q %v", status, hdr.Get("Retry-After"), doc)
	}
}

func TestDiskBudgetPlacesBigRoomOnlyWhereItFits(t *testing.T) {
	tc := newChain(t)
	setDiskBudget(tc, "a", intp(0))
	setDiskBudget(tc, "b", intp(40))
	setDiskBudget(tc, "c", intp(30))
	// 50 GiB is 40 extra: only b has it.
	for i := 0; i < 5; i++ {
		if i > 0 {
			// Undo the room, so each round is a fresh pick among the three.
			setHotel(tc, "b", func(h *hotel) {
				for hid, rm := range h.rooms {
					tc.b.release(h, rm)
					delete(h.rooms, hid)
				}
			})
		}
		status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, nil))
		if status != 202 || doc["hotel"] != "b" {
			t.Fatalf("round %d: want the room on b, got %d %v", i, status, doc)
		}
	}
	if used, pending := diskUsed(tc, "b"); used != 40 || pending != 0 {
		t.Fatalf("b disk used %d pending %d, want 40 and 0", used, pending)
	}
	// b is now full: a 20 GiB room (10 extra) goes to c, a second 50 GiB room nowhere.
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(20, nil))
	if status != 202 || doc["hotel"] != "c" {
		t.Fatalf("20 GiB room: want c, got %d %v", status, doc)
	}
	before := createsOn(tc)
	wantDiskRefused(t, tc, diskBody(50, nil))
	if after := createsOn(tc); after["a"]+after["b"]+after["c"] != before["a"]+before["b"]+before["c"] {
		t.Fatalf("a disk_sold_out create reached a hotel: %v -> %v", before, after)
	}
}

func TestDiskSoldOutNativeBatchAndCompat(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setDiskBudget(tc, id, intp(0))
	}
	status, hdr, doc := diskCall(t, tc, "key1", "POST", "/v1/sandboxes", diskBody(50, nil), "")
	wantDiskSoldOut(t, status, hdr, doc)
	msg, _ := doc["error"].(map[string]any)["message"].(string)
	if !strings.Contains(msg, "no hotel has 50 GiB of disk free") {
		t.Fatalf("message: %q", msg)
	}
	// A batch answers with its error counts, as before.
	status, hdr, doc = diskCall(t, tc, "key1", "POST", "/v1/sandboxes", diskBody(20, map[string]any{"count": 2}), "")
	if errs, _ := doc["errors"].(map[string]any); status != 429 || hdr.Get("Retry-After") != "60" || errs["429 disk_sold_out"] != 2.0 {
		t.Fatalf("batch: %d %q %v", status, hdr.Get("Retry-After"), doc)
	}

	status, hdr, doc = diskCall(t, tc, "key1", "POST", "/v1/sandboxes", diskBody(50, map[string]any{"lifetime_seconds": 600}), "cathedral-harbor/0.1.5")
	detail, _ := doc["detail"].(map[string]any)
	if status != 429 || detail["error"] != "disk_sold_out" || hdr.Get("Retry-After") != "60" {
		t.Fatalf("compat: want 429 disk_sold_out Retry-After 60, got %d %q %v", status, hdr.Get("Retry-After"), doc)
	}
	// The compat shape field (the cloud API's size) counts too.
	status, _, doc = diskCall(t, tc, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "shape": map[string]any{"disk_gib": 20}}, "cathedral-harbor/0.1.5")
	if detail, _ := doc["detail"].(map[string]any); status != 429 || detail["error"] != "disk_sold_out" {
		t.Fatalf("compat shape: %d %v", status, doc)
	}
	if on := createsOn(tc); on["a"]+on["b"]+on["c"] != 0 {
		t.Fatalf("creates reached hotels: %v", on)
	}
	for _, id := range []string{"a", "b", "c"} {
		if used, pending := diskUsed(tc, id); used != 0 || pending != 0 {
			t.Fatalf("%s: used %d pending %d after refusals", id, used, pending)
		}
	}
	// Hotels that are down are not a disk problem: the old answer stays.
	for _, id := range []string{"a", "b", "c"} {
		setHotel(tc, id, func(h *hotel) { h.ok = false })
	}
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, nil)); status != 503 || errCode(doc) != "hotels_unavailable" {
		t.Fatalf("down hotels: %d %v", status, doc)
	}
}

func TestDiskBudgetNilIsUnchanged(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setHotel(tc, id, func(h *hotel) { pct := 99.0; h.roomDataPct = &pct })
	}
	for i := 0; i < 6; i++ {
		tc.room(t, "key1", diskBody(100, nil))
	}
}

func TestSmallRoomsIgnoreDiskBudget(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setDiskBudget(tc, id, intp(0))
		setHotel(tc, id, func(h *hotel) { pct := 99.0; h.roomDataPct = &pct })
	}
	tc.room(t, "key1", diskBody(10, nil))
	tc.room(t, "key1", diskBody(5, nil))
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "count": 3}); status != 202 || doc["count"].(float64) != 3 {
		t.Fatalf("batch: %d %v", status, doc)
	}
}

func TestDiskReservationReleasedOnFailedCreateAndDelete(t *testing.T) {
	tc := newChain(t)
	setDiskBudget(tc, "b", intp(40))
	onB := map[string]any{"hotels": []string{"b"}}
	for _, fail := range []int{409, 503} {
		tc.hotels["b"].mu.Lock()
		tc.hotels["b"].createFail = fail
		tc.hotels["b"].mu.Unlock()
		if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, onB)); status != fail {
			t.Fatalf("failing hotel %d: got %d %v", fail, status, doc)
		}
		if used, pending := diskUsed(tc, "b"); used != 0 || pending != 0 {
			t.Fatalf("after a failed create (%d): used %d pending %d", fail, used, pending)
		}
		setHotel(tc, "b", func(h *hotel) { h.backoffUntil = time.Time{} })
	}
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].createFail = 0
	tc.hotels["b"].mu.Unlock()

	id := tc.room(t, "key1", diskBody(50, onB))
	if used, _ := diskUsed(tc, "b"); used != 40 {
		t.Fatalf("used %d, want 40", used)
	}
	wantDiskRefused(t, tc, diskBody(50, onB))
	if status, doc := tc.call(t, "key1", "DELETE", "/v1/sandboxes/"+id, nil); status != 204 {
		t.Fatalf("delete: %d %v", status, doc)
	}
	// Deleting: the disk is still in use until the hotel lists the room gone.
	if used, _ := diskUsed(tc, "b"); used != 40 {
		t.Fatalf("deleting room: used %d, want 40", used)
	}
	setHotel(tc, "b", func(h *hotel) {
		for _, rm := range h.rooms {
			rm.vanished = time.Now().Add(-time.Minute)
		}
	})
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	if used, _ := diskUsed(tc, "b"); used != 0 {
		t.Fatalf("after delete: used %d, want 0", used)
	}
	tc.room(t, "key1", diskBody(50, onB))
}

func TestSyncLoopRelearnsRoomDiskAfterRestart(t *testing.T) {
	tc := newChain(t)
	setDiskBudget(tc, "b", intp(40))
	tc.room(t, "key1", diskBody(30, map[string]any{"hotels": []string{"b"}}))
	tc.room(t, "key1", diskBody(10, map[string]any{"hotels": []string{"b"}}))
	tc.start(t) // a new broker: it knows no room until the list answers
	setHotel(tc, "b", func(h *hotel) { h.cfg.DiskExtraGiB = intp(40) })
	onB := map[string]any{"hotels": []string{"b"}}
	// Health answers but the room list fails: the empty room map must not
	// read as a free budget. Big rooms wait; small rooms are unchanged.
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].listFail = true
	tc.hotels["b"].mu.Unlock()
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	setHotel(tc, "b", func(h *hotel) {
		if !h.roomsUnchecked || h.listOK {
			t.Fatalf("list failed but roomsUnchecked=%v listOK=%v", h.roomsUnchecked, h.listOK)
		}
		h.ok = true
	})
	wantDiskRefused(t, tc, diskBody(20, onB))
	tc.room(t, "key1", diskBody(10, onB))
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].listFail = false
	tc.hotels["b"].mu.Unlock()
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	if used, _ := diskUsed(tc, "b"); used != 20 {
		t.Fatalf("after the list: used %d, want 20", used)
	}
	wantDiskRefused(t, tc, diskBody(40, onB))
	tc.room(t, "key1", diskBody(30, onB)) // exactly fills it
}

func TestRoomDataFullSkipsBigRoomsOnly(t *testing.T) {
	tc := newChain(t)
	// Legacy disk_extra_gib rule test (base 10 GiB room still allowed at 80%):
	// disable broker-wide 80% disk_protect here.
	noDiskProtect(tc)
	setDiskBudget(tc, "a", intp(0))
	setDiskBudget(tc, "b", intp(500))
	setDiskBudget(tc, "c", intp(500))
	tc.hotels["b"].healthLive = map[string]any{"room_data_used_pct": 20.5}
	tc.hotels["c"].healthLive = map[string]any{"room_data_used_pct": 80.0}
	for _, id := range []string{"b", "c"} {
		tc.b.syncHotel(context.Background(), tc.b.hotelByID(id))
	}
	for i := 0; i < 5; i++ {
		if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, nil)); status != 202 || doc["hotel"] != "b" {
			t.Fatalf("big room %d: want b, got %d %v", i, status, doc)
		}
	}
	onC := map[string]any{"hotels": []string{"c"}}
	wantDiskRefused(t, tc, diskBody(20, onC))
	tc.room(t, "key1", diskBody(10, onC))

	// The operator readback shows the budget, its use and the reading.
	status, _, doc := diskCall(t, tc, "operator-key", "GET", "/v1/broker/capacity", nil, "")
	if status != 200 {
		t.Fatalf("capacity: %d %v", status, doc)
	}
	got := map[string]map[string]any{}
	for _, x := range doc["hotels"].([]any) {
		d := x.(map[string]any)
		got[d["id"].(string)] = d
	}
	if d := got["b"]; d["disk_extra_gib"] != 500.0 || d["disk_extra_used_gib"] != 200.0 || d["room_data_used_pct"] != 20.5 {
		t.Fatalf("b readback: %v", d)
	}
	if d := got["c"]; d["disk_extra_used_gib"] != 0.0 || d["room_data_used_pct"] != 80.0 {
		t.Fatalf("c readback: %v", d)
	}
	if d := got["a"]; d["disk_extra_gib"] != 0.0 || d["room_data_used_pct"] != nil {
		t.Fatalf("a readback: %v", d)
	}
	// A guest view does not carry the operator fields.
	_, _, doc = diskCall(t, tc, "key1", "GET", "/v1/broker/capacity", nil, "")
	for _, x := range doc["hotels"].([]any) {
		if _, ok := x.(map[string]any)["disk_extra_gib"]; ok {
			t.Fatalf("guest capacity view shows disk_extra_gib: %v", x)
		}
	}
}

func TestDiskExtraConfigRejectsNegative(t *testing.T) {
	if checkDiskConfig(hotelConfig{DiskExtraGiB: intp(-1)}) == nil {
		t.Fatal("negative disk_extra_gib accepted")
	}
	for _, ok := range []*int{nil, intp(0), intp(200)} {
		if err := checkDiskConfig(hotelConfig{DiskExtraGiB: ok}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConcurrentBigCreatesCannotShareTheLastDisk(t *testing.T) {
	tc := newChain(t)
	setDiskBudget(tc, "b", intp(40))
	tc.hotels["b"].createDelay = 300 * time.Millisecond
	onB := map[string]any{"hotels": []string{"b"}}
	codes := make(chan string, 4)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, onB))
			codes <- strconv.Itoa(status) + " " + errCode(doc)
		}()
	}
	wg.Wait()
	close(codes)
	got := map[string]int{}
	for c := range codes {
		got[c]++
	}
	if got["202 "] != 1 || got["429 disk_sold_out"] != 3 {
		t.Fatalf("want one room and three disk_sold_out, got %v", got)
	}
	if used, pending := diskUsed(tc, "b"); used != 40 || pending != 0 {
		t.Fatalf("used %d pending %d", used, pending)
	}
}

func TestSyncAdoptedRoomOfAnInFlightCreateCountsTwiceUntilItReturns(t *testing.T) {
	tc := newChain(t)
	setDiskBudget(tc, "b", intp(50))
	tc.hotels["b"].answerDelay = 600 * time.Millisecond
	onB := map[string]any{"hotels": []string{"b"}}
	done := make(chan int, 1)
	go func() {
		status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, onB))
		done <- status
	}()
	// Wait until the hotel lists the room while its create has not answered.
	deadline := time.Now().Add(3 * time.Second)
	for {
		tc.hotels["b"].mu.Lock()
		n := len(tc.hotels["b"].rooms)
		tc.hotels["b"].mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the room never listed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	var adopted bool
	setHotel(tc, "b", func(h *hotel) { adopted = len(h.rooms) == 1 && h.creating == 1 })
	if !adopted {
		t.Fatal("the sync loop did not adopt the room while its create was in flight")
	}
	// Counted in both places while in flight: the safe direction (a short
	// false disk_sold_out, never a hotel over budget).
	if used, pending := diskUsed(tc, "b"); used != 80 || pending != 40 {
		t.Fatalf("in flight and adopted: used %d pending %d, want 80 and 40", used, pending)
	}
	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(20, onB)); status != 429 {
		t.Fatalf("a big create while the count is doubled: %d, want 429 disk_sold_out", status)
	}
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].answerDelay = 0
	tc.hotels["b"].mu.Unlock()
	if status := <-done; status != 202 {
		t.Fatalf("in-flight create: %d", status)
	}
	if used, pending := diskUsed(tc, "b"); used != 40 || pending != 0 {
		t.Fatalf("after the create returned: used %d pending %d, want 40 and 0 (counted once)", used, pending)
	}
	// Now 10 extra fits the 50 budget again.
	tc.room(t, "key1", diskBody(20, onB))
}

// AB#831 50 GiB default: a hotel with disk_admit_used_pct admits by the
// scratch it really uses, so twenty 50 GiB rooms (1,000 GiB of limits) fit one
// hotel whose scratch is mostly free, where disk_extra_gib 200 took four.
func setAdmitByUse(tc *testChain, id string, limit float64, used *float64) {
	setHotel(tc, id, func(h *hotel) {
		h.cfg.DiskAdmitUsedPct, h.roomsUnchecked = &limit, false
		h.cfg.DiskExtraGiB = intp(200) // ignored while disk_admit_used_pct is set
		h.roomDataPct = used
	})
}

func pctp(v float64) *float64 { return &v }

func TestDiskAdmitByUseTakesTwentyDefaultRoomsOnOneHotel(t *testing.T) {
	tc := newChain(t)
	setAdmitByUse(tc, "b", 80, pctp(12.5))
	onB := map[string]any{"hotels": []string{"b"}}
	for i := 0; i < 20; i++ {
		status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, onB))
		if status != 202 {
			t.Fatalf("room %d of 50 GiB on b: %d %v", i+1, status, doc)
		}
	}
	// The extra is still reported for the operator, but it does not admit.
	if used, _ := diskUsed(tc, "b"); used != 20*40 {
		t.Fatalf("disk_extra_used_gib %d, want %d", used, 20*40)
	}
}

func TestDiskAdmitByUseRefusesEveryRoomAtTheFloor(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setAdmitByUse(tc, id, 80, pctp(80))
	}
	// At the floor every room is refused as sold out of disk, the base disk too.
	wantDiskRefused(t, tc, diskBody(50, nil))
	wantDiskRefused(t, tc, diskBody(10, nil))
	wantDiskRefused(t, tc, map[string]any{"image": "alpine:3.20"})
	// One hotel under the floor takes them all.
	setHotel(tc, "c", func(h *hotel) { h.roomDataPct = pctp(79.9) })
	for i := 0; i < 3; i++ {
		if id := tc.room(t, "key1", diskBody(50, nil)); !strings.HasPrefix(id, "c.") {
			t.Fatalf("room %q, want one on c (the only hotel under 80%%)", id)
		}
	}
}

func TestDiskAdmitByUseWithoutReadingTakesBaseRoomsOnly(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setAdmitByUse(tc, id, 80, nil)
	}
	wantDiskRefused(t, tc, diskBody(50, nil))
	tc.room(t, "key1", diskBody(10, nil))
}

func TestDiskAdmitByUseConfigChecked(t *testing.T) {
	for _, bad := range []float64{0, 0.5, 99.5, 100, -1} {
		if checkDiskConfig(hotelConfig{DiskAdmitUsedPct: &bad}) == nil {
			t.Fatalf("disk_admit_used_pct %v accepted", bad)
		}
	}
	for _, ok := range []float64{1, 80, 99} {
		if err := checkDiskConfig(hotelConfig{DiskAdmitUsedPct: &ok}); err != nil {
			t.Fatalf("disk_admit_used_pct %v: %v", ok, err)
		}
	}
}

// disk_full on the capacity rows follows the placer's diskFits for the smallest
// room (the base disk), and is null with no reading (a reader says unknown). Live
// shapes: budget hotels with disk_extra_gib 0 are never full; admit-by-use hotels
// are full at or over their line.
func TestCapacityRowsSayDiskFullFromTheAdmissionRule(t *testing.T) {
	tc := newChain(t)
	setAdmitByUse(tc, "a", 86, pctp(50)) // under its line: takes rooms
	setAdmitByUse(tc, "b", 86, pctp(90)) // over its line: refuses every room
	setAdmitByUse(tc, "c", 80, nil)      // no reading yet
	status, doc := tc.call(t, "key1", "GET", "/v1/broker/capacity", nil)
	if status != 200 {
		t.Fatalf("capacity: %d %v", status, doc)
	}
	read := func(doc map[string]any) map[string]any {
		got := map[string]any{}
		for _, x := range doc["hotels"].([]any) {
			d := x.(map[string]any)
			v, ok := d["disk_full"]
			if !ok {
				t.Fatalf("hotel %v has no disk_full key", d["id"])
			}
			got[d["id"].(string)] = v
		}
		return got
	}
	got := read(doc)
	if got["a"] != false || got["b"] != true || got["c"] != nil {
		t.Fatalf("disk_full a=%v b=%v c=%v, want false true nil", got["a"], got["b"], got["c"])
	}
	// Reserved and escape hotels: disk_extra_gib 0 with a reading is NOT full.
	setHotel(tc, "a", func(h *hotel) {
		h.cfg.DiskAdmitUsedPct, h.cfg.DiskExtraGiB, h.roomsUnchecked, h.roomDataPct = nil, intp(0), false, pctp(95)
	})
	_, doc = tc.call(t, "key1", "GET", "/v1/broker/capacity", nil)
	if got := read(doc); got["a"] != false {
		t.Fatalf("disk_full a=%v for disk_extra_gib 0 with a reading, want false", got["a"])
	}
}

// AB#1150: free_rooms on the capacity reads follows the placer's diskFits for the
// smallest room (the base disk). A hotel whose disk refuses even that reports 0;
// a hotel under its line, a budget hotel (any disk_extra_gib, even 0), or one
// with no room_data_used_pct reading yet reports what it did before.
func capacityFree(t *testing.T, tc *testChain) (map[string]int, int) {
	t.Helper()
	status, doc := tc.call(t, "key1", "GET", "/v1/broker/capacity", nil)
	if status != 200 {
		t.Fatalf("capacity: %d %v", status, doc)
	}
	free := map[string]int{}
	for _, x := range doc["hotels"].([]any) {
		d := x.(map[string]any)
		free[d["id"].(string)] = int(d["free_rooms"].(float64))
	}
	total := 0
	for _, c := range doc["classes"].(map[string]any) {
		total += int(c.(map[string]any)["free_rooms"].(float64))
	}
	return free, total
}

// Live shapes: reserved and escape hotels have disk_extra_gib 0, the shared sealed
// hotels admit by use at 86 percent, the chi-sealed one at 80, a signer has no disk
// config at all. Only a hotel at or over its admit line is full.
func TestCapacityFreeRoomsIsZeroOnlyWhereDiskRefusesABaseRoom(t *testing.T) {
	tc := newChain(t)
	base, baseTotal := capacityFree(t, tc)
	for _, id := range []string{"a", "b", "c"} {
		if base[id] == 0 {
			t.Fatalf("baseline free rooms %v, want rooms on every hotel", base)
		}
	}
	setDiskBudget(tc, "a", intp(0)) // extra 0 with a reading: NOT full
	setHotel(tc, "a", func(h *hotel) { h.roomDataPct = pctp(95) })
	setAdmitByUse(tc, "b", 86, pctp(90))                           // over its line: full
	setHotel(tc, "c", func(h *hotel) { h.roomDataPct = pctp(95) }) // no disk config at all
	got, total := capacityFree(t, tc)
	if got["a"] != base["a"] || got["b"] != 0 || got["c"] != base["c"] {
		t.Fatalf("free rooms a=%d b=%d c=%d, want %d 0 %d", got["a"], got["b"], got["c"], base["a"], base["c"])
	}
	if want := baseTotal - base["b"]; total != want {
		t.Fatalf("class total %d, want %d (b's rooms out)", total, want)
	}
	setAdmitByUse(tc, "b", 86, pctp(50)) // under its line: unchanged
	if got, _ := capacityFree(t, tc); got["b"] != base["b"] {
		t.Fatalf("free rooms b=%d at 50 percent of an 86 line, want %d", got["b"], base["b"])
	}
	setAdmitByUse(tc, "b", 86, nil) // no reading: today's count
	if got, _ := capacityFree(t, tc); got["b"] != base["b"] {
		t.Fatalf("free rooms b=%d with no reading, want today's %d", got["b"], base["b"])
	}
	setAdmitByUse(tc, "b", 80, pctp(80)) // chi-sealed shape, at its line
	if got, _ := capacityFree(t, tc); got["b"] != 0 {
		t.Fatalf("free rooms b=%d at its 80 line, want 0", got["b"])
	}
}

// The placer keeps its own disk rule: a budget-0 hotel still reports its free rooms,
// takes a base room, and refuses a big one as disk_sold_out.
func TestBudgetZeroHotelKeepsFreeRoomsAndTakesBaseRooms(t *testing.T) {
	tc := newChain(t)
	base, _ := capacityFree(t, tc)
	setDiskBudget(tc, "b", intp(0))
	setHotel(tc, "b", func(h *hotel) { h.roomDataPct = pctp(95) })
	if got, _ := capacityFree(t, tc); got["b"] != base["b"] {
		t.Fatalf("free rooms b=%d, want %d", got["b"], base["b"])
	}
	onB := map[string]any{"hotels": []string{"b"}}
	if id := tc.room(t, "key1", diskBody(10, onB)); !strings.HasPrefix(id, "b.") {
		t.Fatalf("a 10 GiB room landed on %q, want b", id)
	}
	wantDiskRefused(t, tc, diskBody(50, onB))
}

// AB#1156: rooms above 50 GiB on a disk-admit hotel with scratch_gib.
func setScratch(tc *testChain, id string, gib int) {
	setHotel(tc, id, func(h *hotel) { h.cfg.ScratchGiB = &gib })
}

func bigFree(tc *testChain, id string) (free int, ok bool, held int) {
	setHotel(tc, id, func(h *hotel) { free, ok = h.bigRoomFree(); held = h.bigDiskHeld() })
	return
}

func TestBigRoomNeedsItsWholeDiskUnderTheAdmitLine(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	// nc-sealed-2 on 3 Dec: 300 GiB scratch at 70.2%, line 86: 47 GiB left.
	setAdmitByUse(tc, "b", 86, pctp(70.2))
	setScratch(tc, "b", 300)
	if free, ok, _ := bigFree(tc, "b"); !ok || free != 47 {
		t.Fatalf("big_room_free_gib %d %v, want 47", free, ok)
	}
	wantDiskRefused(t, tc, diskBody(100, onB))
	tc.room(t, "key1", diskBody(50, onB)) // the default disk keeps the admit-by-use rule
	tc.room(t, "key1", diskBody(50, onB))

	// nc-sealed-4 on 3 Dec: 150 GiB scratch at 10.6%: 113 GiB left, one 100 GiB room.
	setAdmitByUse(tc, "b", 86, pctp(10.6))
	setScratch(tc, "b", 150)
	tc.room(t, "key1", diskBody(100, onB))
	if free, _, held := bigFree(tc, "b"); held != 100 || free != 13 {
		t.Fatalf("after one 100 GiB room: free %d held %d, want 13 and 100", free, held)
	}
	wantDiskRefused(t, tc, diskBody(100, onB))
	wantDiskRefused(t, tc, diskBody(150, onB))
	tc.room(t, "key1", diskBody(50, onB))
}

func TestBigRoomGoesToTheHotelWhoseScratchFitsIt(t *testing.T) {
	tc := newChain(t)
	setAdmitByUse(tc, "a", 86, pctp(70.2))
	setScratch(tc, "a", 300)
	setAdmitByUse(tc, "b", 86, pctp(69.4))
	setScratch(tc, "b", 300)
	setAdmitByUse(tc, "c", 86, pctp(10.6))
	setScratch(tc, "c", 150)
	if id := tc.room(t, "key1", diskBody(100, nil)); !strings.HasPrefix(id, "c.") {
		t.Fatalf("100 GiB room %q, want it on c (the only scratch with 100 GiB left)", id)
	}
	wantDiskRefused(t, tc, diskBody(100, nil))
}

func TestBigRoomWithoutScratchIsAdmittedByUseAsBefore(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setAdmitByUse(tc, "b", 86, pctp(70.2))
	tc.room(t, "key1", diskBody(150, onB))
	if _, ok, held := bigFree(tc, "b"); ok || held != 150 {
		t.Fatalf("no scratch_gib: ok %v held %d, want false and 150", ok, held)
	}
}

func TestBigRoomDiskComesBackWhenTheRoomGoes(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setAdmitByUse(tc, "b", 86, pctp(10.6))
	setScratch(tc, "b", 150)
	id := tc.room(t, "key1", diskBody(100, onB))
	wantDiskRefused(t, tc, diskBody(100, onB))
	if status, doc := tc.call(t, "key1", "DELETE", "/v1/sandboxes/"+id, nil); status != 204 {
		t.Fatalf("delete: %d %v", status, doc)
	}
	setHotel(tc, "b", func(h *hotel) {
		for _, rm := range h.rooms {
			rm.vanished = time.Now().Add(-time.Minute)
		}
	})
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	if _, _, held := bigFree(tc, "b"); held != 0 {
		t.Fatalf("after delete: held %d, want 0", held)
	}
	setHotel(tc, "b", func(h *hotel) { h.roomDataPct = pctp(10.6) }) // the sync read the fake's health, which has no reading
	tc.room(t, "key1", diskBody(100, onB))
}

func TestBigRoomFailedCreateGivesItsDiskBack(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setAdmitByUse(tc, "b", 86, pctp(10.6))
	setScratch(tc, "b", 150)
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].createFail = 503
	tc.hotels["b"].mu.Unlock()
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(100, onB)); status != 503 {
		t.Fatalf("failing hotel: got %d %v", status, doc)
	}
	if _, _, held := bigFree(tc, "b"); held != 0 {
		t.Fatalf("after a failed create: held %d, want 0", held)
	}
}

func TestScratchConfigChecked(t *testing.T) {
	for _, bad := range []int{0, -1, 1<<20 + 1} {
		if checkDiskConfig(hotelConfig{ScratchGiB: &bad}) == nil {
			t.Fatalf("scratch_gib %d accepted", bad)
		}
	}
	ok := 300
	if err := checkDiskConfig(hotelConfig{ScratchGiB: &ok}); err != nil {
		t.Fatal(err)
	}
}

// After a broker start h.rooms is empty until the first room list answers,
// so the big rooms already on the hotel would not count: a big room waits
// for that list, a room of the default disk does not.
func TestBigRoomWaitsForTheFirstRoomListAfterAStart(t *testing.T) {
	tc := newChain(t)
	onB := map[string]any{"hotels": []string{"b"}}
	setAdmitByUse(tc, "b", 86, pctp(10))
	setScratch(tc, "b", 600)
	setHotel(tc, "b", func(h *hotel) { h.roomsUnchecked = true })
	wantDiskRefused(t, tc, diskBody(150, onB))
	tc.room(t, "key1", diskBody(50, onB))
	setHotel(tc, "b", func(h *hotel) { h.roomsUnchecked = false })
	tc.room(t, "key1", diskBody(150, onB))
}
