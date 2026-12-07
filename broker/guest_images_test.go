package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// newKitHotel puts a hotel with the AB#860 image routes in front of the fake
// hotel id: GET /v1/images, DELETE /v1/images/pins/<ref> and a prefetch that
// echoes "pinned". Every other call goes to the fake hotel. The calls it got
// are in the returned recorder.
type kitHotel struct {
	mu       sync.Mutex
	guests   []string // X-Cathedral-Guest of every image call
	pinMax   []string // X-Pin-Max-Bytes of every prefetch
	bodies   []map[string]any
	unpinned []string // escaped path of every unpin
	deleted  []string // escaped path of every image delete
	delCode  int      // status of an image delete; 0: 200
	delBody  map[string]any
	hang     time.Duration
}

func newKitHotel(t *testing.T, tc *testChain, id string) *kitHotel {
	t.Helper()
	k := &kitHotel{}
	f := tc.hotels[id]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/v1/images") {
			f.ServeHTTP(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		k.mu.Lock()
		k.guests = append(k.guests, r.Header.Get(guestHeader))
		hang := k.hang
		k.mu.Unlock()
		if hang > 0 {
			time.Sleep(hang)
		}
		switch {
		case p == "/v1/images" && r.Method == "GET":
			writeJSON(w, 200, map[string]any{"images": []any{map[string]any{"ref": "alpine:3.20", "size_bytes": 7, "pinned": false}}, "count": 1})
		case p == "/v1/images/prefetch" && r.Method == "POST":
			k.mu.Lock()
			k.pinMax = append(k.pinMax, r.Header.Get("X-Pin-Max-Bytes"))
			k.bodies = append(k.bodies, req)
			k.mu.Unlock()
			res := map[string]any{"images": []any{map[string]any{"ref": "alpine:3.20", "size_bytes": 7}}}
			if req["pin"] == true {
				res["pinned"] = []any{"alpine:3.20"}
			}
			writeJSON(w, 202, map[string]any{"operation_id": "op_9", "status": "done", "result": res})
		case strings.HasPrefix(p, "/v1/images/pins/") && r.Method == "DELETE":
			k.mu.Lock()
			k.unpinned = append(k.unpinned, r.URL.EscapedPath())
			k.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ref": strings.TrimPrefix(p, "/v1/images/pins/"), "pinned": false})
		case r.Method == "DELETE":
			k.mu.Lock()
			k.deleted = append(k.deleted, r.URL.EscapedPath())
			code, doc := k.delCode, k.delBody
			k.mu.Unlock()
			if code == 0 {
				code, doc = 200, map[string]any{"removed": true}
			}
			writeJSON(w, code, doc)
		default:
			writeErr(w, 404, "route_not_found", p)
		}
	}))
	t.Cleanup(srv.Close)
	tc.b.hotelByID(id).cfg.API = srv.URL
	return k
}

// The guest capacity view shows how full each hotel's data volume is and the
// admission line, and nothing else of the operator's disk budget.
func TestGuestCapacityShowsDiskUseOnly(t *testing.T) {
	tc := newChain(t)
	tc.b.mu.Lock()
	pct, line := 42.5, 75.0
	tc.b.hotelByID("b").roomDataPct = &pct
	tc.b.hotelByID("b").cfg.DiskAdmitUsedPct = &line
	tc.b.hotelByID("b").cfg.DiskExtraGiB = intp(500)
	tc.b.mu.Unlock()
	status, doc := tc.call(t, "key1", "GET", "/v1/broker/capacity", nil)
	if status != 200 {
		t.Fatalf("capacity: %d %v", status, doc)
	}
	got := map[string]map[string]any{}
	for _, x := range doc["hotels"].([]any) {
		d := x.(map[string]any)
		got[d["id"].(string)] = d
	}
	b, c := got["b"], got["c"]
	if b == nil || b["disk_used_pct"] != 42.5 || b["disk_admit_used_pct"] != 75.0 {
		t.Fatalf("hotel b: %v", b)
	}
	if v, ok := c["disk_used_pct"]; !ok || v != nil {
		t.Fatalf("hotel c with no reading: %v", c)
	}
	if v, ok := c["disk_admit_used_pct"]; !ok || v != nil {
		t.Fatalf("hotel c with no line: %v", c)
	}
	for _, d := range got {
		for _, k := range []string{"room_data_used_pct", "disk_extra_gib", "disk_extra_used_gib", "lent_from"} {
			if _, ok := d[k]; ok {
				t.Fatalf("guest sees operator field %s: %v", k, d)
			}
		}
	}
}

func TestImageListIsScopedAndCalledAsTheGuest(t *testing.T) {
	tc := newChain(t)
	ka := newKitHotel(t, tc, "a")
	newKitHotel(t, tc, "b")
	// c is an old kit: GET /v1/images answers 404.
	tc.b.mu.Lock()
	tc.b.guests["g2"].limits.Hotels = []string{"b"}
	tc.b.mu.Unlock()

	status, doc := tc.call(t, "key1", "GET", "/v1/images?hotel=a", nil)
	if status != 200 || doc["hotel"] != "a" || doc["count"] != 1.0 {
		t.Fatalf("list on a: %d %v", status, doc)
	}
	if len(ka.guests) != 1 || ka.guests[0] != "g1" {
		t.Fatalf("hotel a was not called as the guest: %v", ka.guests)
	}
	// A hotel outside g2's scope is not found, and is never called.
	if status, doc := tc.call(t, "key2", "GET", "/v1/images?hotel=a", nil); status != 404 || errCode(doc) != "hotel_not_found" {
		t.Fatalf("foreign hotel: %d %v", status, doc)
	}
	if status, _ := tc.call(t, "key1", "GET", "/v1/images?hotel=nope", nil); status != 404 {
		t.Fatalf("unknown hotel: %d", status)
	}
	if len(ka.guests) != 1 {
		t.Fatalf("out of scope call reached hotel a")
	}
	// An old kit says so.
	status, doc = tc.call(t, "key1", "GET", "/v1/images?hotel=c", nil)
	if status != 200 || doc["hotel"] != "c" || doc["images_list"] != "not_supported" {
		t.Fatalf("old kit: %d %v", status, doc)
	}

	// Fan-out: one entry per hotel in scope, sorted.
	status, doc = tc.call(t, "key1", "GET", "/v1/images", nil)
	hs, _ := doc["hotels"].([]any)
	if status != 200 || len(hs) != 3 {
		t.Fatalf("fan-out: %d %v", status, doc)
	}
	ids := []string{}
	for _, x := range hs {
		ids = append(ids, x.(map[string]any)["hotel"].(string))
	}
	if strings.Join(ids, ",") != "a,b,c" || hs[2].(map[string]any)["images_list"] != "not_supported" {
		t.Fatalf("fan-out entries: %v", hs)
	}
	status, doc = tc.call(t, "key2", "GET", "/v1/images", nil)
	if hs, _ := doc["hotels"].([]any); status != 200 || len(hs) != 1 || hs[0].(map[string]any)["hotel"] != "b" {
		t.Fatalf("g2 fan-out: %d %v", status, doc)
	}
	// A hotel that is down is not asked.
	tc.b.mu.Lock()
	tc.b.hotelByID("b").ok = false
	tc.b.mu.Unlock()
	_, doc = tc.call(t, "key1", "GET", "/v1/images", nil)
	if hs, _ := doc["hotels"].([]any); len(hs) != 2 {
		t.Fatalf("down hotel listed: %v", doc)
	}
}

// A hotel that does not answer in time gets an error entry; the others answer.
func TestImageListFanOutTimesOutPerHotel(t *testing.T) {
	old := imageListTimeout
	imageListTimeout = 200 * time.Millisecond
	t.Cleanup(func() { imageListTimeout = old })
	tc := newChain(t)
	newKitHotel(t, tc, "a")
	newKitHotel(t, tc, "b").hang = time.Second
	start := time.Now()
	status, doc := tc.call(t, "key1", "GET", "/v1/images", nil)
	if status != 200 || time.Since(start) > 900*time.Millisecond {
		t.Fatalf("fan-out: %d after %v", status, time.Since(start))
	}
	byID := map[string]map[string]any{}
	for _, x := range doc["hotels"].([]any) {
		e := x.(map[string]any)
		byID[e["hotel"].(string)] = e
	}
	if byID["a"]["count"] != 1.0 || byID["b"]["error"] == nil {
		t.Fatalf("entries: %v", doc)
	}
}

func TestPrefetchPinNeedsPinMaxGiBAndSendsTheCap(t *testing.T) {
	tc := newChain(t)
	ka := newKitHotel(t, tc, "a")
	body := map[string]any{"images": []string{"alpine:3.20"}, "hotels": []string{"a", "c"}, "pin": true}
	status, doc := tc.call(t, "key1", "POST", "/v1/images/prefetch", body)
	if status != 403 || errCode(doc) != "pins_not_enabled" {
		t.Fatalf("pin without a cap: %d %v", status, doc)
	}
	if len(ka.bodies) != 0 || len(tc.hotels["c"].prefetch) != 0 {
		t.Fatalf("a refused pin reached a hotel")
	}
	tc.b.mu.Lock()
	tc.b.guests["g1"].limits.PinMaxGiB = 3
	tc.b.mu.Unlock()
	status, doc = tc.call(t, "key1", "POST", "/v1/images/prefetch", body)
	if status != 202 {
		t.Fatalf("pin: %d %v", status, doc)
	}
	final := waitPrefetch(t, tc, "key1", doc["prefetch_id"].(string))
	if len(ka.pinMax) != 1 || ka.pinMax[0] != "3221225472" || ka.bodies[0]["pin"] != true || ka.guests[0] != "g1" {
		t.Fatalf("hotel a got %v %v %v", ka.pinMax, ka.bodies, ka.guests)
	}
	hs := final["hotels"].(map[string]any)
	a, c := hs["a"].(map[string]any), hs["c"].(map[string]any)
	if a["state"] != "done" || a["pin"] != "pinned" || a["pinned"].([]any)[0] != "alpine:3.20" {
		t.Fatalf("hotel a view: %v", a)
	}
	// The old kit pulled but dropped the pin: say so.
	if c["state"] != "done" || c["pin"] != "not_supported" || tc.hotels["c"].prefetch[0]["pin"] != true {
		t.Fatalf("hotel c view: %v", c)
	}
	// A prefetch without pin sends neither the field nor the cap.
	status, doc = tc.call(t, "key1", "POST", "/v1/images/prefetch", map[string]any{"images": []string{"alpine:3.20"}, "hotels": []string{"a"}})
	if status != 202 {
		t.Fatalf("plain: %d %v", status, doc)
	}
	final = waitPrefetch(t, tc, "key1", doc["prefetch_id"].(string))
	if _, ok := ka.bodies[1]["pin"]; ok || ka.pinMax[1] != "" {
		t.Fatalf("plain prefetch carried a pin: %v %v", ka.bodies[1], ka.pinMax[1])
	}
	if _, ok := final["hotels"].(map[string]any)["a"].(map[string]any)["pin"]; ok {
		t.Fatalf("plain prefetch view has pin: %v", final)
	}
	// "pin" must be a boolean.
	if status, _ := tc.call(t, "key1", "POST", "/v1/images/prefetch", map[string]any{"images": []string{"alpine:3.20"}, "pin": "yes"}); status != 400 {
		t.Fatalf("pin as a string: %d", status)
	}
}

func TestUnpinIsRoutedAsTheGuestInScope(t *testing.T) {
	tc := newChain(t)
	ka := newKitHotel(t, tc, "a")
	tc.b.mu.Lock()
	tc.b.guests["g2"].limits.Hotels = []string{"b"}
	tc.b.mu.Unlock()
	status, doc := tc.call(t, "key1", "DELETE", "/v1/images/pins?ref=ghcr.io/acme/x:1&hotel=a", nil)
	if status != 200 || doc["pinned"] != false {
		t.Fatalf("unpin: %d %v", status, doc)
	}
	if len(ka.unpinned) != 1 || ka.unpinned[0] != "/v1/images/pins/ghcr.io%2Facme%2Fx:1" || ka.guests[0] != "g1" {
		t.Fatalf("hotel a got %v as %v", ka.unpinned, ka.guests)
	}
	if status, _ := tc.call(t, "key2", "DELETE", "/v1/images/pins?ref=alpine:3.20&hotel=a", nil); status != 404 {
		t.Fatalf("foreign hotel: %d", status)
	}
	for _, q := range []string{"?hotel=a", "?ref=alpine:3.20"} {
		if status, _ := tc.call(t, "key1", "DELETE", "/v1/images/pins"+q, nil); status != 400 {
			t.Fatalf("unpin %s: %d", q, status)
		}
	}
	if len(ka.unpinned) != 1 {
		t.Fatalf("refused unpins reached the hotel: %v", ka.unpinned)
	}
}

func TestPinMaxGiBIsReadFromTheConfig(t *testing.T) {
	var gc guestConfig
	if err := json.Unmarshal([]byte(`{"id":"const","pin_max_gib":400}`), &gc); err != nil || gc.PinMaxGiB != 400 {
		t.Fatalf("pin_max_gib: %v %d", err, gc.PinMaxGiB)
	}
}

// Review HOLD on #640: a ref pinned on a hotel is pinned again when the
// hotel-up replay pulls it after a reboot; after an unpin it is pulled
// without a pin.
func TestReplayAfterARebootPinsAgain(t *testing.T) {
	tc := newChain(t)
	ka := newKitHotel(t, tc, "a")
	tc.b.mu.Lock()
	tc.b.guests["g1"].limits.PinMaxGiB = 3
	tc.b.mu.Unlock()
	status, doc := tc.call(t, "key1", "POST", "/v1/images/prefetch", map[string]any{"images": []string{"alpine:3.20"}, "hotels": []string{"a"}, "pin": true})
	if status != 202 {
		t.Fatalf("pin: %d %v", status, doc)
	}
	waitPrefetch(t, tc, "key1", doc["prefetch_id"].(string))
	h := tc.b.hotelByID("a")
	setHotel(tc, "a", func(h *hotel) { tc.b.hotelWentDown(h) }) // a reboot wipes the scratch
	tc.b.replayGuestPrefetch(h)
	n := len(ka.bodies)
	if n != 2 || ka.bodies[1]["pin"] != true || ka.pinMax[1] != "3221225472" {
		t.Fatalf("replay after reboot: %d prefetches, last %v cap %v; want a pinned replay", n, ka.bodies[n-1], ka.pinMax[n-1])
	}
	if status, _ := tc.call(t, "key1", "DELETE", "/v1/images/pins?ref=alpine:3.20&hotel=a", nil); status != 200 {
		t.Fatalf("unpin: %d", status)
	}
	setHotel(tc, "a", func(h *hotel) { tc.b.hotelWentDown(h) })
	tc.b.replayGuestPrefetch(h)
	n = len(ka.bodies)
	if _, pinned := ka.bodies[n-1]["pin"]; n != 3 || pinned || ka.pinMax[n-1] != "" {
		t.Fatalf("replay after unpin: %d prefetches, last %v cap %q; want a plain pull", n, ka.bodies[n-1], ka.pinMax[n-1])
	}
}

// The list shows each hotel's image store from its last good health, and the
// cleanup rule as the hotel reported it. No reading: nulls, no made-up rule.
func TestImageListShowsTheStoreAndTheCleanupRule(t *testing.T) {
	tc := newChain(t)
	newKitHotel(t, tc, "a")
	newKitHotel(t, tc, "b")
	tc.b.mu.Lock()
	var imgBytes, total int64 = 51_600_000_000, 800_000_000_000
	count, pct := 43, 71.3
	tc.b.hotelByID("a").imageStore = &imageStoreView{ImagesBytes: &imgBytes, ImagesCount: &count, TotalBytes: &total, UsedPct: &pct,
		GC: &imageGCRule{Enabled: true, HighPct: 75, LowPct: 60, MinIdleMinutes: 20}}
	tc.b.mu.Unlock()

	status, doc := tc.call(t, "key1", "GET", "/v1/images?hotel=a", nil)
	store, _ := doc["store"].(map[string]any)
	if status != 200 || store["images_bytes"] != 51_600_000_000.0 || store["images_count"] != 43.0 ||
		store["volume_total_bytes"] != 800_000_000_000.0 || store["volume_used_pct"] != 71.3 {
		t.Fatalf("store: %d %v", status, doc)
	}
	c, _ := store["cleanup"].(map[string]any)
	if c["enabled"] != true || c["starts_at_used_pct"] != 75.0 || c["frees_down_to_used_pct"] != 60.0 || c["min_idle_minutes"] != 20.0 {
		t.Fatalf("cleanup numbers are not the hotel's: %v", c)
	}
	if rule, _ := c["rule"].(string); !strings.Contains(rule, "75%") || !strings.Contains(rule, "60%") || !strings.Contains(rule, "20 minutes") {
		t.Fatalf("rule text: %v", c["rule"])
	}

	// Hotel b has no reading yet: every field null, and no cleanup rule invented.
	status, doc = tc.call(t, "key1", "GET", "/v1/images?hotel=b", nil)
	store, _ = doc["store"].(map[string]any)
	if status != 200 || store == nil || store["images_bytes"] != nil || store["volume_used_pct"] != nil || store["cleanup"] != nil {
		t.Fatalf("no reading: %d %v", status, doc)
	}

	// The fan-out carries the block on every entry, an old kit's too.
	_, doc = tc.call(t, "key1", "GET", "/v1/images", nil)
	for _, x := range doc["hotels"].([]any) {
		if x.(map[string]any)["store"] == nil {
			t.Fatalf("entry without store: %v", x)
		}
	}

	// A hotel that does not run the cleanup says so.
	tc.b.mu.Lock()
	tc.b.hotelByID("a").imageStore.GC = &imageGCRule{Enabled: false, HighPct: 85, LowPct: 70, MinIdleMinutes: 60}
	tc.b.mu.Unlock()
	_, doc = tc.call(t, "key1", "GET", "/v1/images?hotel=a", nil)
	c = doc["store"].(map[string]any)["cleanup"].(map[string]any)
	if c["enabled"] != false || !strings.Contains(c["rule"].(string), "off") {
		t.Fatalf("cleanup off: %v", c)
	}
}

// The health document's store fields reach the hotel record on a sync.
func TestHealthDocFeedsTheImageStore(t *testing.T) {
	var hd healthDoc
	raw := `{"live":{"room_data_used_pct":50.5,"images_bytes":10,"images_count":2,"room_data_total_bytes":100},"image_gc":{"enabled":true,"high_pct":85,"low_pct":70,"min_idle_minutes":60}}`
	if err := json.Unmarshal([]byte(raw), &hd); err != nil {
		t.Fatal(err)
	}
	v := imageStoreOf(hd)
	if *v.ImagesBytes != 10 || *v.ImagesCount != 2 || *v.TotalBytes != 100 || *v.UsedPct != 50.5 || v.GC == nil || v.GC.HighPct != 85 {
		t.Fatalf("store view: %+v", v)
	}
	if v := imageStoreOf(healthDoc{}); v.GC != nil || v.ImagesBytes != nil {
		t.Fatalf("an older kit reports no rule: %+v", v)
	}
}

// DELETE /v1/images/<ref>?hotel=<id> is routed as the guest, in scope only.
func TestImageDeleteIsRoutedAsTheGuestInScope(t *testing.T) {
	tc := newChain(t)
	ka := newKitHotel(t, tc, "a")
	tc.b.mu.Lock()
	tc.b.guests["g2"].limits.Hotels = []string{"b"}
	tc.b.mu.Unlock()

	status, doc := tc.call(t, "key1", "DELETE", "/v1/images/ghcr.io/acme/x:1?hotel=a", nil)
	if status != 200 || doc["removed"] != true {
		t.Fatalf("delete: %d %v", status, doc)
	}
	if len(ka.deleted) != 1 || ka.deleted[0] != "/v1/images/ghcr.io%2Facme%2Fx:1" || ka.guests[0] != "g1" {
		t.Fatalf("hotel a got %v as %v", ka.deleted, ka.guests)
	}
	// Out of scope: not found, and the hotel is not called.
	if status, doc := tc.call(t, "key2", "DELETE", "/v1/images/alpine:3.20?hotel=a", nil); status != 404 || errCode(doc) != "hotel_not_found" {
		t.Fatalf("foreign hotel: %d %v", status, doc)
	}
	if status, _ := tc.call(t, "key1", "DELETE", "/v1/images/alpine:3.20?hotel=nope", nil); status != 404 {
		t.Fatalf("unknown hotel: %d", status)
	}
	if status, doc := tc.call(t, "key1", "DELETE", "/v1/images/alpine:3.20", nil); status != 400 || errCode(doc) != "invalid_delete" {
		t.Fatalf("no hotel: %d %v", status, doc)
	}
	if len(ka.deleted) != 1 {
		t.Fatalf("refused deletes reached the hotel: %v", ka.deleted)
	}
}

// A 409 from the hotel reaches the caller as it is and does not forget the
// pin; a delete that went through forgets it, so a reboot replay does not
// pin the image again.
func TestImageDeleteRefusalPassesThroughAndSuccessForgetsThePin(t *testing.T) {
	tc := newChain(t)
	ka := newKitHotel(t, tc, "a")
	h := tc.b.hotelByID("a")
	tc.b.mu.Lock()
	h.guestPinned = map[string]map[string]bool{"g1": {"alpine:3.20": true}}
	tc.b.mu.Unlock()
	pinned := func() bool {
		tc.b.mu.Lock()
		defer tc.b.mu.Unlock()
		return len(h.guestPinned["g1"]) > 0
	}

	ka.mu.Lock()
	ka.delCode = 409
	ka.delBody = map[string]any{"error": map[string]any{"code": "image_in_use", "message": "a room on this hotel runs from this image"}}
	ka.mu.Unlock()
	status, doc := tc.call(t, "key1", "DELETE", "/v1/images/alpine:3.20?hotel=a", nil)
	if status != 409 || errCode(doc) != "image_in_use" {
		t.Fatalf("refusal: %d %v", status, doc)
	}
	if !pinned() {
		t.Fatalf("a refused delete forgot the pin")
	}

	ka.mu.Lock()
	ka.delCode, ka.delBody = 0, nil
	ka.mu.Unlock()
	if status, _ := tc.call(t, "key1", "DELETE", "/v1/images/alpine:3.20?hotel=a", nil); status != 200 {
		t.Fatalf("delete: %d", status)
	}
	if pinned() {
		t.Fatalf("a delete that went through kept the pin for the replay")
	}
}

// A room kit without the delete route answers route_not_found: say so.
func TestImageDeleteOnAnOldKitIsNotSupported(t *testing.T) {
	tc := newChain(t)
	ka := newKitHotel(t, tc, "a")
	ka.mu.Lock()
	ka.delCode = 404
	ka.delBody = map[string]any{"error": map[string]any{"code": "route_not_found", "message": "no route"}}
	ka.mu.Unlock()
	status, doc := tc.call(t, "key1", "DELETE", "/v1/images/alpine:3.20?hotel=a", nil)
	if status != 501 || errCode(doc) != "image_delete_not_supported" {
		t.Fatalf("old kit: %d %v", status, doc)
	}
	// An image the hotel does not hold is a plain 404 from the hotel.
	ka.mu.Lock()
	ka.delBody = map[string]any{"error": map[string]any{"code": "image_not_found", "message": "none"}}
	ka.mu.Unlock()
	status, doc = tc.call(t, "key1", "DELETE", "/v1/images/alpine:3.20?hotel=a", nil)
	if status != 404 || errCode(doc) != "image_not_found" {
		t.Fatalf("missing image: %d %v", status, doc)
	}
}

// A delete that went through drops the ref from the guest's replay list too,
// under any spelling, so a hotel-up replay or a refill does not pull it
// again. A refusal keeps it; other refs and other guests are untouched.
func TestImageDeleteForgetsTheReplayUnderAnySpelling(t *testing.T) {
	tc := newChain(t)
	ka := newKitHotel(t, tc, "a")
	h := tc.b.hotelByID("a")
	now := time.Now()
	tc.b.mu.Lock()
	h.guestWant = map[string]map[string]time.Time{
		"g1": {"docker.io/library/alpine:3.20": now, "busybox:1": now},
		"g2": {"alpine:3.20": now},
	}
	h.guestPinned = map[string]map[string]bool{"g1": {"alpine:3.20": true}}
	h.guestWarm = map[string]map[string]bool{"g1": {"index.docker.io/library/alpine:3.20": true}}
	tc.b.mu.Unlock()
	wants := func(guest, ref string) bool {
		tc.b.mu.Lock()
		defer tc.b.mu.Unlock()
		_, ok := h.guestWant[guest][ref]
		return ok
	}

	ka.mu.Lock()
	ka.delCode = 409
	ka.delBody = map[string]any{"error": map[string]any{"code": "image_in_use", "message": "a room on this hotel runs from this image"}}
	ka.mu.Unlock()
	if status, _ := tc.call(t, "key1", "DELETE", "/v1/images/alpine:3.20?hotel=a", nil); status != 409 {
		t.Fatalf("refusal: %d", status)
	}
	if !wants("g1", "docker.io/library/alpine:3.20") {
		t.Fatalf("a refused delete dropped the replay")
	}

	ka.mu.Lock()
	ka.delCode, ka.delBody = 0, nil
	ka.mu.Unlock()
	if status, _ := tc.call(t, "key1", "DELETE", "/v1/images/alpine:3.20?hotel=a", nil); status != 200 {
		t.Fatalf("delete: %d", status)
	}
	if wants("g1", "docker.io/library/alpine:3.20") {
		t.Fatalf("a delete that went through kept the ref for the replay")
	}
	if !wants("g1", "busybox:1") || !wants("g2", "alpine:3.20") {
		t.Fatalf("the delete dropped another ref or another guest's replay")
	}
	tc.b.mu.Lock()
	pinned, warm := len(h.guestPinned["g1"]), len(h.guestWarm["g1"])
	tc.b.mu.Unlock()
	if pinned != 0 || warm != 0 {
		t.Fatalf("pin or warm marks kept: %d %d", pinned, warm)
	}

	// The hotel no longer has it (404): the replay is dropped as well.
	tc.b.mu.Lock()
	h.guestWant["g1"]["alpine:3.20"] = now
	tc.b.mu.Unlock()
	ka.mu.Lock()
	ka.delCode = 404
	ka.delBody = map[string]any{"error": map[string]any{"code": "image_not_found", "message": "none"}}
	ka.mu.Unlock()
	if status, _ := tc.call(t, "key1", "DELETE", "/v1/images/docker.io/library/alpine:3.20?hotel=a", nil); status != 404 {
		t.Fatalf("missing: %d", status)
	}
	if wants("g1", "alpine:3.20") {
		t.Fatalf("a 404 kept the ref for the replay")
	}
}

func TestNormalizeImageRefMatchesDocker(t *testing.T) {
	d := "sha256:" + strings.Repeat("ab", 32)
	for raw, want := range map[string]string{
		"alpine:3.20":                         "docker.io/library/alpine:3.20",
		"docker.io/library/alpine:3.20":       "docker.io/library/alpine:3.20",
		"index.docker.io/library/alpine:3.20": "docker.io/library/alpine:3.20",
		"library/alpine:3.20":                 "docker.io/library/alpine:3.20",
		"alpine":                              "docker.io/library/alpine:latest",
		"acme/x:1":                            "docker.io/acme/x:1",
		"ghcr.io/acme/x:1":                    "ghcr.io/acme/x:1",
		"localhost:5000/x":                    "localhost:5000/x:latest",
		"alpine@" + d:                         "docker.io/library/alpine@" + d,
		d:                                     d,
	} {
		if got := normalizeImageRef(raw); got != want {
			t.Errorf("normalizeImageRef(%q) = %q, want %q", raw, got, want)
		}
	}
}

// A delete by the image id, or by one of the image's two tags, forgets every
// name the hotel says went with it (its 200 body's "names" and "image_id"),
// so the other tag is not pulled or pinned again by a replay or a refill.
func TestImageDeleteByIDOrOneTagForgetsEveryName(t *testing.T) {
	const id = "sha256:" + "ab0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd"
	for _, ref := range []string{id, "alpine:3.20"} {
		t.Run(ref[:6], func(t *testing.T) {
			tc := newChain(t)
			ka := newKitHotel(t, tc, "a")
			h := tc.b.hotelByID("a")
			now := time.Now()
			tc.b.mu.Lock()
			h.guestWant = map[string]map[string]time.Time{
				"g1": {"alpine:3.20": now, "mirror.local/alpine:3.20": now, id: now, "busybox:1": now},
			}
			h.guestPinned = map[string]map[string]bool{"g1": {"alpine:3.20": true, "mirror.local/alpine:3.20": true}}
			h.guestWarm = map[string]map[string]bool{"g1": {"docker.io/library/alpine:3.20": true, "mirror.local/alpine:3.20": true}}
			tc.b.mu.Unlock()
			ka.mu.Lock()
			ka.delBody = map[string]any{
				"ref": ref, "image_id": id, "removed": true, "freed_bytes": 7,
				"names": []string{"alpine:3.20", "mirror.local/alpine:3.20", "alpine@sha256:" + strings.Repeat("cd", 32)},
			}
			ka.delCode = 200
			ka.mu.Unlock()
			if status, doc := tc.call(t, "key1", "DELETE", "/v1/images/"+ref+"?hotel=a", nil); status != 200 {
				t.Fatalf("delete: %d %v", status, doc)
			}
			tc.b.mu.Lock()
			defer tc.b.mu.Unlock()
			if len(h.guestWant["g1"]) != 1 || !h.guestWant["g1"]["busybox:1"].Equal(now) {
				t.Fatalf("replay list kept a name of the deleted image or lost another: %v", h.guestWant["g1"])
			}
			if len(h.guestPinned["g1"]) != 0 || len(h.guestWarm["g1"]) != 0 {
				t.Fatalf("pin or warm marks kept: %v %v", h.guestPinned["g1"], h.guestWarm["g1"])
			}
		})
	}
}

// An older hotel's 200 body has no "names": the ref alone is forgotten.
func TestImageDeleteWithoutNamesForgetsTheRefOnly(t *testing.T) {
	tc := newChain(t)
	newKitHotel(t, tc, "a")
	h := tc.b.hotelByID("a")
	now := time.Now()
	tc.b.mu.Lock()
	h.guestWant = map[string]map[string]time.Time{"g1": {"alpine:3.20": now, "mirror.local/alpine:3.20": now}}
	tc.b.mu.Unlock()
	if status, _ := tc.call(t, "key1", "DELETE", "/v1/images/alpine:3.20?hotel=a", nil); status != 200 {
		t.Fatalf("delete: %d", status)
	}
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	if _, ok := h.guestWant["g1"]["mirror.local/alpine:3.20"]; !ok || len(h.guestWant["g1"]) != 1 {
		t.Fatalf("old hotel body: %v", h.guestWant["g1"])
	}
}
