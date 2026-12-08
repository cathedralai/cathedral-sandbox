package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// refusals answers creates per hotel id with a set status and body; a hotel
// not in the map lets the create through. It counts the creates each got.
type refusals struct {
	mu   sync.Mutex
	by   map[string]refusalAnswer
	seen map[string]int
	hang chan struct{}            // closed at the test's end: a hotel set to hangStatus waits for it
	slow map[string]time.Duration // a hotel takes this long before it answers a create (a cold pull)
}

// hangStatus makes a hotel take a create and never answer it (until the test ends).
const hangStatus = -1

type refusalAnswer struct {
	status int
	body   any
}

func (rf *refusals) set(id string, status int, body any) {
	rf.mu.Lock()
	defer rf.mu.Unlock()
	if status == 0 {
		delete(rf.by, id)
		return
	}
	rf.by[id] = refusalAnswer{status, body}
}

func (rf *refusals) tried() map[string]int {
	rf.mu.Lock()
	defer rf.mu.Unlock()
	out := map[string]int{}
	for k, v := range rf.seen {
		out[k] = v
	}
	return out
}

func (rf *refusals) wrap(id string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sandboxes" && r.Method == "POST" {
			rf.mu.Lock()
			rf.seen[id]++
			a, ok := rf.by[id]
			d := rf.slow[id]
			rf.mu.Unlock()
			if d > 0 {
				select {
				case <-time.After(d):
				case <-rf.hang:
					return
				case <-r.Context().Done():
					return
				}
			}
			if ok && a.status == hangStatus {
				select {
				case <-rf.hang:
				case <-r.Context().Done():
				}
				return
			}
			if ok {
				w.Header().Set("Content-Type", "application/json")
				if a.status == 429 {
					w.Header().Set("Retry-After", "1")
				}
				w.WriteHeader(a.status)
				_ = json.NewEncoder(w).Encode(a.body)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

var fiveHotels = []string{"a", "b", "c", "d", "e"}

// honestChain is a broker over fake sealed hotels ids, each behind rf, with
// guest g1 (key1) honest_refusals as given.
func honestChain(t *testing.T, ids []string, rf *refusals, honest bool) *testChain {
	return honestChainBudget(t, ids, rf, honest, 0)
}

// honestChainBudget is honestChain with create_budget_seconds.
func honestChainBudget(t *testing.T, ids []string, rf *refusals, honest bool, budget float64) *testChain {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "hotel.key")
	if err := os.WriteFile(key, []byte("hotel-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	tc := &testChain{hotels: map[string]*fakeHotel{}}
	g1 := guestConfig{ID: "g1", KeySHA256: sha("key1")}
	g1.HonestRefusals = honest
	cfg := config{OperatorKeySHA256: sha("operator-key"), InsecureCookie: true, Guests: []guestConfig{g1}, CreateBudgetSeconds: budget}
	for _, id := range ids {
		f := &fakeHotel{t: t, snaps: map[string]map[string]any{}}
		hs := httptest.NewServer(rf.wrap(id, f))
		t.Cleanup(hs.Close)
		tc.hotels[id] = f
		cfg.Hotels = append(cfg.Hotels, hotelConfig{ID: id, Name: id, API: hs.URL, Health: hs.URL, KeyFile: key, Concurrency: 4, Sealed: true, SealedAdmission: sealedAdmissionOff})
	}
	raw, _ := json.Marshal(cfg)
	tc.cfgPath = filepath.Join(dir, "config.json")
	if err := os.WriteFile(tc.cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	tc.start(t)
	// Registered last, so it runs first: the hanging hotels answer before
	// their servers close (Close waits for every open request).
	t.Cleanup(func() { close(rf.hang) })
	return tc
}

func newRefusals() *refusals {
	return &refusals{by: map[string]refusalAnswer{}, seen: map[string]int{}, hang: make(chan struct{}), slow: map[string]time.Duration{}}
}

func full429() any {
	return map[string]any{"error": map[string]any{"code": "quota_exhausted", "message": "project quota exhausted"}}
}

func refusalOf(t *testing.T, doc map[string]any) (string, bool, map[string]any) {
	t.Helper()
	r, ok := doc["refusal"].(map[string]any)
	if !ok {
		t.Fatalf("no refusal object in %v", doc)
	}
	reason, _ := r["reason"].(string)
	sold, _ := r["sold_out"].(bool)
	hotels, _ := r["hotels"].(map[string]any)
	return reason, sold, hotels
}

// With honest_refusals off a create tries 3 hotels and answers the last
// refusal as it is (no refusal object): today's answer, byte for byte in its
// fields. With it on, the same create tries all five hotels, and the answer
// keeps its status and error.code and adds the refusal: sold out, no slots.
func TestHonestRefusalsTryEveryHotelThenSaySoldOut(t *testing.T) {
	for _, honest := range []bool{false, true} {
		rf := newRefusals()
		for _, id := range fiveHotels {
			rf.set(id, 429, full429())
		}
		tc := honestChain(t, fiveHotels, rf, honest)
		status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
		if status != 429 || errCode(doc) != "quota_exhausted" {
			t.Fatalf("honest %v: got %d %v, want the hotel's 429 quota_exhausted", honest, status, doc)
		}
		tried := rf.tried()
		if !honest {
			if len(tried) != 3 {
				t.Fatalf("honest off tried %d hotels (%v), want 3 as before", len(tried), tried)
			}
			if _, ok := doc["refusal"]; ok {
				t.Fatalf("honest off added a refusal object: %v", doc)
			}
			continue
		}
		if len(tried) != 5 {
			t.Fatalf("honest on tried %d hotels (%v), want all 5", len(tried), tried)
		}
		reason, sold, hotels := refusalOf(t, doc)
		if reason != refusalNoSlots || !sold || hotels[refusalNoSlots] != float64(5) {
			t.Fatalf("refusal = %v %v %v, want no_slots, sold out, 5 hotels", reason, sold, hotels)
		}
	}
}

// Four hotels refuse and the fifth takes the room: honest_refusals finds it
// every time.
func TestHonestRefusalsFindTheLastFreeHotel(t *testing.T) {
	rf := newRefusals()
	for _, id := range fiveHotels[:4] {
		rf.set(id, 429, full429())
	}
	tc := honestChain(t, fiveHotels, rf, true)
	for i := 0; i < 5; i++ {
		for _, id := range fiveHotels {
			setHotel(tc, id, func(h *hotel) { h.backoffUntil = time.Time{} })
		}
		status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
		if status != 202 || doc["hotel"] != "e" {
			t.Fatalf("round %d: got %d %v, want a room on e", i, status, doc)
		}
	}
}

// One hotel fails with a 5xx and the others are full: not sold out. The
// reason is the fault, and the status and error.code stay the last hotel's.
func TestHonestRefusalsAFaultIsNeverSoldOut(t *testing.T) {
	rf := newRefusals()
	rf.set("a", 500, map[string]any{"error": map[string]any{"code": "internal", "message": "boom"}})
	for _, id := range fiveHotels[1:] {
		rf.set(id, 429, full429())
	}
	tc := honestChain(t, fiveHotels, rf, true)
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 429 && status != 500 {
		t.Fatalf("got %d %v", status, doc)
	}
	reason, sold, hotels := refusalOf(t, doc)
	if reason != refusalHotelError || sold || hotels[refusalHotelError] != float64(1) || hotels[refusalNoSlots] != float64(4) {
		t.Fatalf("refusal = %v %v %v, want hotel_error, not sold out, 1 + 4", reason, sold, hotels)
	}
}

// No hotel tried: one is down and the others have no slot left. The broker's
// own 503 hotels_unavailable keeps its code and reason counts, and the
// refusal names the down hotel, not capacity.
func TestHonestRefusalsDownHotelIsNotSoldOut(t *testing.T) {
	rf := newRefusals()
	tc := honestChain(t, fiveHotels, rf, true)
	setHotel(tc, "a", func(h *hotel) { h.ok = false })
	for _, id := range fiveHotels[1:] {
		setHotel(tc, id, func(h *hotel) { h.slots = 0 })
	}
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 503 || errCode(doc) != "hotels_unavailable" || doc["reason"] == nil {
		t.Fatalf("got %d %v, want the 503 hotels_unavailable with its reason counts", status, doc)
	}
	reason, sold, hotels := refusalOf(t, doc)
	if reason != refusalHotelUnreachable || sold || hotels[refusalNoSlots] != float64(4) {
		t.Fatalf("refusal = %v %v %v", reason, sold, hotels)
	}
	// Positive control: with the down hotel full too, it is sold out.
	setHotel(tc, "a", func(h *hotel) { h.ok, h.slots = true, 0 })
	status, doc = tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	reason, sold, _ = refusalOf(t, doc)
	if status != 429 || errCode(doc) != "no_free_rooms" || reason != refusalNoSlots || !sold {
		t.Fatalf("all full: got %d %v", status, doc)
	}
}

// Every hotel at its disk line: 429 disk_sold_out as before, with the
// refusal disk_full and sold out.
func TestHonestRefusalsDiskLine(t *testing.T) {
	rf := newRefusals()
	tc := honestChain(t, fiveHotels, rf, true)
	line, used := 86.0, 90.0
	for _, id := range fiveHotels {
		setHotel(tc, id, func(h *hotel) { h.cfg.DiskAdmitUsedPct, h.roomDataPct = &line, &used })
	}
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 429 || errCode(doc) != "disk_sold_out" {
		t.Fatalf("got %d %v", status, doc)
	}
	reason, sold, hotels := refusalOf(t, doc)
	if reason != refusalDiskFull || !sold || hotels[refusalDiskFull] != float64(5) {
		t.Fatalf("refusal = %v %v %v", reason, sold, hotels)
	}
}

// A hotel at its disk line is not counted free in the stats (AB#1104):
// disk_full true and free_rooms 0, every older field as before.
func TestStatsShowTheDiskLine(t *testing.T) {
	rf := newRefusals()
	tc := honestChain(t, fiveHotels, rf, false)
	line, used := 86.0, 90.0
	setHotel(tc, "a", func(h *hotel) { h.cfg.DiskAdmitUsedPct, h.roomDataPct = &line, &used })
	status, doc := tc.call(t, "key1", "GET", "/v1/broker/stats", nil)
	if status != 200 {
		t.Fatalf("stats %d %v", status, doc)
	}
	rows, _ := doc["hotels"].([]any)
	seen := 0
	for _, r := range rows {
		row := r.(map[string]any)
		if _, ok := row["slots"]; !ok {
			t.Fatalf("row lost slots: %v", row)
		}
		switch row["id"] {
		case "a":
			seen++
			if row["disk_full"] != true || row["free_rooms"] != float64(0) {
				t.Fatalf("hotel a over its line: %v", row)
			}
		case "b":
			seen++
			if row["disk_full"] != nil || row["free_rooms"] != float64(100) {
				t.Fatalf("hotel b with no disk reading: disk_full %v free_rooms %v", row["disk_full"], row["free_rooms"])
			}
		}
	}
	if seen != 2 {
		t.Fatalf("rows %v", rows)
	}
}

// A PATCH turns honest_refusals on and off live, and the guest view shows it
// only while on.
func TestHonestRefusalsPatch(t *testing.T) {
	rf := newRefusals()
	tc := honestChain(t, fiveHotels, rf, false)
	status, doc := tc.call(t, "operator-key", "PATCH", "/v1/broker/guests/g1", map[string]any{"honest_refusals": true})
	if status != 200 || doc["honest_refusals"] != true || !tc.b.guests["g1"].limits.HonestRefusals {
		t.Fatalf("PATCH on: %d %v", status, doc)
	}
	status, doc = tc.call(t, "operator-key", "PATCH", "/v1/broker/guests/g1", map[string]any{"honest_refusals": false})
	if _, shown := doc["honest_refusals"]; status != 200 || shown || tc.b.guests["g1"].limits.HonestRefusals {
		t.Fatalf("PATCH off: %d %v", status, doc)
	}
}

// A config reload applies honest_refusals live.
func TestReloadAppliesHonestRefusalsLive(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	g1 := rg.b.guestByID("g1")
	c.Guests[0].HonestRefusals = true
	if code, doc := rg.reload(c, "operator-key"); code != 200 || !g1.limits.HonestRefusals {
		t.Fatalf("reload %d %v, flag %v", code, doc, g1.limits.HonestRefusals)
	}
}

func TestHotelRefusalReason(t *testing.T) {
	body := func(code string) []byte {
		raw, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": "m"}})
		return raw
	}
	for _, c := range []struct {
		status int
		body   []byte
		err    error
		want   string
	}{
		{0, nil, errors.New("dial"), refusalHotelUnreachable},
		{429, body("quota_exhausted"), nil, refusalNoSlots},
		{429, body("key_subquota_exhausted"), nil, refusalNoSlots},
		{429, body("disk_sold_out"), nil, refusalDiskFull},
		{507, body("image_store_full"), nil, refusalDiskFull},
		{503, body("mem_quota_full"), nil, refusalMemory},
		{502, body("image_pull_failed"), nil, refusalImagePullFailed},
		{504, body("docker_timeout"), nil, refusalHotelError},
		{503, body("runtime_unavailable"), nil, refusalHotelError},
		{500, []byte("not json"), nil, refusalHotelError},
	} {
		if got := hotelRefusalReason(c.status, c.body, c.err); got != c.want {
			t.Errorf("%d %s %v: %s, want %s", c.status, c.body, c.err, got, c.want)
		}
	}
}

func TestRefusalFromCounts(t *testing.T) {
	for _, c := range []struct {
		counts map[string]int
		reason string
		sold   bool
	}{
		{map[string]int{}, "no_matching_hotel", false},
		{map[string]int{refusalNoSlots: 3}, refusalNoSlots, true},
		{map[string]int{refusalNoSlots: 3, refusalMemory: 1}, refusalMemory, true},
		{map[string]int{refusalNoSlots: 1, refusalDiskFull: 2, refusalMemory: 1}, refusalDiskFull, true},
		{map[string]int{refusalNoSlots: 7, refusalHotelUnreachable: 1}, refusalHotelUnreachable, false},
		{map[string]int{refusalHotelsUpdating: 1, refusalNoSlots: 2}, refusalHotelsUpdating, false},
		{map[string]int{refusalNotTried: 1, refusalNoSlots: 2}, refusalNotTried, false},
		{map[string]int{refusalCreateTimeout: 1, refusalNoSlots: 2}, refusalCreateTimeout, false},
		{map[string]int{"something_new": 1}, refusalHotelError, false},
	} {
		r := refusalFromCounts(c.counts)
		if r["reason"] != c.reason || r["sold_out"] != c.sold {
			t.Errorf("%v: %v %v, want %s %v", c.counts, r["reason"], r["sold_out"], c.reason, c.sold)
		}
	}
}

// withRefusal never touches a 2xx or a 4xx other than 429, copies a broker
// document, and keeps every field of a hotel's JSON body.
func TestWithRefusalKeepsTheAnswer(t *testing.T) {
	ref := map[string]any{"reason": refusalNoSlots, "sold_out": true, "hotels": map[string]int{}}
	for _, s := range []int{202, 400, 409} {
		r := createResult{status: s, doc: errDoc("x", "y")}
		if out := withRefusal(r, ref); out.doc["refusal"] != nil {
			t.Fatalf("%d got a refusal", s)
		}
	}
	orig := errDoc("no_free_rooms", "full")
	out := withRefusal(createResult{status: 429, doc: orig}, ref)
	if out.doc["refusal"] == nil || orig["refusal"] != nil {
		t.Fatalf("doc not copied: out %v orig %v", out.doc, orig)
	}
	body := []byte(`{"error":{"code":"docker_timeout","message":"m"},"retry_after":30}`)
	out = withRefusal(createResult{status: 504, body: body}, ref)
	var got map[string]any
	if err := json.Unmarshal(out.body, &got); err != nil || errCode(got) != "docker_timeout" || got["retry_after"] != float64(30) || got["refusal"] == nil {
		t.Fatalf("hotel body: %s (%v)", out.body, err)
	}
	out = withRefusal(createResult{status: 502, body: []byte("<html>bad gateway</html>")}, ref)
	if string(out.body) != "<html>bad gateway</html>" {
		t.Fatalf("a non-JSON body changed: %s", out.body)
	}
}

var eightHotels = []string{"h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8"}

// A call already sent is never cut by the budget (Reviewbot HOLD on
// 4bf5344): hotel h1 takes longer than the whole budget and the create's own
// create_timeout_seconds, then starts the room. The create answers that room;
// no other hotel is asked, h1 is not rested, and only one room exists, so no
// late room can be adopted next to a second one.
func TestCreateBudgetNeverCutsASentCall(t *testing.T) {
	rf := newRefusals()
	rf.slow["h1"] = 2500 * time.Millisecond
	tc := honestChainBudget(t, eightHotels, rf, true, 1)
	for _, id := range eightHotels[1:] { // h1 first: every other hotel resting
		setHotel(tc, id, func(h *hotel) { h.backoffUntil = time.Now().Add(1500 * time.Millisecond) })
	}
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "create_timeout_seconds": 1})
	if status != 202 || doc["hotel"] != "h1" {
		t.Fatalf("got %d %v, want the late room on h1", status, doc)
	}
	if tried := rf.tried(); len(tried) != 1 || tried["h1"] != 1 {
		t.Fatalf("tried %v, want h1 only", tried)
	}
	rooms := 0
	for _, f := range tc.hotels {
		f.mu.Lock()
		rooms += len(f.rooms)
		f.mu.Unlock()
	}
	if rooms != 1 {
		t.Fatalf("%d rooms on the hotels, want 1", rooms)
	}
	setHotel(tc, "h1", func(h *hotel) {
		if time.Now().Before(h.backoffUntil) {
			t.Errorf("h1 rests after a slow answer (%s)", h.restReason)
		}
	})
}

// A cold pull inside the call (pull_outside_slot off) takes longer than the
// budget. A create that sets no create_timeout_seconds has no budget: it gets
// its room from the first hotel, the next hotel is never asked, and the slow
// hotel is not rested.
func TestCreateBudgetColdPullWithoutTimeout(t *testing.T) {
	rf := newRefusals()
	rf.slow["a"] = 2 * time.Second
	tc := honestChainBudget(t, []string{"a", "b"}, rf, true, 1)
	setHotel(tc, "b", func(h *hotel) { h.backoffUntil = time.Now().Add(time.Second) }) // a first
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 202 || doc["hotel"] != "a" {
		t.Fatalf("got %d %v, want the room on a after its cold pull", status, doc)
	}
	if tried := rf.tried(); len(tried) != 1 {
		t.Fatalf("tried %v, want a only", tried)
	}
	setHotel(tc, "a", func(h *hotel) {
		if time.Now().Before(h.backoffUntil) {
			t.Errorf("a rests after its cold pull")
		}
	})
}

// The budget decides only whether to try another hotel: h1 answers a 502
// after the budget ended, so no other hotel is asked, and the answer is 503
// create_timeout with the counts until then.
func TestCreateBudgetRunsOut(t *testing.T) {
	rf := newRefusals()
	rf.set("h1", 502, map[string]any{"error": map[string]any{"code": "bad_gateway", "message": "m"}})
	rf.slow["h1"] = 1500 * time.Millisecond
	tc := honestChainBudget(t, eightHotels, rf, true, 1)
	for _, id := range eightHotels[1:] {
		setHotel(tc, id, func(h *hotel) { h.backoffUntil = time.Now().Add(time.Second) })
	}
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "create_timeout_seconds": 60})
	if status != 503 || errCode(doc) != "create_timeout" {
		t.Fatalf("got %d %v, want 503 create_timeout", status, doc)
	}
	if tried := rf.tried(); len(tried) != 1 || tried["h1"] != 1 {
		t.Fatalf("tried %v, want h1 only", tried)
	}
	reason, sold, hotels := refusalOf(t, doc)
	if reason != refusalCreateTimeout || sold || hotels[refusalHotelError] != float64(1) {
		t.Fatalf("refusal = %v %v %v, want create_timeout with h1's hotel_error", reason, sold, hotels)
	}
}

// Hotels the broker marks resting, list-silent or draining are never called;
// the refusal counts them as hotels_unavailable.
func TestCreateBudgetNeverCallsRestingSilentOrDrainedHotels(t *testing.T) {
	rf := newRefusals()
	for _, id := range eightHotels[3:] {
		rf.set(id, 429, full429())
	}
	tc := honestChainBudget(t, eightHotels, rf, true, 4)
	setHotel(tc, "h1", func(h *hotel) { h.backoffUntil = time.Now().Add(time.Minute) })
	setHotel(tc, "h2", func(h *hotel) { h.listSilent = true })
	setHotel(tc, "h3", func(h *hotel) { h.cfg.Drain = true })
	status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 429 {
		t.Fatalf("got %d %v", status, doc)
	}
	tried := rf.tried()
	for _, id := range eightHotels[:3] {
		if tried[id] != 0 {
			t.Fatalf("hotel %s was called (%v)", id, tried)
		}
	}
	if len(tried) != 5 {
		t.Fatalf("tried %v, want the 5 open hotels", tried)
	}
	reason, sold, hotels := refusalOf(t, doc)
	if reason != refusalHotelsUpdating || sold || hotels[refusalHotelsUpdating] != float64(3) || hotels[refusalNoSlots] != float64(5) {
		t.Fatalf("refusal = %v %v %v", reason, sold, hotels)
	}
}

func TestCreateBudgetConfig(t *testing.T) {
	for _, v := range []float64{-1, maxCreateTimeoutSeconds + 1} {
		if err := validateTopConfig(config{CreateBudgetSeconds: v}); err == nil {
			t.Fatalf("create_budget_seconds %v accepted", v)
		}
	}
	b := &broker{}
	if b.createBudget() != defaultCreateBudget || defaultCreateBudget != 120*time.Second {
		t.Fatalf("default budget %s", b.createBudget())
	}
	b.cfg.CreateBudgetSeconds = 30
	if b.createBudget() != 30*time.Second {
		t.Fatalf("budget %s", b.createBudget())
	}
}
