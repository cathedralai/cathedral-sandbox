package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Hotel dedications (dedications.go, AB#1180 P2). Hotels "a", "b", "c" (free),
// "nc-sealed" (const's by name), "chi-ur-2" (reserved for urnetwork by the
// config file) and "miner-x" (a miner hotel by id); guests g1, g2, urnetwork
// and const; a state_dir. Every hotel serves workspaces (wsHotel).

const dedID = "ded-0123abcd"

func newDedChain(t *testing.T) *wsChain {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "hotel.key")
	if err := os.WriteFile(key, []byte("hotel-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	wc := &wsChain{testChain: &testChain{hotels: map[string]*fakeHotel{}}, ws: map[string]*wsHotel{}}
	cfg := config{StateDir: filepath.Join(dir, "state"), InsecureCookie: true, OperatorKeySHA256: sha("operator-key"), MinerEnrollKeySHA256: sha("enroller-key"),
		OperatorReadKeySHA256: sha("reader-key"), Guests: []guestConfig{
			{ID: "g1", KeySHA256: sha("key1"), ViewTokenSHA256: sha("view1")},
			{ID: "g2", KeySHA256: sha("key2")},
			{ID: "urnetwork", KeySHA256: sha("key-ur")},
			{ID: "const", KeySHA256: sha("key-const")},
		}}
	for _, id := range []string{"a", "b", "c", "nc-sealed", "chi-ur-2", "miner-x"} {
		f := &fakeHotel{t: t, snaps: map[string]map[string]any{}}
		wh := &wsHotel{fakeHotel: f, ws: map[string]map[string]bool{}}
		hs := httptest.NewServer(wh)
		t.Cleanup(hs.Close)
		wc.hotels[id] = f
		wc.ws[id] = wh
		hc := hotelConfig{ID: id, Name: id, API: hs.URL, Health: hs.URL, KeyFile: key, Concurrency: 4, Sealed: true, SealedAdmission: sealedAdmissionOff,
			Threads: 32, RAMGiB: 256}
		if id == "chi-ur-2" {
			hc.ReservedFor = "urnetwork"
		}
		cfg.Hotels = append(cfg.Hotels, hc)
	}
	raw, _ := json.Marshal(cfg)
	wc.cfgPath = filepath.Join(dir, "config.json")
	if err := os.WriteFile(wc.cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	wc.restart(t) // start plus one room list per hotel: room counts known
	return wc
}

func dedPost(t *testing.T, tc *wsChain, body map[string]any) (int, map[string]any) {
	t.Helper()
	return tc.call(t, "operator-key", "POST", "/v1/broker/dedications", body)
}

func dedList(t *testing.T, tc *wsChain) []map[string]any {
	t.Helper()
	status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/dedications", nil)
	if status != 200 {
		t.Fatalf("list: %d %v", status, doc)
	}
	var out []map[string]any
	for _, x := range doc["dedications"].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

func dedFind(list []map[string]any, hotel string) map[string]any {
	for _, d := range list {
		if d["hotel"] == hotel {
			return d
		}
	}
	return nil
}

func TestDedicationCreateOnAFreeHotel(t *testing.T) {
	tc := newDedChain(t)
	status, doc := dedPost(t, tc, map[string]any{"hotel": "a", "client_id": dedID, "label": "Acme"})
	if status != 201 {
		t.Fatalf("create: %d %v", status, doc)
	}
	key, _ := doc["api_key"].(string)
	if !strings.HasPrefix(key, "cbg_") || len(key) < 40 || doc["guest_id"] != dedID || doc["hotel"] != "a" || doc["active"] != true {
		t.Fatalf("answer: %v", doc)
	}
	spec := doc["hotel_spec"].(map[string]any)
	if spec["id"] != "a" || spec["vcpu"] != 32.0 || spec["ram_gib"] != 256.0 || spec["slots"] != 100.0 || spec["sealed"] != true ||
		!strings.HasPrefix(spec["endpoint"].(string), "http://127.0.0.1:") {
		t.Fatalf("spec: %v", spec)
	}
	if r := tc.b.hotelByID("a").reservedFor(); r != dedID {
		t.Fatalf("reserved_for %q", r)
	}
	// The key works, reaches hotel a only, and other guests no longer reach a.
	bid := tc.room(t, key, map[string]any{"image": "alpine:3.20"})
	if !strings.HasPrefix(bid, "a.") {
		t.Fatalf("room %s not on a", bid)
	}
	for i := 0; i < 5; i++ {
		if b := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"}); strings.HasPrefix(b, "a.") {
			t.Fatalf("g1 placed on the dedicated hotel: %s", b)
		}
	}
	g := tc.b.guestByID(dedID)
	if !g.dedicated || !g.limits.DefaultSealed || !g.limits.OwnHostsOnly || !g.limits.Postpaid || g.limits.Metered ||
		len(g.limits.Hotels) != 1 || g.limits.Hotels[0] != "a" {
		t.Fatalf("guest limits %+v", g.limits)
	}
	// Hashed at rest; the key is never in the file or the list.
	raw, err := os.ReadFile(filepath.Join(tc.b.cfg.StateDir, dedicationsFile))
	if err != nil || strings.Contains(string(raw), key) || !strings.Contains(string(raw), sha(key)) {
		t.Fatalf("%s holds the key or not its hash (%v)", dedicationsFile, err)
	}
	if fi, _ := os.Stat(filepath.Join(tc.b.cfg.StateDir, dedicationsFile)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	listRaw, _ := json.Marshal(dedList(t, tc))
	if strings.Contains(string(listRaw), key) || strings.Contains(string(listRaw), sha(key)) {
		t.Fatal("the list holds the key or its hash")
	}
	d := dedFind(dedList(t, tc), "a")
	if d["source"] != "dedication" || d["state"] != "reserved" || d["rooms_in_use"] != 1.0 || d["client_id"] != dedID {
		t.Fatalf("list entry %v", d)
	}
	// Once: a second POST for the client never shows a key.
	if status, doc := dedPost(t, tc, map[string]any{"hotel": "b", "client_id": dedID}); status != 409 || errCode(doc) != "dedication_exists" || doc["api_key"] != nil {
		t.Fatalf("second create: %d %v", status, doc)
	}
	// The guest's hotel list cannot be widened by the guest PATCH.
	if status, doc := tc.call(t, "operator-key", "PATCH", "/v1/broker/guests/"+dedID, map[string]any{"hotels": []string{"a", "b"}}); status != 409 || errCode(doc) != "dedicated_guest" {
		t.Fatalf("guest PATCH: %d %v", status, doc)
	}
}

func TestDedicationRefusals(t *testing.T) {
	tc := newDedChain(t)
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	if status, doc := patchHotelDoc(t, tc.testChain, "c", map[string]any{"reserved_for": "g2"}); status != 200 {
		t.Fatalf("reserve c: %d %v", status, doc)
	}
	cases := []struct {
		body map[string]any
		code string
	}{
		{map[string]any{"hotel": "b", "client_id": dedID}, "hotel_busy"},
		{map[string]any{"hotel": "c", "client_id": dedID}, "hotel_reserved"},
		{map[string]any{"hotel": "chi-ur-2", "client_id": dedID}, "hotel_reserved"},
		{map[string]any{"hotel": "chi-ur-2", "client_id": dedID, "force_const": true}, "hotel_reserved"},
		{map[string]any{"hotel": "nc-sealed", "client_id": dedID}, "const_hotel"},
		{map[string]any{"hotel": "miner-x", "client_id": dedID}, "miner_hotel_refused"},
		{map[string]any{"hotel": "miner-x", "client_id": dedID, "force_const": true}, "miner_hotel_refused"},
	}
	for _, c := range cases {
		status, doc := dedPost(t, tc, c.body)
		if status != 409 || errCode(doc) != c.code || doc["api_key"] != nil {
			t.Fatalf("%v: %d %v, want 409 %s", c.body, status, doc, c.code)
		}
	}
	// Lent, and drained.
	ha := tc.b.hotelByID("a")
	ha.cfgMu.Lock()
	ha.cfg.LentFrom = "g2"
	ha.cfgMu.Unlock()
	if status, doc := dedPost(t, tc, map[string]any{"hotel": "a", "client_id": dedID}); status != 409 || errCode(doc) != "hotel_lent" {
		t.Fatalf("lent: %d %v", status, doc)
	}
	ha.cfgMu.Lock()
	ha.cfg.LentFrom = ""
	ha.cfg.Drain = true
	ha.cfgMu.Unlock()
	if status, doc := dedPost(t, tc, map[string]any{"hotel": "a", "client_id": dedID}); status != 409 || errCode(doc) != "hotel_drained" {
		t.Fatalf("drained: %d %v", status, doc)
	}
	// Another guest's workspace on a free hotel.
	if status, doc := tc.call(t, "key1", "POST", "/v1/workspaces", map[string]any{"name": "repo", "hotels": []string{"nc-sealed"}}); status != 201 {
		t.Fatalf("workspace: %d %v", status, doc)
	}
	if status, doc := dedPost(t, tc, map[string]any{"hotel": "nc-sealed", "client_id": dedID, "force_const": true}); status != 409 || errCode(doc) != "hotel_holds_data" {
		t.Fatalf("holds data: %d %v", status, doc)
	}
	for _, body := range []map[string]any{{"hotel": "nope", "client_id": dedID}, {"hotel": "a", "client_id": "g1"}, {"hotel": "a", "client_id": "ded-X"}, {"hotel": "a", "client_id": dedID, "extra": 1}} {
		if status, _ := dedPost(t, tc, body); status != 400 && status != 404 {
			t.Fatalf("%v: %d", body, status)
		}
	}
	// Nothing was reserved, and no dedication guest was made.
	if tc.b.guestByID(dedID) != nil || tc.b.hotelByID("b").reservedFor() != "" || tc.b.hotelByID("nc-sealed").reservedFor() != "" {
		t.Fatal("a refused POST changed something")
	}
	// const's hotel by name with force_const, once it is free.
	status, doc := tc.call(t, "key1", "DELETE", "/v1/workspaces/nc-sealed.repo", nil)
	if status != 200 && status != 204 {
		t.Fatalf("workspace delete: %d %v", status, doc)
	}
	if status, doc := dedPost(t, tc, map[string]any{"hotel": "nc-sealed", "client_id": dedID, "force_const": true}); status != 201 || doc["forced_const"] != true {
		t.Fatalf("forced const: %d %v", status, doc)
	}
}

func TestDedicationSurvivesARestart(t *testing.T) {
	tc := newDedChain(t)
	_, doc := dedPost(t, tc, map[string]any{"hotel": "a", "client_id": dedID})
	key := doc["api_key"].(string)
	tc.restart(t)
	if r := tc.b.hotelByID("a").reservedFor(); r != dedID {
		t.Fatalf("reserved_for after restart %q", r)
	}
	if status, _ := tc.call(t, key, "GET", "/v1/sandboxes", nil); status != 200 {
		t.Fatalf("key after restart: %d", status)
	}
	if d := dedFind(dedList(t, tc), "a"); d == nil || d["active"] != true || d["source"] != "dedication" {
		t.Fatalf("list after restart: %v", d)
	}
}

func TestDedicationDeleteRefusedWhileTheClientHasRoomsOrWorkspaces(t *testing.T) {
	tc := newDedChain(t)
	_, doc := dedPost(t, tc, map[string]any{"hotel": "a", "client_id": dedID})
	key := doc["api_key"].(string)
	tc.room(t, key, map[string]any{"image": "alpine:3.20"})
	if status, doc := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/"+dedID, nil); status != 409 || errCode(doc) != "client_busy" {
		t.Fatalf("delete with a room: %d %v", status, doc)
	}
	// The key works again after a refused DELETE.
	if status, _ := tc.call(t, key, "GET", "/v1/sandboxes", nil); status != 200 {
		t.Fatalf("key after refused delete: %d", status)
	}
	// A second client on hotel b with a workspace and no room.
	const dedID2 = "ded-4567efgh"
	_, doc = dedPost(t, tc, map[string]any{"hotel": "b", "client_id": dedID2})
	key2 := doc["api_key"].(string)
	if status, doc := tc.call(t, key2, "POST", "/v1/workspaces", map[string]any{"name": "data", "hotels": []string{"b"}}); status != 201 {
		t.Fatalf("workspace: %d %v", status, doc)
	}
	if status, doc := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/"+dedID2, nil); status != 409 || errCode(doc) != "client_holds_data" {
		t.Fatalf("delete with a workspace: %d %v", status, doc)
	}
	if status, _ := tc.call(t, key, "GET", "/v1/sandboxes", nil); status != 200 {
		t.Fatalf("key after refused delete: %d", status)
	}
	if r := tc.b.hotelByID("a").reservedFor(); r != dedID {
		t.Fatalf("reservation changed by a refused delete: %q", r)
	}
	// Workspace unanswered: refused, not read as 0.
	if status, _ := tc.call(t, key2, "GET", "/v1/sandboxes", nil); status != 200 {
		t.Fatalf("key2 after refused delete: %d", status)
	}
	tc.ws["b"].wmu.Lock()
	tc.ws["b"].failFor = dedID2
	tc.ws["b"].wmu.Unlock()
	if status, doc := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/"+dedID2, nil); status != 409 || errCode(doc) != "holdings_unknown" {
		t.Fatalf("delete with no answer: %d %v", status, doc)
	}
}

func TestDedicationDeleteWhenEmpty(t *testing.T) {
	tc := newDedChain(t)
	_, doc := dedPost(t, tc, map[string]any{"hotel": "a", "client_id": dedID})
	key := doc["api_key"].(string)
	status, doc := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/"+dedID, nil)
	if status != 200 || doc["active"] != false || doc["needs_reseal"] != true || doc["ended_at"] == nil {
		t.Fatalf("delete: %d %v", status, doc)
	}
	if status, _ := tc.call(t, key, "GET", "/v1/sandboxes", nil); status != 401 {
		t.Fatalf("key after the end: %d", status)
	}
	h := tc.b.hotelByID("a")
	if h.reservedFor() != "" || !h.drain() {
		t.Fatalf("hotel after the end: reserved_for %q drain %v", h.reservedFor(), h.drain())
	}
	_, hd := tc.call(t, "operator-key", "GET", "/v1/broker/hotels", nil)
	for _, x := range hd["hotels"].([]any) {
		if row := x.(map[string]any); row["id"] == "a" && (row["needs_reseal"] != true || row["dedicated_to"] != nil) {
			t.Fatalf("operator hotel row %v", row)
		}
	}
	// A restart keeps the end: no key, released, drained.
	tc.restart(t)
	h = tc.b.hotelByID("a")
	if status, _ := tc.call(t, key, "GET", "/v1/sandboxes", nil); status != 401 || h.reservedFor() != "" || !h.drain() {
		t.Fatalf("after restart: key %d reserved_for %q drain %v", status, h.reservedFor(), h.drain())
	}
	if d := dedFind(dedList(t, tc), "a"); d == nil || d["state"] != "ended" {
		t.Fatalf("list after end: %v", d)
	}
	// Again: the end is done; 200 with the same view.
	if status, _ := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/"+dedID, nil); status != 200 {
		t.Fatalf("second delete: %d", status)
	}
	if status, _ := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/ded-nobody1", nil); status != 404 {
		t.Fatalf("unknown delete: %d", status)
	}
}

func TestDedicationRoutesNeedTheOperatorKey(t *testing.T) {
	tc := newDedChain(t)
	for _, key := range []string{"key1", "enroller-key", "reader-key", "nope"} {
		for _, c := range []struct{ method, path string }{
			{"GET", "/v1/broker/dedications"}, {"POST", "/v1/broker/dedications"}, {"POST", "/v1/broker/dedications/adopt"},
			{"DELETE", "/v1/broker/dedications/" + dedID},
		} {
			status, _ := tc.call(t, key, c.method, c.path, map[string]any{"hotel": "a", "client_id": dedID})
			if status != 401 && status != 403 {
				t.Fatalf("%s %s with %s: %d", c.method, c.path, key, status)
			}
		}
	}
	if tc.b.hotelByID("a").reservedFor() != "" {
		t.Fatal("a non-operator call reserved a hotel")
	}
	// GET /v1/broker/hotels: the operator sees every hotel with its owner; a
	// guest key keeps its own view.
	status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/hotels", nil)
	rows := doc["hotels"].([]any)
	if status != 200 || len(rows) != 6 {
		t.Fatalf("operator hotels: %d %v", status, doc)
	}
	for _, x := range rows {
		row := x.(map[string]any)
		for _, f := range []string{"reserved_for", "lent_from", "miner_hotkey", "runtime", "source", "slots", "rooms_in_use", "free_rooms", "admission", "up", "threads", "ram_gib", "dedicated_to"} {
			if _, ok := row[f]; !ok {
				t.Fatalf("row %v has no %s", row["id"], f)
			}
		}
		if row["id"] == "chi-ur-2" && (row["reserved_for"] != "urnetwork" || row["dedicated_to"] != "urnetwork" || row["dedication_source"] != "config") {
			t.Fatalf("chi-ur-2 row %v", row)
		}
	}
	_, gdoc := tc.call(t, "key1", "GET", "/v1/broker/hotels", nil)
	for _, x := range gdoc["hotels"].([]any) {
		if row := x.(map[string]any); row["id"] == "chi-ur-2" || row["reserved_for"] != nil {
			t.Fatalf("guest view shows another guest's hotel or owner: %v", row)
		}
	}
}

func TestDedicationListsAndAdoptsHandMadeReservations(t *testing.T) {
	tc := newDedChain(t)
	if status, doc := patchHotelDoc(t, tc.testChain, "nc-sealed", map[string]any{"reserved_for": "const"}); status != 200 {
		t.Fatalf("reserve nc-sealed: %d %v", status, doc)
	}
	hc := tc.b.hotelByID("c") // lent from urnetwork to the pool, like chi-ur
	hc.cfgMu.Lock()
	hc.cfg.LentFrom = "urnetwork"
	hc.cfgMu.Unlock()
	list := dedList(t, tc)
	for _, c := range []struct{ hotel, client, state string }{{"nc-sealed", "const", "reserved"}, {"chi-ur-2", "urnetwork", "reserved"}, {"c", "urnetwork", "lent_to_pool"}} {
		d := dedFind(list, c.hotel)
		if d == nil || d["client_id"] != c.client || d["source"] != "config" || d["state"] != c.state || d["adopted"] != false {
			t.Fatalf("%s: %v", c.hotel, d)
		}
	}
	if dedFind(list, "a") != nil {
		t.Fatal("a pool hotel is listed")
	}
	// Adopt const's hotel: a record only. No key, no guest, no reservation change.
	before := getHotelDoc(t, tc.testChain, "nc-sealed")
	guests := len(tc.b.guests)
	keys := len(tc.b.currentKeysLocked())
	status, doc := tc.call(t, "operator-key", "POST", "/v1/broker/dedications/adopt", map[string]any{"hotel": "nc-sealed", "label": "const box 1"})
	if status != 201 || doc["guest_id"] != "const" || doc["source"] != "config" || doc["adopted"] != true || doc["api_key"] != nil {
		t.Fatalf("adopt: %d %v", status, doc)
	}
	after := getHotelDoc(t, tc.testChain, "nc-sealed")
	if before["reserved_for"] != after["reserved_for"] || before["reservation_generation"] != after["reservation_generation"] ||
		before["reservation_ref"] != after["reservation_ref"] || before["drain"] != after["drain"] {
		t.Fatalf("adopt changed the hotel: %v -> %v", before, after)
	}
	if len(tc.b.guests) != guests || len(tc.b.currentKeysLocked()) != keys {
		t.Fatal("adopt made a guest or a key")
	}
	if status, doc := tc.call(t, "operator-key", "POST", "/v1/broker/dedications/adopt", map[string]any{"hotel": "nc-sealed"}); status != 409 || errCode(doc) != "already_adopted" {
		t.Fatalf("adopt again: %d %v", status, doc)
	}
	if status, doc := tc.call(t, "operator-key", "POST", "/v1/broker/dedications/adopt", map[string]any{"hotel": "a"}); status != 409 || errCode(doc) != "hotel_not_reserved" {
		t.Fatalf("adopt a pool hotel: %d %v", status, doc)
	}
	// Never ended here: const's reservation stays.
	if status, _ := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/const", nil); status != 404 {
		t.Fatalf("delete const: %d", status)
	}
	tc.restart(t)
	if r := tc.b.hotelByID("nc-sealed").reservedFor(); r != "const" {
		t.Fatalf("const's reservation after restart: %q", r)
	}
	if d := dedFind(dedList(t, tc), "nc-sealed"); d == nil || d["adopted"] != true || d["label"] != "const box 1" || d["state"] != "reserved" {
		t.Fatalf("adopted after restart: %v", d)
	}
}
