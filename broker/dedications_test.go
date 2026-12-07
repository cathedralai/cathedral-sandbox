package main

import (
	"encoding/json"
	"fmt"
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
	return newDedChainWith(t, nil)
}

// newDedChainWith is newDedChain plus extra hotels (all free).
func newDedChainWith(t *testing.T, extra []hotelConfig) *wsChain {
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
	for _, hc := range extra {
		f := &fakeHotel{t: t, snaps: map[string]map[string]any{}}
		wh := &wsHotel{fakeHotel: f, ws: map[string]map[string]bool{}}
		hs := httptest.NewServer(wh)
		t.Cleanup(hs.Close)
		wc.hotels[hc.ID] = f
		wc.ws[hc.ID] = wh
		hc.Name, hc.API, hc.Health, hc.KeyFile, hc.Concurrency, hc.Sealed, hc.SealedAdmission = hc.ID, hs.URL, hs.URL, key, 4, true, sealedAdmissionOff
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

// Reviewbot HOLD on #1008: a repeated DELETE of an ended dedication must not
// drain the hotel once it is someone else's.
func TestDedicationRepeatedDeleteLeavesAReusedHotelAlone(t *testing.T) {
	tc := newDedChain(t)
	if status, doc := dedPost(t, tc, map[string]any{"hotel": "a", "client_id": "ded-alpha1"}); status != 201 {
		t.Fatalf("dedicate alpha: %d %v", status, doc)
	}
	if status, doc := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/ded-alpha1", nil); status != 200 {
		t.Fatalf("end alpha: %d %v", status, doc)
	}
	if !tc.b.hotelByID("a").drain() {
		t.Fatal("hotel a not drained by the end")
	}
	if status, doc := tc.call(t, "operator-key", "PATCH", "/v1/broker/hotels/a", map[string]any{"drain": false}); status != 200 {
		t.Fatalf("undrain a: %d %v", status, doc)
	}
	if status, doc := dedPost(t, tc, map[string]any{"hotel": "a", "client_id": "ded-bravo1"}); status != 201 {
		t.Fatalf("dedicate bravo: %d %v", status, doc)
	}
	if status, doc := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/ded-alpha1", nil); status != 200 || doc["active"] != false {
		t.Fatalf("repeat end alpha: %d %v", status, doc)
	}
	h := tc.b.hotelByID("a")
	if h.drain() || h.reservedFor() != "ded-bravo1" {
		t.Fatalf("hotel a after the repeat: drain %v reserved_for %q", h.drain(), h.reservedFor())
	}
	// The same after a restart (the marker is in the file), and with the
	// hotel back in the pool: a repeat never drains it again.
	tc.restart(t)
	if status, _ := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/ded-alpha1", nil); status != 200 {
		t.Fatalf("repeat after restart: %d", status)
	}
	if h := tc.b.hotelByID("a"); h.drain() || h.reservedFor() != "ded-bravo1" {
		t.Fatalf("after restart: drain %v reserved_for %q", h.drain(), h.reservedFor())
	}
	if status, doc := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/ded-bravo1", nil); status != 200 {
		t.Fatalf("end bravo: %d %v", status, doc)
	}
	if status, _ := tc.call(t, "operator-key", "PATCH", "/v1/broker/hotels/a", map[string]any{"drain": false}); status != 200 {
		t.Fatal("undrain a again")
	}
	for _, id := range []string{"ded-alpha1", "ded-bravo1"} {
		if status, _ := tc.call(t, "operator-key", "DELETE", "/v1/broker/dedications/"+id, nil); status != 200 {
			t.Fatalf("repeat end %s: %d", id, status)
		}
	}
	if h := tc.b.hotelByID("a"); h.drain() || h.reservedFor() != "" {
		t.Fatalf("pool hotel after repeats: drain %v reserved_for %q", h.drain(), h.reservedFor())
	}
}

// The API's client (polariscomputer #2526, cathedral_dedicated_plans.py,
// BrokerDedications) sends exactly these bodies and reads exactly these
// fields. Kept byte for byte with the API: change both together.
const (
	apiDedicateBody     = `{"hotel": "a", "client_id": "ded-0f1e2d3c4b5a69788796", "label": "org:7d3c1a52-0b8e-4f61-9a2d-5c4e3b2a1f00"}`
	apiDedicateBusyBody = `{"hotel": "b", "client_id": "ded-0f1e2d3c4b5a69788796", "label": "org:7d3c1a52-0b8e-4f61-9a2d-5c4e3b2a1f00"}`
	apiAdoptBody        = `{"hotel": "chi-ur-2", "label": "user:5b0c9e1d-2a3f-4c5b-8d6e-7f8091a2b3c4"}`
	apiClientID         = "ded-0f1e2d3c4b5a69788796"
)

func TestDedicationContractWithTheAPIClient(t *testing.T) {
	tc := newDedChain(t)
	op := "operator-key"
	num := func(v any) bool { f, ok := v.(float64); return ok && f >= 0 && f == float64(int64(f)) }

	// dedicate(): 201 with hotel, client_id, api_key and hotel_spec (slots,
	// vcpu, ram_gib, scratch_gib, measurement); parse_dedication.
	status, doc := tc.call(t, op, "POST", "/v1/broker/dedications", json.RawMessage(apiDedicateBody))
	if status != 201 || doc["hotel"] != "a" || doc["client_id"] != apiClientID {
		t.Fatalf("dedicate: %d %v", status, doc)
	}
	if k, _ := doc["api_key"].(string); k == "" {
		t.Fatal("no api_key in the 201")
	}
	spec, _ := doc["hotel_spec"].(map[string]any)
	if spec == nil || !num(spec["slots"]) || !num(spec["vcpu"]) || !num(spec["ram_gib"]) {
		t.Fatalf("hotel_spec: %v", spec)
	}
	for _, f := range []string{"scratch_gib", "measurement"} {
		if _, ok := spec[f]; !ok {
			t.Fatalf("hotel_spec has no %s: %v", f, spec)
		}
	}
	// A retry after a lost 201: 409 dedication_exists in the {"error":
	// {"code"}} shape, then recovered from the list (client_id, source
	// "dedication", active true, hotel).
	status, doc = tc.call(t, op, "POST", "/v1/broker/dedications", json.RawMessage(apiDedicateBody))
	if status != 409 || errCode(doc) != "dedication_exists" || doc["api_key"] != nil {
		t.Fatalf("retry: %d %v", status, doc)
	}
	var mine map[string]any
	for _, d := range dedList(t, tc) {
		if d["client_id"] == apiClientID && d["source"] == "dedication" && d["active"] == true {
			mine = d
		}
	}
	if mine == nil || mine["hotel"] != "a" {
		t.Fatalf("recovery entry: %v", mine)
	}
	if status, doc := tc.call(t, op, "POST", "/v1/broker/dedications", json.RawMessage(apiDedicateBusyBody)); status != 409 || errCode(doc) != "dedication_exists" {
		t.Fatalf("same client, other hotel: %d %v", status, doc)
	}

	// list_hotels(): {"hotels": [...]} rows with id, slots, threads, ram_gib,
	// admission, dedicated_to, dedication_source, reserved_for, lent_from.
	status, hd := tc.call(t, op, "GET", "/v1/broker/hotels", nil)
	rows, _ := hd["hotels"].([]any)
	if status != 200 || len(rows) == 0 {
		t.Fatalf("hotels: %d %v", status, hd)
	}
	seen := map[string]map[string]any{}
	for _, x := range rows {
		row := x.(map[string]any)
		for _, f := range []string{"id", "slots", "threads", "ram_gib", "admission", "dedicated_to", "dedication_source", "reserved_for", "lent_from", "rooms_in_use", "needs_reseal"} {
			if _, ok := row[f]; !ok {
				t.Fatalf("hotel row has no %s: %v", f, row)
			}
		}
		seen[row["id"].(string)] = row
	}
	if r := seen["a"]; r["dedicated_to"] != apiClientID || r["dedication_source"] != "dedication" {
		t.Fatalf("row a: %v", r)
	}
	if r := seen["chi-ur-2"]; r["dedicated_to"] != "urnetwork" || r["dedication_source"] != "config" {
		t.Fatalf("row chi-ur-2: %v", r)
	}

	// adopt(): 201 with hotel and client_id (the hand owner); a repeat is 409
	// already_adopted, recovered from the list by hotel and adopted true.
	status, doc = tc.call(t, op, "POST", "/v1/broker/dedications/adopt", json.RawMessage(apiAdoptBody))
	if status != 201 || doc["hotel"] != "chi-ur-2" || doc["client_id"] != "urnetwork" {
		t.Fatalf("adopt: %d %v", status, doc)
	}
	if status, doc := tc.call(t, op, "POST", "/v1/broker/dedications/adopt", json.RawMessage(apiAdoptBody)); status != 409 || errCode(doc) != "already_adopted" {
		t.Fatalf("adopt repeat: %d %v", status, doc)
	}
	if d := dedFind(dedList(t, tc), "chi-ur-2"); d == nil || d["adopted"] != true || d["client_id"] != "urnetwork" {
		t.Fatalf("adopted entry: %v", d)
	}

	// A client with a room on its hotel (hotel c): a retry of its POST must
	// still read dedication_exists, not hotel_busy, or the API cannot
	// recover it; its end is 409 client_busy and changes nothing.
	const busyClient = "ded-busy0001"
	_, bdoc := dedPost(t, tc, map[string]any{"hotel": "c", "client_id": busyClient, "label": "org:busy"})
	busyKey, _ := bdoc["api_key"].(string)
	tc.room(t, busyKey, map[string]any{"image": "alpine:3.20"})
	if status, doc := dedPost(t, tc, map[string]any{"hotel": "c", "client_id": busyClient, "label": "org:busy"}); status != 409 || errCode(doc) != "dedication_exists" {
		t.Fatalf("retry with a room on the hotel: %d %v", status, doc)
	}
	if status, doc := tc.call(t, op, "DELETE", "/v1/broker/dedications/"+busyClient, nil); status != 409 || errCode(doc) != "client_busy" {
		t.Fatalf("end while busy: %d %v", status, doc)
	}
	if tc.b.hotelByID("c").reservedFor() != busyClient {
		t.Fatal("a refused end changed the reservation")
	}
	// end(): DELETE by client_id; 200; a repeat (the API's retry of an
	// ending plan) is 200 too; an unknown client is 404 dedication_not_found.
	status, doc = tc.call(t, op, "DELETE", "/v1/broker/dedications/"+apiClientID, nil)
	if status != 200 || doc["active"] != false {
		t.Fatalf("end: %d %v", status, doc)
	}
	if status, _ := tc.call(t, op, "DELETE", "/v1/broker/dedications/"+apiClientID, nil); status != 200 {
		t.Fatalf("end retry: %d", status)
	}
	if status, doc := tc.call(t, op, "DELETE", "/v1/broker/dedications/ded-nobody1", nil); status != 404 || errCode(doc) != "dedication_not_found" {
		t.Fatalf("unknown end: %d %v", status, doc)
	}
}

// The shared contract file (also used by the API side, polariscomputer
// #2526): every request in it is sent as is, and every status, error code
// and field of its answers is checked against the broker. Values that only
// the hotel knows (slots, measurement) and fake keys are checked by type.
func TestDedicationContractFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "contracts", "broker_dedications_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	type exchange struct {
		Request struct {
			Method string          `json:"method"`
			Path   string          `json:"path"`
			Body   json.RawMessage `json:"body"`
		} `json:"request"`
		Response struct {
			Status int            `json:"status"`
			Body   map[string]any `json:"body"`
		} `json:"response"`
	}
	var doc struct {
		Cases []struct {
			exchange
			Name      string     `json:"name"`
			Followups []exchange `json:"followups"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	cases := map[string]int{}
	for i, c := range doc.Cases {
		cases[c.Name] = i
	}
	for _, n := range []string{"create_201", "create_replay_after_lost_reply", "delete_200", "delete_409_rooms_active"} {
		if _, ok := cases[n]; !ok {
			t.Fatalf("contract file has no case %s", n)
		}
	}
	scratch := 900
	extra := []hotelConfig{{ID: "test-hotel-1", Threads: 32, RAMGiB: 128, ScratchGiB: &scratch}}
	// knownDiffs: fields the fixture shows that the broker does not answer
	// there, none of them read by the API client (parse_dedication reads
	// hotel, client_id, api_key, hotel_spec; end() reads the status only).
	// Reported on #1008, not changed on either side. Any other difference fails.
	knownDiffs := map[string]bool{
		"create_201.source": true, "create_201.adopted": true, "create_201.state": true, // GET list fields only
		"delete_200.source": true, "delete_200.adopted": true, "delete_200.state": true,
		"delete_200.label": true, // the broker keeps the label the create sent; the fixture shows ""
		// No attestation in this test (admission off): the broker leaves measurement out; the client reads it as null.
		"create_replay_after_lost_reply.followup1.hotels[0].admission.measurement": true,
	}
	// byType: fields whose value is the hotel's or a fake key's; only the
	// JSON type is compared.
	byType := map[string]bool{"api_key": true, "slots": true, "measurement": true, "endpoint": true, "message": true}
	var match func(path string, want, got any)
	match = func(path string, want, got any) {
		t.Helper()
		switch w := want.(type) {
		case map[string]any:
			g, ok := got.(map[string]any)
			if !ok {
				t.Fatalf("%s: want an object, got %v", path, got)
			}
			for k, wv := range w {
				if knownDiffs[path+"."+k] {
					t.Logf("%s.%s: known difference, not checked", path, k)
					continue
				}
				gv, ok := g[k]
				if !ok {
					t.Fatalf("%s.%s: missing in the broker's answer %v", path, k, g)
				}
				if byType[k] {
					if fmt.Sprintf("%T", wv) != fmt.Sprintf("%T", gv) && !(k == "measurement" && gv == nil) {
						t.Fatalf("%s.%s: type %T, want %T", path, k, gv, wv)
					}
					continue
				}
				match(path+"."+k, wv, gv)
			}
		case []any:
			g, ok := got.([]any)
			if !ok {
				t.Fatalf("%s: want a list, got %v", path, got)
			}
			for i, wv := range w { // each wanted entry is in the answer
				found := false
				for _, gv := range g {
					if m, ok := gv.(map[string]any); ok && wv.(map[string]any)["client_id"] != nil && m["client_id"] != wv.(map[string]any)["client_id"] {
						continue
					}
					if m, ok := gv.(map[string]any); ok && wv.(map[string]any)["id"] != nil && m["id"] != wv.(map[string]any)["id"] {
						continue
					}
					match(fmt.Sprintf("%s[%d]", path, i), wv, gv)
					found = true
					break
				}
				if !found {
					t.Fatalf("%s[%d]: no entry like %v in %v", path, i, wv, g)
				}
			}
		default:
			if want != got {
				t.Fatalf("%s: %v, want %v", path, got, want)
			}
		}
	}
	run := func(tc *wsChain, name string, x exchange) {
		t.Helper()
		var body any
		if len(x.Request.Body) > 0 {
			body = x.Request.Body
		}
		status, got := tc.call(t, "operator-key", x.Request.Method, x.Request.Path, body)
		if status != x.Response.Status {
			t.Fatalf("%s: %s %s: %d %v, want %d", name, x.Request.Method, x.Request.Path, status, got, x.Response.Status)
		}
		match(name, x.Response.Body, got)
	}
	// One broker for create, the lost-reply replay and the end; the label of
	// the ended view is the one the create sent.
	tc := newDedChainWith(t, extra)
	run(tc, "create_201", doc.Cases[cases["create_201"]].exchange)
	replay := doc.Cases[cases["create_replay_after_lost_reply"]]
	run(tc, "create_replay_after_lost_reply", replay.exchange)
	for i, f := range replay.Followups {
		run(tc, fmt.Sprintf("create_replay_after_lost_reply.followup%d", i), f)
	}
	del := doc.Cases[cases["delete_200"]].exchange
	run(tc, "delete_200", del)
	// Another broker for the refusal: the client has a live room.
	tc2 := newDedChainWith(t, extra)
	status, created := tc2.call(t, "operator-key", "POST", "/v1/broker/dedications", doc.Cases[cases["create_201"]].Request.Body)
	if status != 201 {
		t.Fatalf("create for the refusal: %d %v", status, created)
	}
	tc2.room(t, created["api_key"].(string), map[string]any{"image": "alpine:3.20"})
	run(tc2, "delete_409_rooms_active", doc.Cases[cases["delete_409_rooms_active"]].exchange)
}
