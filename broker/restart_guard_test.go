package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func restartCheckCall(t *testing.T, b *broker, id, key string) (int, map[string]any) {
	t.Helper()
	return restartCheckCallQuery(t, b, id, "", key)
}

func restartCheckCallQuery(t *testing.T, b *broker, id, query, key string) (int, map[string]any) {
	t.Helper()
	target := "/v1/broker/hotels/" + id + "/restart-check"
	if query != "" {
		target += "?" + query
	}
	r := httptest.NewRequest("GET", target, nil)
	r.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	b.handler().ServeHTTP(w, r)
	var doc map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &doc)
	return w.Code, doc
}

func restartMsg(doc map[string]any) string {
	e, _ := doc["error"].(map[string]any)
	if e == nil || e["code"] != "restart_refused" {
		return ""
	}
	m, _ := e["message"].(string)
	return m
}

// A restart goes only on a drained hotel with a known count of 0 rooms,
// creates (queued, in flight, pool), pool claims, snapshots and workspaces (AB#875, audit R1d).
func TestRestartCheckNeedsDrainAndZeroRooms(t *testing.T) {
	emptyHotel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/snapshots":
			writeJSON(w, 200, map[string]any{"snapshots": []any{}})
		case "/v1/workspaces":
			writeJSON(w, 200, map[string]any{"workspaces": []any{}})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(emptyHotel.Close)

	c := reloadBase(t, t.TempDir())
	c.Hotels[0].API = emptyHotel.URL
	c.Hotels[0].Health = emptyHotel.URL
	rg := newReloadRig(t, c)
	b := rg.b
	h := b.hotelByID("h1")
	set := func(f func()) { b.mu.Lock(); f(); b.mu.Unlock() }
	set(func() { h.roomsUnchecked, h.listOK = false, true })

	if code, doc := restartCheckCall(t, b, "h1", "operator-key"); code != 409 || !strings.Contains(restartMsg(doc), "not drained") {
		t.Fatalf("undrained hotel: %d %v", code, doc)
	}
	patchDrain(t, b, "h1", true)
	if code, doc := restartCheckCall(t, b, "h1", "operator-key"); code != 200 || doc["restart_ok"] != true {
		t.Fatalf("drained empty hotel: %d %v", code, doc)
	}

	for _, tc := range []struct {
		name string
		on   func()
		off  func()
		want string
	}{
		{"room", func() { h.rooms["r1"] = &room{} }, func() { delete(h.rooms, "r1") }, "1 room(s) on the hotel"},
		{"creating", func() { h.creating = 1 }, func() { h.creating = 0 }, "1 create(s) in flight"},
		{"queued", func() { h.queued = 2 }, func() { h.queued = 0 }, "2 create(s) queued"},
		{"pool claim", func() { b.pool.hotel("h1").claims = 1 }, func() { b.pool.hotel("h1").claims = 0 }, "1 pool claim(s) in flight"},
		{"unreaped", func() { h.unreaped = map[string]*unreapedBatch{"x": {}} }, func() { h.unreaped = nil }, "1 unreaped"},
		{"hotel count", func() { h.apiRunning = 1 }, func() { h.apiRunning = 0 }, "1 room(s) running by the hotel's own count"},
		{"list failed", func() { h.listOK = false }, func() { h.listOK = true }, "room count is not known"},
		{"never listed", func() { h.roomsUnchecked = true }, func() { h.roomsUnchecked = false }, "room count is not known"},
	} {
		if tc.name == "pool claim" && b.pool == nil {
			b.pool = &readyRooms{hotels: map[string]*poolHotel{}}
		}
		set(tc.on)
		code, doc := restartCheckCall(t, b, "h1", "operator-key")
		set(tc.off)
		if code != 409 || !strings.Contains(restartMsg(doc), tc.want) {
			t.Fatalf("%s: %d %v", tc.name, code, doc)
		}
	}
	if code, _ := restartCheckCall(t, b, "h1", "operator-key"); code != 200 {
		t.Fatalf("back to empty: %d", code)
	}
	if code, _ := restartCheckCall(t, b, "nope", "operator-key"); code != 404 {
		t.Fatalf("unknown hotel: %d", code)
	}
	if code, _ := restartCheckCall(t, b, "h1", "key-1"); code != 401 {
		t.Fatalf("guest key: %d", code)
	}
}

// Audit R1d: restart-check refuses whenever the hotel holds any snapshot or
// workspace (for any configured guest), or when either count cannot be read.
func TestRestartCheckRefusesSnapshotsWorkspacesAndUnknownCounts(t *testing.T) {
	var (
		snapsForG2   = 0
		snapFailG1   = false
		wsForG2      = 0
		wsFailG1     = false
		wsNotEnabled = false
	)
	hotelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		guest := r.Header.Get(guestHeader)
		switch r.URL.Path {
		case "/v1/snapshots":
			if snapFailG1 && guest == "g1" {
				w.WriteHeader(500)
				return
			}
			list := []map[string]any{}
			if guest == "g2" && snapsForG2 > 0 {
				for i := 0; i < snapsForG2; i++ {
					list = append(list, map[string]any{"snapshot_id": "snap_g2", "name": "g2:keep"})
				}
			}
			writeJSON(w, 200, map[string]any{"snapshots": list})
		case "/v1/workspaces":
			if wsNotEnabled {
				w.WriteHeader(501)
				return
			}
			if wsFailG1 && guest == "g1" {
				w.WriteHeader(503)
				return
			}
			list := []map[string]any{}
			if guest == "g2" && wsForG2 > 0 {
				for i := 0; i < wsForG2; i++ {
					list = append(list, map[string]any{"name": "repo"})
				}
			}
			writeJSON(w, 200, map[string]any{"workspaces": list})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(hotelSrv.Close)

	c := reloadBase(t, t.TempDir())
	c.Hotels[0].API = hotelSrv.URL
	c.Hotels[0].Health = hotelSrv.URL
	c.Guests = append(c.Guests, guestConfig{ID: "g2", KeySHA256: sha("key-2")})
	rg := newReloadRig(t, c)
	b := rg.b
	h := b.hotelByID("h1")
	b.mu.Lock()
	h.roomsUnchecked, h.listOK = false, true
	b.mu.Unlock()
	patchDrain(t, b, "h1", true)

	// Empty drained hotel -> 200 OK with known 0 snapshots and 0 workspaces.
	code, doc := restartCheckCall(t, b, "h1", "operator-key")
	if code != 200 || doc["restart_ok"] != true || doc["snapshots"] != 0.0 || doc["snapshots_known"] != true ||
		doc["workspaces"] != 0.0 || doc["workspaces_known"] != true {
		t.Fatalf("empty drained hotel: %d %v", code, doc)
	}

	// Snapshot owned by another guest (g2) refuses restart.
	snapsForG2 = 2
	code, doc = restartCheckCall(t, b, "h1", "operator-key")
	if code != 409 || !strings.Contains(restartMsg(doc), "2 snapshot(s) on the hotel") {
		t.Fatalf("snapshots held: %d %v", code, doc)
	}
	// Explicit accept_snapshot_loss=1 bypasses snapshot refusal when workspaces are 0.
	code, doc = restartCheckCallQuery(t, b, "h1", "accept_snapshot_loss=1", "operator-key")
	if code != 200 || doc["restart_ok"] != true || doc["snapshots"] != 2.0 {
		t.Fatalf("accept_snapshot_loss=1: %d %v", code, doc)
	}
	snapsForG2 = 0

	// Unanswered snapshot list fails closed.
	snapFailG1 = true
	code, doc = restartCheckCall(t, b, "h1", "operator-key")
	if code != 409 || !strings.Contains(restartMsg(doc), "snapshot count is not known") {
		t.Fatalf("unknown snapshots: %d %v", code, doc)
	}
	chk := doc["check"].(map[string]any)
	if chk["snapshots_known"] != false {
		t.Fatalf("expected snapshots_known=false: %v", chk)
	}
	snapFailG1 = false

	// Workspace held by g2 refuses restart even if accept_snapshot_loss=1 is passed.
	wsForG2 = 1
	code, doc = restartCheckCallQuery(t, b, "h1", "accept_snapshot_loss=1", "operator-key")
	if code != 409 || !strings.Contains(restartMsg(doc), "1 workspace(s) on the hotel") {
		t.Fatalf("workspaces held: %d %v", code, doc)
	}
	wsForG2 = 0

	// Unanswered workspace list fails closed.
	wsFailG1 = true
	code, doc = restartCheckCall(t, b, "h1", "operator-key")
	if code != 409 || !strings.Contains(restartMsg(doc), "workspace count is not known") {
		t.Fatalf("unknown workspaces: %d %v", code, doc)
	}
	wsFailG1 = false

	// 501 from /v1/workspaces means workspaces are not enabled on this hotel (known 0).
	wsNotEnabled = true
	code, doc = restartCheckCall(t, b, "h1", "operator-key")
	if code != 200 || doc["restart_ok"] != true || doc["workspaces"] != 0.0 || doc["workspaces_known"] != true {
		t.Fatalf("501 workspaces disabled: %d %v", code, doc)
	}
}

// An operator undrain of a hotel the config file drains is not undone by the
// next restart or an unrelated reload while the file still says drain
// (AB#875).
func TestOperatorUndrainOutlivesConfigDrain(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	c.Hotels[0].Drain = true
	rg := newReloadRig(t, c)
	if !rg.b.hotelByID("h1").drain() {
		t.Fatal("config drain not applied")
	}
	patchDrain(t, rg.b, "h1", false)
	c.Guests = append(c.Guests, guestConfig{ID: "g2", KeySHA256: sha("key-2")})
	if code, _ := rg.reload(c, "operator-key"); code != 200 || rg.b.hotelByID("h1").drain() {
		t.Fatal("an unrelated reload undid the operator undrain")
	}
	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	if b2.hotelByID("h1").drain() {
		t.Fatal("a restart undid the operator undrain")
	}
}

// The drains file and hotels.json are fsynced, file and directory, before
// the PATCH answers (AB#875).
func TestDrainSavesAreSynced(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	var synced []string
	old := durableSync
	durableSync = func(f *os.File) error { synced = append(synced, filepath.Base(f.Name())); return f.Sync() }
	t.Cleanup(func() { durableSync = old })
	patchDrain(t, rg.b, "h1", true)
	want := []string{drainsFile + ".tmp", filepath.Base(c.StateDir)}
	if strings.Join(synced, ",") != strings.Join(want, ",") {
		t.Fatalf("synced %v, want %v", synced, want)
	}
	if fi, err := os.Stat(filepath.Join(c.StateDir, drainsFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("drains file: %v %v", fi, err)
	}
	synced = nil
	rg.b.hotelsMutationMu.Lock()
	rg.b.mu.Lock()
	err := rg.b.saveRuntimeHotelsLocked()
	rg.b.mu.Unlock()
	rg.b.hotelsMutationMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	want = []string{runtimeHotelsFile + ".tmp", filepath.Base(c.StateDir)}
	if strings.Join(synced, ",") != strings.Join(want, ",") {
		t.Fatalf("hotels.json synced %v, want %v", synced, want)
	}
	// A failed sync fails the PATCH: nothing changes.
	durableSync = func(f *os.File) error { return os.ErrPermission }
	r := httptest.NewRequest("PATCH", "/v1/broker/hotels/h1", strings.NewReader(`{"drain": false}`))
	r.Header.Set("Authorization", "Bearer operator-key")
	w := httptest.NewRecorder()
	rg.b.handler().ServeHTTP(w, r)
	if w.Code != 500 || !rg.b.hotelByID("h1").drain() {
		t.Fatalf("failed sync: %d drain=%v", w.Code, rg.b.hotelByID("h1").drain())
	}
}

// A directory sync that fails after the rename puts the old file back: the
// PATCH answers 500 and keeps the old drain in memory, so a restart must
// read the old drain too (#693 Codex P1).
func TestFailedDirSyncPutsTheOldDrainsFileBack(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	patchDrain(t, rg.b, "h1", true)
	old := durableSync
	durableSync = func(f *os.File) error {
		if fi, err := f.Stat(); err == nil && fi.IsDir() {
			return os.ErrPermission
		}
		return f.Sync()
	}
	t.Cleanup(func() { durableSync = old })
	r := httptest.NewRequest("PATCH", "/v1/broker/hotels/h1", strings.NewReader(`{"drain": false}`))
	r.Header.Set("Authorization", "Bearer operator-key")
	w := httptest.NewRecorder()
	rg.b.handler().ServeHTTP(w, r)
	if w.Code != 500 || !rg.b.hotelByID("h1").drain() {
		t.Fatalf("dir sync failure: %d drain=%v", w.Code, rg.b.hotelByID("h1").drain())
	}
	durableSync = old
	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	if !b2.hotelByID("h1").drain() {
		t.Fatal("a failed undrain reopened the hotel at restart")
	}
	// A first save that fails the same way leaves no file behind.
	c2 := reloadBase(t, t.TempDir())
	rg2 := newReloadRig(t, c2)
	durableSync = func(f *os.File) error {
		if fi, err := f.Stat(); err == nil && fi.IsDir() {
			return os.ErrPermission
		}
		return f.Sync()
	}
	r = httptest.NewRequest("PATCH", "/v1/broker/hotels/h1", strings.NewReader(`{"drain": true}`))
	r.Header.Set("Authorization", "Bearer operator-key")
	w = httptest.NewRecorder()
	rg2.b.handler().ServeHTTP(w, r)
	if _, err := os.Stat(filepath.Join(c2.StateDir, drainsFile)); w.Code != 500 || !os.IsNotExist(err) {
		t.Fatalf("first save: %d, file %v", w.Code, err)
	}
}

// ?live=1 reads the hotel's /v1/sandboxes now: a stale empty cache cannot
// clear a live room, and a failed live read refuses.
func TestRestartCheckLiveListBeatsStaleCache(t *testing.T) {
	liveRooms := 0
	listFail := false
	hotelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sandboxes":
			if listFail {
				w.WriteHeader(503)
				return
			}
			list := []map[string]any{}
			for i := 0; i < liveRooms; i++ {
				list = append(list, map[string]any{
					"id":     "live-" + string(rune('a'+i)),
					"labels": map[string]string{guestLabel: "g1"},
				})
			}
			writeJSON(w, 200, map[string]any{"sandboxes": list})
		case "/v1/snapshots":
			writeJSON(w, 200, map[string]any{"snapshots": []any{}})
		case "/v1/workspaces":
			writeJSON(w, 200, map[string]any{"workspaces": []any{}})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(hotelSrv.Close)

	c := reloadBase(t, t.TempDir())
	c.Hotels[0].API = hotelSrv.URL
	c.Hotels[0].Health = hotelSrv.URL
	rg := newReloadRig(t, c)
	b := rg.b
	h := b.hotelByID("h1")
	b.mu.Lock()
	h.roomsUnchecked, h.listOK = false, true
	b.mu.Unlock()
	patchDrain(t, b, "h1", true)

	// Cache says empty; live list has a room → refuse.
	liveRooms = 1
	code, doc := restartCheckCallQuery(t, b, "h1", "live=1", "operator-key")
	if code != 409 || !strings.Contains(restartMsg(doc), "1 live room(s)") {
		t.Fatalf("live room over empty cache: %d %v", code, doc)
	}
	chk, _ := doc["check"].(map[string]any)
	if chk["list_ok"] != true || chk["rooms"] != 1.0 {
		t.Fatalf("live fields: %v", chk)
	}
	rooms, _ := chk["live_rooms"].([]any)
	if len(rooms) != 1 {
		t.Fatalf("live_rooms: %v", rooms)
	}

	// Without ?live=1 the stale cache still answers OK.
	code, doc = restartCheckCall(t, b, "h1", "operator-key")
	if code != 200 || doc["restart_ok"] != true {
		t.Fatalf("cache path unchanged: %d %v", code, doc)
	}

	liveRooms = 0
	code, doc = restartCheckCallQuery(t, b, "h1", "live=1", "operator-key")
	if code != 200 || doc["restart_ok"] != true || doc["list_ok"] != true {
		t.Fatalf("live empty: %d %v", code, doc)
	}

	listFail = true
	code, doc = restartCheckCallQuery(t, b, "h1", "live=1", "operator-key")
	if code != 409 || !strings.Contains(restartMsg(doc), "live room list failed") {
		t.Fatalf("live list fail: %d %v", code, doc)
	}
	chk, _ = doc["check"].(map[string]any)
	if chk["list_ok"] != false {
		t.Fatalf("list_ok on fail: %v", chk)
	}
}

// A hotel guard key may GET restart-check for its own hotel only; no other
// hotel admin route, and no other hotel's check.
func TestRestartCheckGuardKeyScope(t *testing.T) {
	emptyHotel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sandboxes":
			writeJSON(w, 200, map[string]any{"sandboxes": []any{}})
		case "/v1/snapshots":
			writeJSON(w, 200, map[string]any{"snapshots": []any{}})
		case "/v1/workspaces":
			writeJSON(w, 200, map[string]any{"workspaces": []any{}})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(emptyHotel.Close)

	c := reloadBase(t, t.TempDir())
	c.Hotels[0].API = emptyHotel.URL
	c.Hotels[0].Health = emptyHotel.URL
	c.Hotels[0].GuardKeySHA256 = sha("guard-h1")
	c.Hotels = append(c.Hotels, hotelConfig{
		ID: "h2", Name: "H2", Threads: 2, RAMGiB: 4, API: emptyHotel.URL, Health: emptyHotel.URL,
		KeyFile: c.Hotels[0].KeyFile, Concurrency: 2, Sealed: true, GuardKeySHA256: sha("guard-h2"),
	})
	rg := newReloadRig(t, c)
	b := rg.b
	for _, id := range []string{"h1", "h2"} {
		h := b.hotelByID(id)
		b.mu.Lock()
		h.roomsUnchecked, h.listOK = false, true
		b.mu.Unlock()
		patchDrain(t, b, id, true)
	}

	code, doc := restartCheckCallQuery(t, b, "h1", "live=1", "guard-h1")
	if code != 200 || doc["restart_ok"] != true {
		t.Fatalf("own guard key: %d %v", code, doc)
	}
	if code, _ := restartCheckCall(t, b, "h2", "guard-h1"); code != 401 {
		t.Fatalf("other hotel's guard: %d", code)
	}
	if code, _ := restartCheckCall(t, b, "h1", "guard-h2"); code != 401 {
		t.Fatalf("wrong hotel guard on h1: %d", code)
	}
	r := httptest.NewRequest("GET", "/v1/broker/hotels/h1/snapshots", nil)
	r.Header.Set("Authorization", "Bearer guard-h1")
	w := httptest.NewRecorder()
	b.handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("guard key on snapshots: %d", w.Code)
	}
}

func TestGuardKeySHA256MustBeHex(t *testing.T) {
	if err := checkGuardKeySHA256(hotelConfig{GuardKeySHA256: "not-hex"}); err == nil {
		t.Fatal("expected bad hex refused")
	}
	if err := checkGuardKeySHA256(hotelConfig{GuardKeySHA256: sha("ok")}); err != nil {
		t.Fatal(err)
	}
}
