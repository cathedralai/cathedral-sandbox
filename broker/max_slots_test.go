package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func patchMaxSlots(t *testing.T, b *broker, id string, n int) {
	t.Helper()
	body := `{"max_slots": ` + strconv.Itoa(n) + `}`
	r := httptest.NewRequest("PATCH", "/v1/broker/hotels/"+id, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer operator-key")
	w := httptest.NewRecorder()
	b.handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("PATCH max_slots: %d %s", w.Code, w.Body.String())
	}
}

// Operator slot caps on config hotels survive a broker restart (Autopilot F4).
func TestConfigMaxSlotsSurviveRestart(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	c.Hotels[0].MaxSlots = 100
	rg := newReloadRig(t, c)
	if rg.b.hotelByID("h1").cfg.MaxSlots != 100 {
		t.Fatalf("config max_slots not applied: %d", rg.b.hotelByID("h1").cfg.MaxSlots)
	}
	patchMaxSlots(t, rg.b, "h1", 12)
	if rg.b.hotelByID("h1").cfg.MaxSlots != 12 {
		t.Fatalf("PATCH not applied: %d", rg.b.hotelByID("h1").cfg.MaxSlots)
	}
	raw, err := os.ReadFile(filepath.Join(c.StateDir, maxSlotsFile))
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]maxSlotsRecord
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if r := saved["h1"]; r.MaxSlots != 12 || r.ConfigMaxSlots != 100 {
		t.Fatalf("saved record: %+v", r)
	}
	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	if b2.hotelByID("h1").cfg.MaxSlots != 12 {
		t.Fatalf("restart lost operator max_slots: %d", b2.hotelByID("h1").cfg.MaxSlots)
	}
}

// Clearing back to the file value drops the saved record.
func TestConfigMaxSlotsClearDropsRecord(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	c.Hotels[0].MaxSlots = 50
	rg := newReloadRig(t, c)
	patchMaxSlots(t, rg.b, "h1", 7)
	patchMaxSlots(t, rg.b, "h1", 50)
	raw, err := os.ReadFile(filepath.Join(c.StateDir, maxSlotsFile))
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]maxSlotsRecord
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if _, ok := saved["h1"]; ok {
		t.Fatalf("record kept after clear: %v", saved)
	}
	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	if b2.hotelByID("h1").cfg.MaxSlots != 50 {
		t.Fatalf("want file value 50, got %d", b2.hotelByID("h1").cfg.MaxSlots)
	}
}

// A config file max_slots change wins over a stale saved PATCH.
func TestConfigMaxSlotsFileWinsOnRestart(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	c.Hotels[0].MaxSlots = 80
	rg := newReloadRig(t, c)
	patchMaxSlots(t, rg.b, "h1", 9)
	c.Hotels[0].MaxSlots = 200
	rg.write(c)
	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	if b2.hotelByID("h1").cfg.MaxSlots != 200 {
		t.Fatalf("file should win: got %d", b2.hotelByID("h1").cfg.MaxSlots)
	}
}

// Failed durable sync fails the PATCH and keeps the old cap (same as drains).
func TestConfigMaxSlotsFailedSyncKeepsOld(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	c.Hotels[0].MaxSlots = 40
	rg := newReloadRig(t, c)
	patchMaxSlots(t, rg.b, "h1", 11)
	old := durableSync
	durableSync = func(f *os.File) error { return os.ErrPermission }
	t.Cleanup(func() { durableSync = old })
	r := httptest.NewRequest("PATCH", "/v1/broker/hotels/h1", strings.NewReader(`{"max_slots": 3}`))
	r.Header.Set("Authorization", "Bearer operator-key")
	w := httptest.NewRecorder()
	rg.b.handler().ServeHTTP(w, r)
	if w.Code != 500 || rg.b.hotelByID("h1").cfg.MaxSlots != 11 {
		t.Fatalf("failed sync: %d max_slots=%d", w.Code, rg.b.hotelByID("h1").cfg.MaxSlots)
	}
}

func TestConfigMaxSlotsSavesAreSynced(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	var synced []string
	old := durableSync
	durableSync = func(f *os.File) error { synced = append(synced, filepath.Base(f.Name())); return f.Sync() }
	t.Cleanup(func() { durableSync = old })
	patchMaxSlots(t, rg.b, "h1", 4)
	want := []string{maxSlotsFile + ".tmp", filepath.Base(c.StateDir)}
	if strings.Join(synced, ",") != strings.Join(want, ",") {
		t.Fatalf("synced %v, want %v", synced, want)
	}
	if fi, err := os.Stat(filepath.Join(c.StateDir, maxSlotsFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("max_slots file: %v %v", fi, err)
	}
}

func TestRuntimeHotelMaxSlotsStillUsesHotelsJSON(t *testing.T) {
	dir := t.TempDir()
	tc := newChainState(t, dir)
	_, origin := newOperatorHotel(t, 1, snpAttestation(t, attestOpts{chip: chipOf("durable")}))
	join := map[string]any{"id": "durable", "api": origin, "key": joinKey, "sealed": true}
	if status, doc := tc.call(t, "operator-key", "POST", "/v1/broker/hotels", join); status != 201 {
		t.Fatalf("join: %d %v", status, doc)
	}
	if status, doc := tc.call(t, "operator-key", "PATCH", "/v1/broker/hotels/durable", map[string]any{"max_slots": 2}); status != 200 {
		t.Fatalf("patch: %d %v", status, doc)
	}
	if _, err := os.Stat(filepath.Join(dir, maxSlotsFile)); !os.IsNotExist(err) {
		t.Fatalf("runtime hotel should not write %s: %v", maxSlotsFile, err)
	}
	tc.start(t)
	h := tc.b.hotelByID("durable")
	if h == nil || h.cfg.MaxSlots != 2 {
		t.Fatalf("runtime max_slots not kept: %+v", h)
	}
}
