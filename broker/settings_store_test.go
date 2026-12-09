package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func enableSettingsStore(c *config) {
	c.SettingsStore = true
}
func patchBrokerSettings(t *testing.T, b *broker, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest("PATCH", "/v1/broker/settings", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer operator-key")
	w := httptest.NewRecorder()
	b.handler().ServeHTTP(w, r)
	var doc map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &doc)
	return w.Code, doc
}

func getBrokerSettings(t *testing.T, b *broker) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest("GET", "/v1/broker/settings", nil)
	r.Header.Set("Authorization", "Bearer operator-key")
	w := httptest.NewRecorder()
	b.handler().ServeHTTP(w, r)
	var doc map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &doc)
	return w.Code, doc
}

func TestSettingsStoreOffReturnsEmpty(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	code, doc := getBrokerSettings(t, rg.b)
	if code != 200 || doc["settings_store"] != false {
		t.Fatalf("want store off: %d %v", code, doc)
	}
}

func TestSettingsStorePatchAutoSlotsSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	enableSettingsStore(&c)
	rg := newReloadRig(t, c)

	code, doc := patchBrokerSettings(t, rg.b, `{"hotels":{"h1":{"auto_slots":{"mode":"shadow","limit_factor":2}}}}`)
	if code != 200 {
		t.Fatalf("PATCH: %d %v", code, doc)
	}
	h := rg.b.hotelByID("h1")
	if h.cfg.AutoSlots == nil || h.cfg.AutoSlots.mode() != "shadow" {
		t.Fatalf("running auto_slots: %+v", h.cfg.AutoSlots)
	}
	raw, err := os.ReadFile(filepath.Join(c.StateDir, settingsStoreFile))
	if err != nil {
		t.Fatal(err)
	}
	var rows map[string]settingsRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if rows["hotels.h1.auto_slots.mode"].Value != "shadow" {
		t.Fatalf("saved rows: %+v", rows)
	}

	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	h2 := b2.hotelByID("h1")
	if h2.cfg.AutoSlots == nil || h2.cfg.AutoSlots.mode() != "shadow" {
		t.Fatalf("restart lost auto_slots: %+v", h2.cfg.AutoSlots)
	}
	if h2.cfg.AutoSlots.factor() != 2 {
		t.Fatalf("factor after restart: %v", h2.cfg.AutoSlots.factor())
	}
}

func TestSettingsStorePatchMemReserve(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	enableSettingsStore(&c)
	c.Hotels[0].RAMGiB = 128
	rg := newReloadRig(t, c)
	code, doc := patchBrokerSettings(t, rg.b, `{"hotels":{"h1":{"mem_limit_reserve_gib":8}}}`)
	if code != 200 {
		t.Fatalf("PATCH: %d %v", code, doc)
	}
	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	h2 := b2.hotelByID("h1")
	if h2.cfg.MemLimitReserveGiB == nil || *h2.cfg.MemLimitReserveGiB != 8 {
		t.Fatalf("reserve after restart: %v", h2.cfg.MemLimitReserveGiB)
	}
}

func TestSettingsStorePatchRequiresOperator(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	enableSettingsStore(&c)
	rg := newReloadRig(t, c)
	r := httptest.NewRequest("PATCH", "/v1/broker/settings", strings.NewReader(`{"hotels":{"h1":{"auto_slots":{"mode":"off"}}}}`))
	w := httptest.NewRecorder()
	rg.b.handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("want 401, got %d", w.Code)
	}
}
