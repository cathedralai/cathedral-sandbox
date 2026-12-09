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

func TestSettingsStorePatchAtomicOnValidationError(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	enableSettingsStore(&c)
	c.Hotels[0].RAMGiB = 128
	rg := newReloadRig(t, c)

	// Valid auto_slots + invalid negative reserve must reject with 400 and leave
	// running state untouched (never half-apply enforce).
	code, doc := patchBrokerSettings(t, rg.b, `{"hotels":{"h1":{"auto_slots":{"mode":"enforce"},"mem_limit_reserve_gib":-5}}}`)
	if code != 400 {
		t.Fatalf("want 400, got %d %v", code, doc)
	}
	h := rg.b.hotelByID("h1")
	if h.cfg.AutoSlots.mode() != autoSlotsModeOff {
		t.Fatalf("PATCH half-applied auto_slots=%s", h.cfg.AutoSlots.mode())
	}
	if _, err := os.Stat(filepath.Join(c.StateDir, settingsStoreFile)); !os.IsNotExist(err) {
		t.Fatalf("invalid PATCH should not write settings.json (err=%v)", err)
	}
}

func TestSettingsStorePatchSurvivesReload(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	enableSettingsStore(&c)
	rg := newReloadRig(t, c)

	code, doc := patchBrokerSettings(t, rg.b, `{"hotels":{"h1":{"auto_slots":{"mode":"shadow"}}}}`)
	if code != 200 {
		t.Fatalf("PATCH: %d %v", code, doc)
	}
	// Reload config file setting auto_slots=enforce: stored PATCH (shadow) must win,
	// matching restart precedence.
	c.Hotels[0].AutoSlots = &autoSlotsConfig{Mode: autoSlotsModeEnforce}
	rc, rdoc := rg.reload(c, "operator-key")
	if rc != 200 {
		t.Fatalf("reload: %d %v", rc, rdoc)
	}
	h := rg.b.hotelByID("h1")
	if h.cfg.AutoSlots.mode() != autoSlotsModeShadow {
		t.Fatalf("reload clobbered stored PATCH: got %s want shadow", h.cfg.AutoSlots.mode())
	}
}

func TestSettingsStoreCorruptFailsClosed(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	enableSettingsStore(&c)
	c.Hotels[0].AutoSlots = &autoSlotsConfig{Mode: autoSlotsModeEnforce}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.StateDir, settingsStoreFile), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	rg := newReloadRig(t, c)
	h := rg.b.hotelByID("h1")
	if h.cfg.AutoSlots.mode() != autoSlotsModeOff {
		t.Fatalf("corrupt settings.json must fail auto_slots closed (off), got %s", h.cfg.AutoSlots.mode())
	}
	code, doc := getBrokerSettings(t, rg.b)
	if code != 200 || doc["corrupt"] != true {
		t.Fatalf("GET must report corrupt=true: %d %v", code, doc)
	}
	code, _ = patchBrokerSettings(t, rg.b, `{"hotels":{"h1":{"auto_slots":{"mode":"shadow"}}}}`)
	if code != 503 {
		t.Fatalf("PATCH on corrupt store want 503, got %d", code)
	}
}

// A PATCH without limit_factor means the default factor, before and after a
// restart, even when the config file names another factor (review of #1082).
func TestSettingsStorePatchFactorSameAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	enableSettingsStore(&c)
	three := 3.0
	for i := range c.Hotels {
		if c.Hotels[i].ID == "h1" {
			c.Hotels[i].AutoSlots = &autoSlotsConfig{Mode: autoSlotsModeOff, LimitFactor: &three}
		}
	}
	rg := newReloadRig(t, c)

	code, doc := patchBrokerSettings(t, rg.b, `{"hotels":{"h1":{"auto_slots":{"mode":"shadow"}}}}`)
	if code != 200 {
		t.Fatalf("PATCH: %d %v", code, doc)
	}
	if got := rg.b.hotelByID("h1").cfg.AutoSlots.factor(); got != 2 {
		t.Fatalf("factor after PATCH: %v", got)
	}
	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	a := b2.hotelByID("h1").cfg.AutoSlots
	if a == nil || a.mode() != "shadow" || a.factor() != 2 {
		t.Fatalf("after restart want shadow factor 2, got %+v", a)
	}
}
