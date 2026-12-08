package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHoldPressureSurvivesRestart(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	rg.b.mu.Lock()
	rg.b.createLine = []*createTicket{{since: time.Now(), guest: "g1"}}
	rg.b.noteHoldPressureLocked()
	rg.b.mu.Unlock()
	if _, err := os.Stat(filepath.Join(c.StateDir, holdPressureFile)); !os.IsNotExist(err) {
		t.Fatalf("hold pressure must not be written under b.mu: %v", err)
	}
	rg.b.saveHoldPressureIfChanged()

	raw, err := os.ReadFile(filepath.Join(c.StateDir, holdPressureFile))
	if err != nil {
		t.Fatal(err)
	}
	var saved holdPressureRecord
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.CreateWaiting != 1 {
		t.Fatalf("saved create_waiting: %d", saved.CreateWaiting)
	}

	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	if !b2.underHoldGrace() {
		t.Fatalf("want hold grace after restart with pressure; graceUntil=%v", b2.holdGraceUntil)
	}
}

func TestHoldPressureStaleSkipped(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	rec := holdPressureRecord{
		SavedAt:       time.Now().UTC().Add(-holdGrace - time.Minute),
		CreateWaiting: 9,
	}
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dir, holdPressureFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	rg := newReloadRig(t, c)
	if rg.b.underHoldGrace() {
		t.Fatal("stale pressure must not arm grace")
	}
}

func TestHoldGraceOnlyRewritesPlainNoRoom(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	b := rg.b
	full := createResult{status: 429, doc: errDoc("no_free_rooms", "all hotels are full; retry later")}
	if got := b.holdGraceRefusal(placement{}, full); got.status != 429 {
		t.Fatalf("no grace: want the refusal unchanged, got %d", got.status)
	}
	b.holdGraceUntil = time.Now().Add(time.Minute)
	got := b.holdGraceRefusal(placement{}, full)
	if got.status != 503 || got.header.Get("Retry-After") != "30" || got.doc["error"].(map[string]string)["code"] != "capacity_recovering" {
		t.Fatalf("grace: want capacity_recovering 503, got %d %v", got.status, got.doc)
	}
	for _, code := range []string{"disk_sold_out", "no_matching_hotel"} {
		res := createResult{status: 409, doc: errDoc(code, "x")}
		if got := b.holdGraceRefusal(placement{}, res); got.status != 409 {
			t.Fatalf("%s must keep its reason under grace, got %v", code, got.doc)
		}
	}
	snap := createResult{status: 503, doc: errDoc("no_free_rooms", "x")}
	if got := b.holdGraceRefusal(placement{only: &hotel{}}, snap); got.doc["error"].(map[string]string)["code"] != "no_free_rooms" {
		t.Fatalf("a pinned create keeps its refusal under grace, got %v", got.doc)
	}
}
