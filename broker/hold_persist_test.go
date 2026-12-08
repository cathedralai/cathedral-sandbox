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
