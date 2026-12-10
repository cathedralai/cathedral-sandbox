package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestListSilentSurvivesRestart(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	h := rg.b.hotelByID("h1")
	rg.b.mu.Lock()
	h.listSilent = true
	h.listFails = listSilentFails
	h.listAnswered = time.Now().Add(-listSilentAfter)
	rg.b.recordListSilentLocked(h)
	rg.b.mu.Unlock()
	rg.b.saveListSilent()

	raw, err := os.ReadFile(filepath.Join(c.StateDir, listSilentFile))
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]string
	if err := json.Unmarshal(raw, &saved); err != nil || saved["h1"] == "" {
		t.Fatalf("saved: %v err=%v", saved, err)
	}

	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	if !b2.hotelByID("h1").listSilent {
		t.Fatal("listSilent lost across restart")
	}
}
