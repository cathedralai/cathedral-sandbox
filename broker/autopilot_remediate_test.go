package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAutopilotPauseSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	h := &hotel{cfg: hotelConfig{ID: "hotel-a"}}
	b := &broker{cfg: config{StateDir: dir}, autopilotPaused: map[string]bool{}}
	b.hset.Store(&hotelSet{byID: map[string]*hotel{"hotel-a": h}, list: []*hotel{h}})
	if !b.setAutopilotPause("hotel-a", true) {
		t.Fatal("pause failed")
	}
	raw, err := os.ReadFile(filepath.Join(dir, remediateFile))
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]bool
	if err := json.Unmarshal(raw, &saved); err != nil || !saved["hotel-a"] {
		t.Fatalf("saved: %v err=%v", saved, err)
	}
	b2 := &broker{cfg: config{StateDir: dir}}
	b2.loadAutopilotPause()
	if !b2.autopilotPaused["hotel-a"] {
		t.Fatal("pause lost across restart")
	}
}

func TestHotelRemediateHeld(t *testing.T) {
	b := &broker{}
	if !b.hotelRemediateHeldLocked(&hotel{cfg: hotelConfig{ID: "nc-sealed"}}) {
		t.Fatal("nc-sealed must be held")
	}
	h := &hotel{cfg: hotelConfig{ID: "pool-1", ReservedFor: "customer-1"}}
	if !b.hotelRemediateHeldLocked(h) {
		t.Fatal("reserved hotel must be held")
	}
	open := &hotel{cfg: hotelConfig{ID: "pool-2"}}
	if b.hotelRemediateHeldLocked(open) {
		t.Fatal("open pool hotel must not be held")
	}
}

func TestRemediateConfigValidate(t *testing.T) {
	var c *autopilotRemediateConfig
	if err := c.validate(nil); err != nil {
		t.Fatal(err)
	}
	bad := &autopilotRemediateConfig{EverySeconds: 1}
	if err := bad.validate(nil); err == nil {
		t.Fatal("expected every_seconds validation error")
	}
}

// Checklist §0.2: silent / never-listed / !listOK hotels are not open capacity.
func TestRemediateSkipsSilentAndUnknownList(t *testing.T) {
	tc := alarmChain(t)
	setAlarms(tc, &autopilotAlarmsConfig{FloorGuests: []string{"g1"}, FloorFreeRooms: -1, FloorFreePct: -1})
	fc := *tc.b.fileCfg.Load()
	fc.AutopilotRemediate = &autopilotRemediateConfig{}
	tc.b.fileCfg.Store(&fc)
	// Stop refill so a pass could resume it if openOK > 0.
	tc.b.mu.Lock()
	if tc.b.pool == nil {
		tc.b.mu.Unlock()
		t.Skip("no ready-room pool in this chain")
	}
	s := tc.b.pool.settings
	s.RefillPerSecond = 0
	tc.b.pool.settings = s
	tc.b.mu.Unlock()

	silence(t, tc, "a")
	silence(t, tc, "b")
	silence(t, tc, "c")
	st := &remediateState{started: time.Now(), savedRPS: 4, savedDuring: 1}
	// Floor low would need customer free rooms under floor — with floor off,
	// just assert openOK path: after silence, refill must not resume.
	before := tc.b.pool.settings.RefillPerSecond
	tc.b.remediatePass(st, time.Now())
	tc.b.mu.Lock()
	after := tc.b.pool.settings.RefillPerSecond
	tc.b.mu.Unlock()
	if before != 0 || after != 0 {
		t.Fatalf("silent hotels must not drive refill resume: before=%v after=%v", before, after)
	}
}
