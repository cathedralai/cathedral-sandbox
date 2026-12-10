package main

import (
	"encoding/json"
	"errors"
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
	if ok, err := b.setAutopilotPause("hotel-a", true); !ok || err != nil {
		t.Fatalf("pause failed: ok=%v err=%v", ok, err)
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
	for id := range constHotelIDs {
		if !b.hotelRemediateHeldLocked(&hotel{cfg: hotelConfig{ID: id}}) {
			t.Fatalf("const hotel %s must be held", id)
		}
	}
	if !b.hotelRemediateHeldLocked(&hotel{cfg: hotelConfig{ID: "x", ReservedFor: "const-2"}}) {
		t.Fatal("const-reserved hotel must be held")
	}
	if !b.hotelRemediateHeldLocked(&hotel{cfg: hotelConfig{ID: "pool-1", ReservedFor: "customer-1"}}) {
		t.Fatal("reserved hotel must be held")
	}
	if !b.hotelRemediateHeldLocked(&hotel{cfg: hotelConfig{ID: "pool-3", LentFrom: "customer-1"}}) {
		t.Fatal("lent hotel must be held")
	}
	if !b.hotelRemediateHeldLocked(&hotel{cfg: hotelConfig{ID: "pool-4", PinOnly: true}}) {
		t.Fatal("pin_only hotel must be held")
	}
	if !b.hotelRemediateHeldLocked(&hotel{cfg: hotelConfig{ID: "pool-5", CustomGuestHold: &customGuestHold{Launch: "cg-0123456789ab"}}}) {
		t.Fatal("custom guest held hotel must be held")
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

// newRemediatePoolChain builds a real ready-room pool broker with autopilot
// alarms + remediate enabled and floor crossed on open hotels.
func newRemediatePoolChain(t *testing.T, ids []string) *poolChain {
	t.Helper()
	pc := newPoolChain(t, ids, func(c *config) {
		c.AutopilotAlarms = &autopilotAlarmsConfig{
			FloorGuests:      []string{"g1"},
			FloorFreeRooms:   8,
			FloorFreePct:     -1,
			FloorHoldSeconds: 1,
		}
		c.AutopilotRemediate = &autopilotRemediateConfig{
			FloorHoldSeconds: 1,
		}
	})
	for _, id := range ids {
		pc.hotels[id].slots = 10
		pc.up(id)
		// Leave 2 free rooms per hotel (under the 8-room floor).
		pc.b.mu.Lock()
		h := pc.b.hotelByID(id)
		h.slots = 10
		h.queued = 8
		h.listOK = true
		h.listSilent = false
		h.listAnswered = time.Now()
		pc.b.pool.hotel(id).listed = true
		pc.b.mu.Unlock()
	}
	return pc
}

// setFaultStoppedRefill simulates a refill that a non-operator path paused and
// explicitly marked resumable by Autopilot.
func setFaultStoppedRefill(pc *poolChain) {
	pc.b.mu.Lock()
	defer pc.b.mu.Unlock()
	s := pc.b.pool.settings
	s.RefillPerSecond = 0
	s.RefillDuringClaims = 0
	s.RefillResumableByAutopilot = true
	pc.b.pool.settings = s
}

func TestRemediateResumesRefillRespectsStartGraceAndSaveError(t *testing.T) {
	pc := newRemediatePoolChain(t, []string{"a"})
	setFaultStoppedRefill(pc)

	t0 := time.Now()
	st := &remediateState{started: t0, savedRPS: 4, savedDuring: 1}

	// Within the 2-minute startup grace: must not resume refill.
	pc.b.remediatePass(st, t0.Add(time.Minute))
	pc.b.remediatePass(st, t0.Add(remediateStartGrace-time.Second))
	pc.b.mu.Lock()
	rps := pc.b.pool.settings.RefillPerSecond
	pc.b.mu.Unlock()
	if rps != 0 {
		t.Fatalf("refill resumed during start grace: rps=%v", rps)
	}

	// First pass after grace starts the floor hold timer; second pass crosses
	// the hold. Inject a save failure first: memory must stay 0.
	origSync := poolSyncFile
	poolSyncFile = func(*os.File) error { return errors.New("disk full") }
	tAfterGrace := t0.Add(remediateStartGrace + time.Second)
	pc.b.remediatePass(st, tAfterGrace)
	pc.b.remediatePass(st, tAfterGrace.Add(2*time.Second))
	poolSyncFile = origSync

	pc.b.mu.Lock()
	rps = pc.b.pool.settings.RefillPerSecond
	pc.b.mu.Unlock()
	if rps != 0 {
		t.Fatalf("refill changed in memory despite save error: rps=%v", rps)
	}

	// With disk healthy again, the next pass saves durably and resumes refill.
	pc.b.remediatePass(st, tAfterGrace.Add(4*time.Second))
	pc.b.mu.Lock()
	rps = pc.b.pool.settings.RefillPerSecond
	pc.b.mu.Unlock()
	if rps != 4 {
		t.Fatalf("expected refill resumed to 4, got %v", rps)
	}
	loaded, err := loadReadyRoomsSettings(pc.stateDir, pc.b.pool)
	if err != nil || loaded.RefillPerSecond != 4 || loaded.RefillResumableByAutopilot {
		t.Fatalf("persisted settings mismatch: %+v err=%v", loaded, err)
	}
}

func TestRemediatePauseAndConstBlockRefill(t *testing.T) {
	// Single open hotel paused: fleet refill resume is blocked.
	pc := newRemediatePoolChain(t, []string{"a"})
	setFaultStoppedRefill(pc)
	if ok, err := pc.b.setAutopilotPause("a", true); !ok || err != nil {
		t.Fatalf("pause a: ok=%v err=%v", ok, err)
	}

	t0 := time.Now()
	st := &remediateState{started: t0.Add(-remediateStartGrace - time.Second), savedRPS: 4, savedDuring: 1}
	pc.b.remediatePass(st, t0)
	pc.b.remediatePass(st, t0.Add(2*time.Second))
	pc.b.mu.Lock()
	rps := pc.b.pool.settings.RefillPerSecond
	whyPaused := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("a"), pc.b.pool.hotel("a"), t0.Add(2*time.Second))
	pc.b.mu.Unlock()
	if rps != 0 {
		t.Fatalf("paused-only hotel must block refill resume: rps=%v", rps)
	}
	if whyPaused != "autopilot paused" {
		t.Fatalf("paused hotel must refuse pool creates, got %q", whyPaused)
	}

	// Two hotels (a paused, b open) plus a const hotel (nc-sealed):
	// remediate resumes refill because b is open; paused hotel a refuses pool
	// creates, while unreserved const hotel nc-sealed is held out of remediate's
	// openOK count without breaking normal pool creates.
	pc2 := newRemediatePoolChain(t, []string{"a", "b", "nc-sealed"})
	setFaultStoppedRefill(pc2)
	if ok, err := pc2.b.setAutopilotPause("a", true); !ok || err != nil {
		t.Fatalf("pause a: ok=%v err=%v", ok, err)
	}
	st2 := &remediateState{started: t0.Add(-remediateStartGrace - time.Second), savedRPS: 4, savedDuring: 1}
	pc2.b.remediatePass(st2, t0)
	pc2.b.remediatePass(st2, t0.Add(2*time.Second))
	pc2.b.mu.Lock()
	rps2 := pc2.b.pool.settings.RefillPerSecond
	whyA := pc2.b.poolCreateRefusalLocked(pc2.b.hotelByID("a"), pc2.b.pool.hotel("a"), t0.Add(2*time.Second))
	whyB := pc2.b.poolCreateRefusalLocked(pc2.b.hotelByID("b"), pc2.b.pool.hotel("b"), t0.Add(2*time.Second))
	constHeld := pc2.b.hotelRemediateHeldLocked(pc2.b.hotelByID("nc-sealed"))
	pc2.b.mu.Unlock()
	if rps2 != 4 {
		t.Fatalf("open hotel b should allow refill resume: got rps=%v", rps2)
	}
	if whyA != "autopilot paused" {
		t.Fatalf("paused hotel a must still refuse pool creates, got %q", whyA)
	}
	if whyB != "" {
		t.Fatalf("open hotel b must allow pool creates, got %q", whyB)
	}
	if !constHeld {
		t.Fatal("const hotel nc-sealed must stay held out of remediate openOK")
	}
}

func TestRemediateRespectsOperatorZeroRefill(t *testing.T) {
	pc := newRemediatePoolChain(t, []string{"a"})
	// Operator intentionally sets refill_per_second=0 through the operator route.
	stCode, doc := pc.operator("PUT", "/v1/broker/ready-rooms", map[string]any{
		"per_hotel":            map[string]int{"node-22": 2},
		"refill_per_second":    0,
		"refill_during_claims": 0,
		"reserve_share":        0.25,
	})
	if stCode != 200 {
		t.Fatalf("PUT ready-rooms failed: %d %v", stCode, doc)
	}
	loaded, err := loadReadyRoomsSettings(pc.stateDir, pc.b.pool)
	if err != nil || loaded.RefillResumableByAutopilot {
		t.Fatalf("operator zero intent must stay non-resumable: %+v err=%v", loaded, err)
	}

	t0 := time.Now()
	st := &remediateState{started: t0.Add(-remediateStartGrace - time.Second), savedRPS: 4, savedDuring: 1}
	pc.b.remediatePass(st, t0)
	pc.b.remediatePass(st, t0.Add(2*time.Second))

	pc.b.mu.Lock()
	rps := pc.b.pool.settings.RefillPerSecond
	resumable := pc.b.pool.settings.RefillResumableByAutopilot
	pc.b.mu.Unlock()
	if rps != 0 || resumable {
		t.Fatalf("remediate must respect operator refill=0: rps=%v resumable=%v", rps, resumable)
	}
}

func TestRemediateRespectsPreDeployZeroRefill(t *testing.T) {
	pc := newRemediatePoolChain(t, []string{"a"})
	// Write a pre-PR ready-rooms.json with refill_per_second: 0 and no
	// refill_resumable_by_autopilot field.
	prePR := `{"version":1,"per_hotel":{"node-22":2},"refill_per_second":0,"refill_during_claims":0,"reserve_share":0.25}`
	if err := os.WriteFile(filepath.Join(pc.stateDir, readyRoomsFile), []byte(prePR), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadReadyRoomsSettings(pc.stateDir, pc.b.pool)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.RefillPerSecond != 0 || loaded.RefillResumableByAutopilot {
		t.Fatalf("pre-deploy ready-rooms.json did not load with refill=0 non-resumable: %+v", loaded)
	}
	pc.b.mu.Lock()
	pc.b.pool.settings = loaded
	pc.b.mu.Unlock()

	t0 := time.Now()
	st := &remediateState{started: t0.Add(-remediateStartGrace - time.Second), savedRPS: 4, savedDuring: 1}
	pc.b.remediatePass(st, t0)
	pc.b.remediatePass(st, t0.Add(2*time.Second))

	pc.b.mu.Lock()
	rps := pc.b.pool.settings.RefillPerSecond
	pc.b.mu.Unlock()
	if rps != 0 {
		t.Fatalf("pre-deploy refill_per_second=0 must not be reversed by remediate: got rps=%v", rps)
	}
	// Verify disk file stayed intact with refill_per_second=0 and no corrupt backup.
	reloaded, err := loadReadyRoomsSettings(pc.stateDir, pc.b.pool)
	if err != nil || reloaded.RefillPerSecond != 0 || reloaded.RefillResumableByAutopilot {
		t.Fatalf("pre-deploy ready-rooms.json changed on disk: %+v err=%v", reloaded, err)
	}
	corruptFiles, _ := filepath.Glob(filepath.Join(pc.stateDir, readyRoomsFile+".corrupt-*"))
	if len(corruptFiles) != 0 {
		t.Fatalf("pre-deploy ready-rooms.json was treated as corrupt: %v", corruptFiles)
	}
}

func TestPoolCreateAllowsLentAndUnreservedConstWithAutopilotOff(t *testing.T) {
	pc := newPoolChain(t, []string{"chi-sealed", "lent-1", "held-1", "paused-1"}, nil)
	now := time.Now()
	for _, id := range []string{"chi-sealed", "lent-1", "held-1", "paused-1"} {
		pc.hotels[id].slots = 20
		pc.up(id)
		pc.b.mu.Lock()
		h := pc.b.hotelByID(id)
		h.slots = 20
		h.listOK = true
		h.listAnswered = now
		pc.b.pool.hotel(id).listed = true
		pc.b.mu.Unlock()
	}
	pc.b.mu.Lock()
	pc.b.hotelByID("lent-1").cfg.LentFrom = "const"
	pc.b.hotelByID("held-1").cfg.CustomGuestHold = &customGuestHold{Launch: "cg-0123456789ab"}
	pc.b.autopilotPaused = map[string]bool{"paused-1": true}
	whyConst := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("chi-sealed"), pc.b.pool.hotel("chi-sealed"), now)
	whyLent := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("lent-1"), pc.b.pool.hotel("lent-1"), now)
	whyHeld := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("held-1"), pc.b.pool.hotel("held-1"), now)
	whyPausedOff := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("paused-1"), pc.b.pool.hotel("paused-1"), now)
	pc.b.mu.Unlock()
	if whyConst != "" {
		t.Fatalf("unreserved const hotel must still allow pool creates, got %q", whyConst)
	}
	if whyLent != "" {
		t.Fatalf("lent hotel must still allow pool creates, got %q", whyLent)
	}
	if whyHeld != "custom guest hold" {
		t.Fatalf("held hotel must refuse pool creates, got %q", whyHeld)
	}
	if whyPausedOff != "" {
		t.Fatalf("with autopilot_remediate off, autopilotPaused must not refuse pool creates, got %q", whyPausedOff)
	}

	// Compare with autopilot_remediate ON: lent and unreserved const hotels still
	// allow pool creates (matching main), while paused-1 is refused.
	pc.b.mu.Lock()
	pc.b.cfg.AutopilotRemediate = &autopilotRemediateConfig{}
	fc := pc.b.cfg
	pc.b.fileCfg.Store(&fc)
	whyConstOn := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("chi-sealed"), pc.b.pool.hotel("chi-sealed"), now)
	whyLentOn := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("lent-1"), pc.b.pool.hotel("lent-1"), now)
	whyHeldOn := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("held-1"), pc.b.pool.hotel("held-1"), now)
	whyPausedOn := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("paused-1"), pc.b.pool.hotel("paused-1"), now)
	pc.b.mu.Unlock()
	if whyConstOn != "" {
		t.Fatalf("unreserved const hotel must still allow pool creates with autopilot on, got %q", whyConstOn)
	}
	if whyLentOn != "" {
		t.Fatalf("lent hotel must still allow pool creates with autopilot on, got %q", whyLentOn)
	}
	if whyHeldOn != "custom guest hold" {
		t.Fatalf("held hotel must refuse pool creates with autopilot on, got %q", whyHeldOn)
	}
	if whyPausedOn != "autopilot paused" {
		t.Fatalf("with autopilot_remediate on, autopilotPaused must refuse pool creates, got %q", whyPausedOn)
	}
}

func TestCorruptAutopilotPauseFileFailsClosed(t *testing.T) {
	pc := newRemediatePoolChain(t, []string{"a"})
	setFaultStoppedRefill(pc)
	corruptRaw := []byte("{corrupt json")
	pausePath := filepath.Join(pc.stateDir, remediateFile)
	if err := os.WriteFile(pausePath, corruptRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	pc.b.loadAutopilotPause()
	pc.b.mu.Lock()
	paused := pc.b.hotelAutopilotPausedLocked(pc.b.hotelByID("a"))
	pc.b.mu.Unlock()
	if !paused {
		t.Fatal("corrupt autopilot-pause.json must fail closed (treat hotels as paused)")
	}
	t0 := time.Now()
	st := &remediateState{started: t0.Add(-remediateStartGrace - time.Second), savedRPS: 4, savedDuring: 1}
	pc.b.remediatePass(st, t0)
	pc.b.remediatePass(st, t0.Add(2*time.Second))
	pc.b.mu.Lock()
	rps := pc.b.pool.settings.RefillPerSecond
	pc.b.mu.Unlock()
	if rps != 0 {
		t.Fatalf("corrupt pause file must block refill resume: got rps=%v", rps)
	}
	if _, err := pc.b.setAutopilotPause("a", false); err == nil {
		t.Fatal("setAutopilotPause must refuse to overwrite corrupt file")
	}
	gotRaw, err := os.ReadFile(pausePath)
	if err != nil || string(gotRaw) != string(corruptRaw) {
		t.Fatalf("corrupt file was modified: %q err=%v", string(gotRaw), err)
	}
	doc := map[string]any{}
	hotels := []map[string]any{{"id": "a"}}
	pc.b.mu.Lock()
	pc.b.remediateDocLocked(doc, hotels)
	pc.b.mu.Unlock()
	rem, _ := doc["autopilot_remediate"].(map[string]any)
	if rem["pause_file_corrupt"] != true {
		t.Fatalf("expected pause_file_corrupt=true in remediateDocLocked, got %v", rem)
	}
	if hotels[0]["autopilot_pause"] != true {
		t.Fatalf("expected hotel autopilot_pause=true when pause file is corrupt, got %v", hotels[0])
	}
}

// Checklist 0.2: silent / never-listed / !listOK hotels are not open capacity.
// This test proves the guard actually blocks resume: the exact same setup
// resumes refill once the hotel answers again.
func TestRemediateSkipsSilentAndUnknownList(t *testing.T) {
	pc := newRemediatePoolChain(t, []string{"a"})
	setFaultStoppedRefill(pc)

	t0 := time.Now()
	st := &remediateState{started: t0.Add(-remediateStartGrace - time.Second), savedRPS: 4, savedDuring: 1}

	// Mark hotel a list-silent: remediate must NOT resume refill.
	pc.b.mu.Lock()
	pc.b.hotelByID("a").listSilent = true
	pc.b.mu.Unlock()

	pc.b.remediatePass(st, t0)
	pc.b.remediatePass(st, t0.Add(2*time.Second))
	pc.b.mu.Lock()
	afterSilent := pc.b.pool.settings.RefillPerSecond
	pc.b.mu.Unlock()
	if afterSilent != 0 {
		t.Fatalf("silent hotel must block refill resume: got rps=%v", afterSilent)
	}

	// Clear silence and verify the exact same chain now resumes refill,
	// proving this test would fail without the silent-list guard.
	pc.b.mu.Lock()
	h := pc.b.hotelByID("a")
	h.listSilent = false
	h.listOK = true
	h.listAnswered = t0.Add(3 * time.Second)
	pc.b.mu.Unlock()
	// Reset rate-limit stamp from the page-only alert so the recovery pass runs.
	st.lastRefillAt = time.Time{}

	pc.b.remediatePass(st, t0.Add(4*time.Second))
	pc.b.mu.Lock()
	afterAnswer := pc.b.pool.settings.RefillPerSecond
	pc.b.mu.Unlock()
	if afterAnswer != 4 {
		t.Fatalf("expected refill resume once hotel answers again, got rps=%v", afterAnswer)
	}
}
