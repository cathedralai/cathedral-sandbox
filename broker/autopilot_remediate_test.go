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

// setFaultStoppedRefill simulates a refill that stopped without operator
// intent (e.g. paused by autopilot or cleared by fault).
func setFaultStoppedRefill(pc *poolChain) {
	pc.b.mu.Lock()
	defer pc.b.mu.Unlock()
	s := pc.b.pool.settings
	s.RefillPerSecond = 0
	s.RefillDuringClaims = 0
	s.RefillStoppedByOperator = false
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
	if err != nil || loaded.RefillPerSecond != 4 || loaded.RefillStoppedByOperator {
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
	// remediate resumes refill because b is open, but pool creates stay
	// refused on both paused hotel a and const hotel nc-sealed.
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
	whyConst := pc2.b.poolCreateRefusalLocked(pc2.b.hotelByID("nc-sealed"), pc2.b.pool.hotel("nc-sealed"), t0.Add(2*time.Second))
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
	if whyConst != "const hotel" {
		t.Fatalf("const hotel nc-sealed must refuse pool creates, got %q", whyConst)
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
	if err != nil || !loaded.RefillStoppedByOperator {
		t.Fatalf("operator zero intent must persist: %+v err=%v", loaded, err)
	}

	t0 := time.Now()
	st := &remediateState{started: t0.Add(-remediateStartGrace - time.Second), savedRPS: 4, savedDuring: 1}
	pc.b.remediatePass(st, t0)
	pc.b.remediatePass(st, t0.Add(2*time.Second))

	pc.b.mu.Lock()
	rps := pc.b.pool.settings.RefillPerSecond
	opStopped := pc.b.pool.settings.RefillStoppedByOperator
	pc.b.mu.Unlock()
	if rps != 0 || !opStopped {
		t.Fatalf("remediate must respect operator refill=0: rps=%v opStopped=%v", rps, opStopped)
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
