// Autopilot remediate (set-and-forget Phase 2): safe closed-loop actions only.
//
//	"autopilot_remediate": {}
//
// turns the controller on with defaults. Absent: off (alarms may still page).
// A reload applies it. Running customer rooms are never stopped, drained,
// deleted, or slot-capped by this loop.
//
// What it may do:
//   - Resume fleet ready-room refill when the capacity floor is low and
//     refill_per_second stopped (0) with the positive
//     refill_resumable_by_autopilot mark set, after the 2-minute startup grace,
//     and enough open customer hotels are not disk-stopped / silent / paused.
//   - Honour per-hotel autopilot_pause (state_dir/autopilot-pause.json):
//     paused hotels are skipped by remediate and (when remediate is on) refused
//     pool creates; held/dedicated/pin_only/const hotels are page-only (never
//     auto-touched by remediate).
//
// What it never does: drain, lower max_slots, delete rooms/snapshots/
// workspaces, override an operator's deliberate refill_per_second=0, or act on
// reserved/lent/pin_only/const hotels.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	remediateFile       = "autopilot-pause.json"
	remediateJournal    = "autopilot-remediate.jsonl"
	remediateEveryDef   = 30 * time.Second
	remediateFloorHold  = 60 * time.Second
	remediateStartGrace = alarmStartGrace // 2 minutes after start before acting
	remediateRepeatMin  = 15 * time.Minute
	remediateDefaultRPS = 4.0
)

type autopilotRemediateConfig struct {
	// FloorRefill: resume ready-room refill when the customer floor is low
	// and refill is stopped. Default on when the block is present.
	FloorRefill *bool `json:"floor_refill,omitempty"`
	// EverySeconds: check cadence. 0: 30.
	EverySeconds int `json:"every_seconds,omitempty"`
	// FloorHoldSeconds: floor must stay low this long before acting. 0: 60.
	FloorHoldSeconds int `json:"floor_hold_seconds,omitempty"`
}

func (c *autopilotRemediateConfig) validate(guests map[string]bool) error {
	if c == nil {
		return nil
	}
	if c.EverySeconds < 0 || (c.EverySeconds > 0 && c.EverySeconds < 5) || c.EverySeconds > 600 {
		return errors.New("config: autopilot_remediate.every_seconds must be 0 (30) or 5 to 600")
	}
	if c.FloorHoldSeconds < 0 || c.FloorHoldSeconds > 3600 {
		return errors.New("config: autopilot_remediate.floor_hold_seconds must be 0 (60) to 3600")
	}
	// Floor guests come from autopilot_alarms when present; else default guest.
	_ = guests
	return nil
}

func (c *autopilotRemediateConfig) floorRefillOn() bool {
	if c == nil {
		return false
	}
	if c.FloorRefill == nil {
		return true
	}
	return *c.FloorRefill
}

func (c *autopilotRemediateConfig) every() time.Duration {
	if c != nil && c.EverySeconds > 0 {
		return time.Duration(c.EverySeconds) * time.Second
	}
	return remediateEveryDef
}

func (c *autopilotRemediateConfig) floorHold() time.Duration {
	if c != nil && c.FloorHoldSeconds > 0 {
		return time.Duration(c.FloorHoldSeconds) * time.Second
	}
	return remediateFloorHold
}

func (b *broker) remediateCfg() *autopilotRemediateConfig {
	if fc := b.fileCfg.Load(); fc != nil {
		return fc.AutopilotRemediate
	}
	return b.cfg.AutopilotRemediate
}

type remediateState struct {
	started      time.Time
	floorLow     bool
	floorSince   time.Time
	lastRefillAt time.Time
	savedRPS     float64
	savedDuring  float64
}

// hotelAutopilotPausedLocked reports whether remediate and pool refill must
// skip h. Fails closed if autopilot-pause.json was unreadable or corrupt.
// Caller holds b.mu.
func (b *broker) hotelAutopilotPausedLocked(h *hotel) bool {
	if h == nil {
		return false
	}
	if b.autopilotPauseCorrupt {
		return true
	}
	if b.autopilotPaused == nil {
		return false
	}
	return b.autopilotPaused[h.cfg.ID]
}

// hotelRemediateHeldLocked: paying/held/const capacity -- page only, never auto-act.
func (b *broker) hotelRemediateHeldLocked(h *hotel) bool {
	if h == nil {
		return true
	}
	if isConstHotel(h) {
		return true
	}
	if h.reservedFor() != "" || h.lentFrom() != "" || h.pinOnly() || h.held() {
		return true
	}
	return false
}

func (b *broker) loadAutopilotPause() {
	b.autopilotPaused = map[string]bool{}
	b.autopilotPauseCorrupt = false
	if b.cfg.StateDir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(b.cfg.StateDir, remediateFile))
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		b.autopilotPauseCorrupt = true
		msg := fmt.Sprintf("%s not read (%v); failing closed with all hotels autopilot-paused", remediateFile, err)
		if b.alerts != nil {
			b.alerts.send("OPS-ALERT", b.alerts.opsChat, msg, nil, nil)
		} else {
			log.Printf("[OPS-ALERT] %s", msg)
		}
		return
	}
	var saved map[string]bool
	if err := json.Unmarshal(raw, &saved); err != nil {
		b.autopilotPauseCorrupt = true
		msg := fmt.Sprintf("%s corrupt (%v); failing closed with all hotels autopilot-paused", remediateFile, err)
		if b.alerts != nil {
			b.alerts.send("OPS-ALERT", b.alerts.opsChat, msg, nil, nil)
		} else {
			log.Printf("[OPS-ALERT] %s", msg)
		}
		return
	}
	for id, on := range saved {
		if on {
			b.autopilotPaused[id] = true
		}
	}
}

func (b *broker) writeAutopilotPauseFile(paused map[string]bool) error {
	if b.cfg.StateDir == "" {
		return nil
	}
	out := map[string]bool{}
	for id, on := range paused {
		if on {
			out[id] = true
		}
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		return err
	}
	return writeFileDurable(filepath.Join(b.cfg.StateDir, remediateFile), raw)
}

// setAutopilotPause writes the pause map durably outside b.mu before applying
// it in memory. Returns (found, writeErr).
func (b *broker) setAutopilotPause(hotelID string, pause bool) (bool, error) {
	b.autopilotPauseSaveMu.Lock()
	defer b.autopilotPauseSaveMu.Unlock()

	b.mu.Lock()
	h := b.hotelByID(hotelID)
	if h == nil {
		b.mu.Unlock()
		return false, nil
	}
	if b.autopilotPauseCorrupt {
		b.mu.Unlock()
		return true, fmt.Errorf("%s is corrupt on disk; fix or remove it before changing pauses", remediateFile)
	}
	next := make(map[string]bool, len(b.autopilotPaused)+1)
	for id, on := range b.autopilotPaused {
		if on {
			next[id] = true
		}
	}
	if pause {
		next[hotelID] = true
	} else {
		delete(next, hotelID)
	}
	b.mu.Unlock()

	if err := b.writeAutopilotPauseFile(next); err != nil {
		log.Printf("%s not written: %v", remediateFile, err)
		return true, err
	}

	b.mu.Lock()
	b.autopilotPaused = next
	b.mu.Unlock()

	b.journalRemediateLockedFile(fmt.Sprintf("pause=%v hotel=%s", pause, hotelID))
	return true, nil
}

func (b *broker) journalRemediate(line string) {
	b.autopilotPauseSaveMu.Lock()
	defer b.autopilotPauseSaveMu.Unlock()
	b.journalRemediateLockedFile(line)
}

func (b *broker) journalRemediateLockedFile(line string) {
	if b.cfg.StateDir == "" {
		return
	}
	path := filepath.Join(b.cfg.StateDir, remediateJournal)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().UTC().Format(time.RFC3339Nano), line)
}

func (b *broker) remediateAlert(text string) {
	line := "AUTO-REMEDIATE: " + text
	if b.alerts != nil {
		b.alerts.send("OPS-ALERT", b.alerts.opsChat, line, nil, nil)
	} else {
		log.Printf("[OPS-ALERT] %s", line)
	}
}

// remediatePass runs one safe closed-loop check.
func (b *broker) remediatePass(st *remediateState, now time.Time) {
	c := b.remediateCfg()
	if c == nil {
		*st = remediateState{started: st.started, savedRPS: st.savedRPS, savedDuring: st.savedDuring}
		return
	}
	// Startup grace (2 min, matching alarmStartGrace): wait for hotel lists to
	// settle before evaluating the floor or resuming refill.
	if !st.started.IsZero() && now.Sub(st.started) < remediateStartGrace {
		b.mu.Lock()
		if b.pool != nil && b.pool.settings.RefillPerSecond > 0 {
			st.savedRPS = b.pool.settings.RefillPerSecond
			st.savedDuring = b.pool.settings.RefillDuringClaims
		}
		b.mu.Unlock()
		return
	}

	alarms := b.alarmsCfg()
	guestIDs := []string{alarmFloorGuestDefault}
	if alarms != nil && alarms.floorOn() {
		guestIDs = alarms.floorGuests()
	}

	b.mu.Lock()
	reading := b.customerFloorReading(guestIDs, now)
	floorCfg := alarms
	if floorCfg == nil {
		floorCfg = &autopilotAlarmsConfig{} // defaults: 8 rooms / 20%
	}
	low := floorCfg.floorOn() && floorCfg.floorLow(reading)
	if low != st.floorLow {
		st.floorLow = low
		st.floorSince = now
	}
	held := !st.floorSince.IsZero() && now.Sub(st.floorSince) >= c.floorHold()

	refillStopped := false
	if b.pool != nil {
		rps := b.pool.settings.RefillPerSecond
		during := b.pool.settings.RefillDuringClaims
		if rps > 0 {
			st.savedRPS, st.savedDuring = rps, during
		}
		// Positive opt-in: resume refill only when a non-operator path explicitly
		// marked refill_resumable_by_autopilot. Pre-deploy files and operator
		// PUT refill_per_second=0 have this false so Autopilot stays hands off.
		refillStopped = rps == 0 && b.pool.settings.RefillResumableByAutopilot
	}

	openOK := 0
	var skipped []string
	for _, h := range b.hotelList() {
		if b.hotelRemediateHeldLocked(h) {
			skipped = append(skipped, h.cfg.ID+":held")
			continue
		}
		if b.hotelAutopilotPausedLocked(h) {
			skipped = append(skipped, h.cfg.ID+":paused")
			continue
		}
		// Fail closed: empty/unknown list proves nothing (hotel checklist 0.2).
		// Never treat a silent, unanswered, or never-listed hotel as open capacity.
		if !h.ok || h.listSilent || h.drain() || h.listAnswered.IsZero() || !h.listOK {
			continue
		}
		if b.pool != nil {
			if ph := b.pool.hotel(h.cfg.ID); ph != nil && b.poolDiskStoppedLocked(h, ph) {
				continue
			}
		}
		openOK++
	}
	sort.Strings(skipped)

	doRefill := c.floorRefillOn() && low && held && refillStopped && openOK > 0 && b.pool != nil
	if doRefill && !st.lastRefillAt.IsZero() && now.Sub(st.lastRefillAt) < remediateRepeatMin {
		doRefill = false
	}

	pageOnly := false
	if !doRefill && c.floorRefillOn() && low && held && refillStopped && openOK == 0 {
		if st.lastRefillAt.IsZero() || now.Sub(st.lastRefillAt) >= remediateRepeatMin {
			st.lastRefillAt = now
			pageOnly = true
		}
	}
	p := b.pool
	b.mu.Unlock()

	if doRefill && p != nil {
		newRPS := st.savedRPS
		newDuring := st.savedDuring
		if newRPS <= 0 {
			newRPS = remediateDefaultRPS
			newDuring = 1
		}
		// Take p.saveMu outside b.mu (same lock order as putReadyRooms,
		// pool_settings.go:399-401), save durably first, and only apply in
		// memory if the write succeeds.
		p.saveMu.Lock()
		b.mu.Lock()
		if p.settings.RefillPerSecond != 0 || !p.settings.RefillResumableByAutopilot || b.autopilotPauseCorrupt {
			b.mu.Unlock()
			p.saveMu.Unlock()
			return
		}
		saveSettings := p.settings
		perHotel := make(map[string]int, len(p.settings.PerHotel))
		for k, v := range p.settings.PerHotel {
			perHotel[k] = v
		}
		saveSettings.PerHotel = perHotel
		saveSettings.RefillPerSecond = newRPS
		saveSettings.RefillDuringClaims = newDuring
		saveSettings.RefillResumableByAutopilot = false
		b.mu.Unlock()

		if err := b.saveReadyRoomsSettings(saveSettings); err != nil {
			p.saveMu.Unlock()
			log.Printf("autopilot remediate: ready-rooms settings not written: %v; refill not resumed", err)
			return
		}

		b.mu.Lock()
		p.settings = saveSettings
		b.setPoolMaxRoomsLocked()
		st.lastRefillAt = now
		b.mu.Unlock()
		p.saveMu.Unlock()

		b.journalRemediate(fmt.Sprintf("resume_refill rps=%.2f during=%.2f floor_free=%d slots=%d open_ok=%d",
			newRPS, newDuring, reading.free, reading.slots, openOK))
		b.remediateAlert(fmt.Sprintf(
			"resumed ready-room refill (%.2f/s) because customer floor stayed low (%d free of %d slots) for %s and %d open hotels can take rooms. Skipped held/paused: [%s]. No room was drained or deleted.",
			newRPS, reading.free, reading.slots, c.floorHold().Round(time.Second), openOK, strings.Join(skipped, ", ")))
	} else if pageOnly {
		b.remediateAlert(fmt.Sprintf(
			"capacity floor low (%d free of %d slots) and refill is stopped, but no open non-held hotel can take rooms yet (disk/silent/paused). Page only: buy/grow capacity or clear silence. Skipped: [%s].",
			reading.free, reading.slots, strings.Join(skipped, ", ")))
	}
}

func (b *broker) runRemediate(ctx context.Context) {
	if trialSkips("autopilot remediate") {
		return
	}
	st := &remediateState{started: time.Now(), savedRPS: remediateDefaultRPS, savedDuring: 1}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(b.remediateCfg().every()):
		}
		b.remediatePass(st, time.Now())
	}
}

// remediateDocLocked adds controller state to the operator capacity doc.
// Caller holds b.mu for pause map reads; hotels slice is already built.
func (b *broker) remediateDocLocked(doc map[string]any, hotels []map[string]any) {
	c := b.remediateCfg()
	paused := []string{}
	for id, on := range b.autopilotPaused {
		if on {
			paused = append(paused, id)
		}
	}
	sort.Strings(paused)
	rem := map[string]any{
		"on":           c != nil,
		"floor_refill": c != nil && c.floorRefillOn(),
		"paused":       paused,
	}
	if b.autopilotPauseCorrupt {
		rem["pause_file_corrupt"] = true
	}
	doc["autopilot_remediate"] = rem
	for _, h := range hotels {
		id, _ := h["id"].(string)
		h["autopilot_pause"] = b.autopilotPauseCorrupt || (b.autopilotPaused != nil && b.autopilotPaused[id])
	}
}
