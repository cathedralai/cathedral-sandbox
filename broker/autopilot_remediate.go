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
 //     refill_per_second was stopped (0), and enough open customer hotels
 //     are not disk-stopped / silent / paused.
//   - Honour per-hotel autopilot_pause (state_dir/autopilot-pause.json):
 //     paused hotels are skipped; held/dedicated/pin_only hotels are
 //     page-only (never auto-touched).
//
 // What it never does: drain, lower max_slots, delete rooms/snapshots/
 // workspaces, or act on reserved/lent/pin_only/const hotels.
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

// hotelAutopilotPausedLocked reports whether remediate must skip h.
// Caller holds b.mu.
func (b *broker) hotelAutopilotPausedLocked(h *hotel) bool {
	if h == nil || b.autopilotPaused == nil {
		return false
	}
	return b.autopilotPaused[h.cfg.ID]
}

 // hotelRemediateHeldLocked: paying/held capacity — page only, never auto-act.
func (b *broker) hotelRemediateHeldLocked(h *hotel) bool {
	if h == nil {
		return true
	}
	if h.cfg.ID == "nc-sealed" || h.cfg.ID == "chi-sealed" {
		return true
	}
	if h.reservedFor() != "" || h.lentFrom() != "" || h.pinOnly() {
		return true
	}
	return false
}

func (b *broker) loadAutopilotPause() {
	b.autopilotPaused = map[string]bool{}
	if b.cfg.StateDir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(b.cfg.StateDir, remediateFile))
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		log.Printf("%s not read: %v", remediateFile, err)
		return
	}
	var saved map[string]bool
	if err := json.Unmarshal(raw, &saved); err != nil {
		log.Printf("%s corrupt: %v", remediateFile, err)
		return
	}
	for id, on := range saved {
		if on {
			b.autopilotPaused[id] = true
		}
	}
}

func (b *broker) saveAutopilotPauseLocked() {
	if b.cfg.StateDir == "" {
		return
	}
	out := map[string]bool{}
	for id, on := range b.autopilotPaused {
		if on {
			out[id] = true
		}
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		return
	}
	if err := writeFileDurable(filepath.Join(b.cfg.StateDir, remediateFile), raw); err != nil {
		log.Printf("%s not written: %v", remediateFile, err)
	}
}

func (b *broker) setAutopilotPause(hotelID string, pause bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := b.hotelByID(hotelID)
	if h == nil {
		return false
	}
	if b.autopilotPaused == nil {
		b.autopilotPaused = map[string]bool{}
	}
	if pause {
		b.autopilotPaused[hotelID] = true
	} else {
		delete(b.autopilotPaused, hotelID)
	}
	b.saveAutopilotPauseLocked()
	b.journalRemediateLocked(fmt.Sprintf("pause=%v hotel=%s", pause, hotelID))
	return true
}

func (b *broker) journalRemediateLocked(line string) {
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
	var rps, during float64
	if b.pool != nil {
		rps = b.pool.settings.RefillPerSecond
		during = b.pool.settings.RefillDuringClaims
		refillStopped = rps == 0
		if rps > 0 {
			st.savedRPS, st.savedDuring = rps, during
		}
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
		// Fail closed: empty/unknown list proves nothing (hotel checklist §0.2).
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

	var newRPS, newDuring float64
	var saveSettings readyRoomsSettings
	pageOnly := false
	if doRefill {
		newRPS = st.savedRPS
		newDuring = st.savedDuring
		if newRPS <= 0 {
			newRPS = remediateDefaultRPS
			newDuring = 1
		}
		s := b.pool.settings
		s.RefillPerSecond = newRPS
		s.RefillDuringClaims = newDuring
		b.pool.settings = s
		saveSettings = s
		st.lastRefillAt = now
		b.journalRemediateLocked(fmt.Sprintf("resume_refill rps=%.2f during=%.2f floor_free=%d slots=%d open_ok=%d",
			newRPS, newDuring, reading.free, reading.slots, openOK))
	} else if low && held && refillStopped && openOK == 0 {
		if st.lastRefillAt.IsZero() || now.Sub(st.lastRefillAt) >= remediateRepeatMin {
			st.lastRefillAt = now
			pageOnly = true
		}
	}
	b.mu.Unlock()

	if doRefill {
		_ = b.saveReadyRoomsSettings(saveSettings)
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
	doc["autopilot_remediate"] = map[string]any{
		"on":           c != nil,
		"floor_refill": c != nil && c.floorRefillOn(),
		"paused":       paused,
	}
	for _, h := range hotels {
		id, _ := h["id"].(string)
		h["autopilot_pause"] = b.autopilotPaused != nil && b.autopilotPaused[id]
	}
}
