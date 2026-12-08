// Runtime max_slots of config file hotels survive a restart (Autopilot F4).
//
// A joined hotel keeps max_slots in state_dir/hotels.json. A config file
// hotel's PATCH {"max_slots": ...} used to live in memory only, so a broker
// restart put back the file value and undid an operator desk slot cap. Now
// that PATCH is kept in state_dir/hotel-max-slots.json with the file's own
// max_slots at the time (config_max_slots). At start, a saved cap applies
// only while the file still says config_max_slots: once someone changed the
// file, the file wins and the record is dropped. Same pattern as drains.go.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

const maxSlotsFile = "hotel-max-slots.json"

// maxSlotsRecord is one config file hotel's PATCHed slot cap.
type maxSlotsRecord struct {
	MaxSlots       int `json:"max_slots"`
	ConfigMaxSlots int `json:"config_max_slots"` // the file's max_slots when the PATCH came
}

// noteConfigMaxSlotsLocked records h's max_slots after a PATCH changed it.
// Caller holds b.mu and hotelsMutationMu.
func (b *broker) noteConfigMaxSlotsLocked(h *hotel) {
	if b.maxSlots == nil {
		b.maxSlots = map[string]maxSlotsRecord{}
	}
	if h.cfg.MaxSlots == h.fileMaxSlots {
		delete(b.maxSlots, h.cfg.ID) // back to what the file says: nothing to keep
	} else {
		b.maxSlots[h.cfg.ID] = maxSlotsRecord{MaxSlots: h.cfg.MaxSlots, ConfigMaxSlots: h.fileMaxSlots}
	}
}

// saveConfigMaxSlotsLocked writes state_dir/hotel-max-slots.json. Caller holds
// b.mu and hotelsMutationMu.
func (b *broker) saveConfigMaxSlotsLocked() error {
	if b.cfg.StateDir == "" {
		return errors.New("no state_dir")
	}
	out := map[string]maxSlotsRecord{}
	for id, r := range b.maxSlots {
		out[id] = r
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		return err
	}
	return writeFileDurable(filepath.Join(b.cfg.StateDir, maxSlotsFile), raw)
}

// loadConfigMaxSlots applies state_dir/hotel-max-slots.json to the config file
// hotels at start. A record whose config_max_slots is no longer the file's
// max_slots, or whose hotel left the file, is dropped. A file that does not
// read keeps the config file's max_slots and is logged: it is never a reason
// not to start.
func (b *broker) loadConfigMaxSlots() {
	b.maxSlots = map[string]maxSlotsRecord{}
	for _, h := range b.hotelList() {
		if !h.runtime {
			h.fileMaxSlots = h.cfg.MaxSlots
		}
	}
	if b.cfg.StateDir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(b.cfg.StateDir, maxSlotsFile))
	if os.IsNotExist(err) {
		return
	}
	var saved map[string]maxSlotsRecord
	if err == nil {
		err = json.Unmarshal(raw, &saved)
	}
	if err != nil {
		path := filepath.Join(b.cfg.StateDir, maxSlotsFile)
		aside := path + ".corrupt-" + time.Now().UTC().Format("20060102T150405Z")
		kept := "the old file was not kept aside"
		if werr := os.WriteFile(aside, raw, 0o600); werr == nil {
			kept = "the old file is kept at " + aside
		}
		b.alerts.send("OPS-ALERT", b.alerts.opsChat, fmt.Sprintf("MAX_SLOTS NOT LOADED: %s: %v; config file max_slots apply, so a hotel capped by PATCH is back to the file value; %s. Re-set by PATCH.", maxSlotsFile, err, kept), nil, nil)
		return
	}
	dropped := false
	for id, r := range saved {
		h := b.hotelByID(id)
		switch {
		case h == nil || h.runtime:
			dropped = true
		case r.ConfigMaxSlots != h.fileMaxSlots:
			log.Printf("hotel %s: saved max_slots %d dropped: the config file's max_slots changed since (file wins)", id, r.MaxSlots)
			dropped = true
		case r.MaxSlots < 0:
			log.Printf("hotel %s: saved max_slots %d dropped: invalid", id, r.MaxSlots)
			dropped = true
		default:
			h.cfg.MaxSlots = r.MaxSlots
			b.maxSlots[id] = r
			log.Printf("hotel %s: max_slots %d kept from before the restart (%s)", id, r.MaxSlots, maxSlotsFile)
		}
	}
	if dropped {
		if err := b.saveConfigMaxSlotsLocked(); err != nil {
			log.Printf("%s not rewritten: %v", maxSlotsFile, err)
		}
	}
}
