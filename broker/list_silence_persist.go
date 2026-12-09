// listSilent hotels survive a broker restart (reliability Phase B).
//
// list_silence.go keeps silence in RAM: a restart forgot which hotels had a
// hung room list and briefly re-admitted creates onto them. Now a hotel that
// becomes listSilent is written to state_dir/hotel-list-silent.json; at start
// those hotels are silent again until their next answered list clears them.
package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"
)

const listSilentFile = "hotel-list-silent.json"

// recordListSilentLocked updates h's silent flag in memory without disk I/O.
// Caller holds b.mu and calls saveListSilent after releasing b.mu.
func (b *broker) recordListSilentLocked(h *hotel) {
	if b.listSilentSaved == nil {
		b.listSilentSaved = map[string]time.Time{}
	}
	if h.listSilent {
		b.listSilentSaved[h.cfg.ID] = time.Now().UTC()
	} else {
		delete(b.listSilentSaved, h.cfg.ID)
	}
}

// saveListSilent snapshots b.listSilentSaved under b.mu and writes
// state_dir/hotel-list-silent.json durably outside b.mu.
func (b *broker) saveListSilent() {
	if b.cfg.StateDir == "" {
		return
	}
	b.listSilentSaveMu.Lock()
	defer b.listSilentSaveMu.Unlock()
	b.mu.Lock()
	out := make(map[string]string, len(b.listSilentSaved))
	for id, at := range b.listSilentSaved {
		out[id] = at.UTC().Format(time.RFC3339Nano)
	}
	b.mu.Unlock()
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		return
	}
	if err := writeFileDurable(filepath.Join(b.cfg.StateDir, listSilentFile), raw); err != nil {
		log.Printf("%s not written: %v", listSilentFile, err)
	}
}

// loadListSilent applies state_dir/hotel-list-silent.json at start.
func (b *broker) loadListSilent() {
	b.listSilentSaved = map[string]time.Time{}
	if b.cfg.StateDir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(b.cfg.StateDir, listSilentFile))
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		log.Printf("%s not read: %v", listSilentFile, err)
		return
	}
	var saved map[string]string
	if err := json.Unmarshal(raw, &saved); err != nil {
		log.Printf("%s corrupt: %v", listSilentFile, err)
		return
	}
	now := time.Now()
	for id, rawAt := range saved {
		h := b.hotelByID(id)
		if h == nil {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, rawAt)
		if err != nil {
			at, err = time.Parse(time.RFC3339, rawAt)
		}
		if err != nil {
			at = now
		}
		h.listSilent = true
		h.listFails = listSilentFails
		h.listAnswered = at.Add(-listSilentAfter)
		b.listSilentSaved[id] = at
		log.Printf("hotel %s: listSilent kept from before the restart (%s)", id, listSilentFile)
	}
}
