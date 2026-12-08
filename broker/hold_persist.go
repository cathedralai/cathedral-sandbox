// Hold pressure survives a broker restart (reliability Phase A).
//
// create_hold / snapshot_hold tickets are bound to live HTTP waits, so a
// restart cannot resume those connections. What we keep is the *pressure*:
// how many creates and forks were waiting, by hotel, written to
// state_dir/hold-pressure.json. After start, for holdGrace, placement prefers
// the hold path and refusals carry Retry-After instead of pretending the
// queue was empty (which caused instant 429/503 storms after restarts).
package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"
)

const (
	holdPressureFile = "hold-pressure.json"
	holdGrace        = 2 * time.Minute
)

// holdPressureRecord is the last known wait pressure.
type holdPressureRecord struct {
	SavedAt            time.Time      `json:"saved_at"`
	CreateWaiting      int            `json:"create_waiting"`
	ForkWaitingByHotel map[string]int `json:"fork_waiting_by_hotel"`
}

// noteHoldPressureLocked snapshots the live queues to memory and disk.
// Caller holds b.mu.
func (b *broker) noteHoldPressureLocked() {
	rec := holdPressureRecord{
		SavedAt:            time.Now().UTC(),
		CreateWaiting:      len(b.createLine),
		ForkWaitingByHotel: map[string]int{},
	}
	for _, h := range b.hotelList() {
		if n := len(h.forkLine); n > 0 {
			rec.ForkWaitingByHotel[h.cfg.ID] = n
		}
	}
	b.holdPressure = rec
	if b.cfg.StateDir == "" {
		return
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		return
	}
	if err := writeFileDurable(filepath.Join(b.cfg.StateDir, holdPressureFile), raw); err != nil {
		log.Printf("%s not written: %v", holdPressureFile, err)
	}
}

// loadHoldPressure reads state_dir/hold-pressure.json at start. A recent
// record arms holdGraceUntil so post-restart creates still wait / retry.
func (b *broker) loadHoldPressure() {
	b.holdPressure = holdPressureRecord{}
	b.holdGraceUntil = time.Time{}
	if b.cfg.StateDir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(b.cfg.StateDir, holdPressureFile))
	if os.IsNotExist(err) {
		return
	}
	var rec holdPressureRecord
	if err != nil {
		log.Printf("%s not read: %v", holdPressureFile, err)
		return
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		log.Printf("%s corrupt: %v", holdPressureFile, err)
		return
	}
	b.holdPressure = rec
	age := time.Since(rec.SavedAt)
	if age < 0 {
		age = 0
	}
	if age > holdGrace {
		return
	}
	waiting := rec.CreateWaiting
	for _, n := range rec.ForkWaitingByHotel {
		waiting += n
	}
	if waiting <= 0 {
		return
	}
	b.holdGraceUntil = time.Now().Add(holdGrace - age)
	log.Printf("hold pressure restored: %d create + %d fork hotels waiting at %s; grace until %s",
		rec.CreateWaiting, len(rec.ForkWaitingByHotel), rec.SavedAt.Format(time.RFC3339),
		b.holdGraceUntil.Format(time.RFC3339))
}

// underHoldGrace reports whether we still treat the fleet as contended after
// a restart that dropped live waiters.
func (b *broker) underHoldGrace() bool {
	return !b.holdGraceUntil.IsZero() && time.Now().Before(b.holdGraceUntil)
}
