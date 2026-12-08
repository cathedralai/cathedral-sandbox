// Hold pressure survives a broker restart (reliability Phase A).
//
// create_hold / snapshot_hold tickets are bound to live HTTP waits, so a
// restart cannot resume those connections. What we keep is the *pressure*:
// how many creates and forks were waiting, by hotel, written to
// state_dir/hold-pressure.json. After start, for holdGrace, a create that finds
// no room (and no disk fallback) gets capacity_recovering with Retry-After
// instead of an instant 429/503 storm.
package main

import (
	"encoding/json"
	"log"
	"net/http"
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

// noteHoldPressureLocked snapshots the live queues to memory and marks them
// for the save loop. Caller holds b.mu. No disk I/O here: it runs on every
// hold join and leave, under the lock that gates placement for the fleet.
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
	b.holdPressureDirty.Store(true)
}

// saveHoldPressureIfChanged writes the last snapshot outside b.mu (state.go
// saveLoop). It only arms a 2-minute grace, so a plain write is enough.
func (b *broker) saveHoldPressureIfChanged() {
	if b.cfg.StateDir == "" || !b.holdPressureDirty.Swap(false) {
		return
	}
	b.mu.Lock()
	rec := b.holdPressure
	b.mu.Unlock()
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		return
	}
	path := filepath.Join(b.cfg.StateDir, holdPressureFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		log.Printf("%s not written: %v", holdPressureFile, err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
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

// holdGraceRefusal: after a restart that dropped live waiters, a plain
// "no room" answer becomes capacity_recovering with Retry-After. It runs after
// the disk / Hippius fallback, and the fresh, snapshot and workspace refusals
// keep their own reasons.
func (b *broker) holdGraceRefusal(pl placement, res createResult) createResult {
	if !b.underHoldGrace() || pl.fresh != nil || pl.only != nil {
		return res
	}
	code := ""
	if e, ok := res.doc["error"].(map[string]string); ok {
		code = e["code"]
	}
	switch code {
	case "no_free_rooms", "hotels_unavailable", "hotels_not_admitted":
	default:
		return res
	}
	doc := errDoc("capacity_recovering", "the broker just restarted while creates were waiting; retry after Retry-After seconds")
	if reason, ok := res.doc["reason"]; ok {
		doc["reason"] = reason
	}
	return createResult{status: 503, header: http.Header{"Retry-After": {"30"}}, doc: doc}
}
