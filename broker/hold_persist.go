// Hold pressure survives a broker restart (reliability Phase A).
//
// create_hold / snapshot_hold tickets are bound to live HTTP waits, so a
// restart cannot resume those connections. What we keep is the *pressure*:
// how many creates and forks were waiting, by hotel, written to
// state_dir/hold-pressure.json. After start, for holdGrace, a create that
// would get the plain all-full answer (no_free_rooms, slot or memory short)
// gets 503 capacity_recovering with Retry-After instead, so clients back off
// rather than storm the broker (createOne in main.go). Every other answer is
// as before: the Hippius disk fallback, disk_sold_out, the hotel-unavailable
// and snapshot/workspace reasons are evaluated first and are never replaced.
//
// The file is written by saveLoop (state.go), never under b.mu: a hold join
// or leave only marks the pressure dirty.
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

// noteHoldPressureLocked snapshots the live queues to memory and marks the
// record dirty; saveLoop writes it (saveHoldPressureIfDirty). No disk I/O here:
// the caller holds b.mu, which gates placement for the whole fleet.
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

// saveHoldPressureIfDirty writes the last noted pressure to state_dir. It
// takes b.mu only to copy the record; the write is outside the lock. Called
// from saveLoop each second and at stop.
func (b *broker) saveHoldPressureIfDirty() {
	if b.cfg.StateDir == "" || !b.holdPressureDirty.Swap(false) {
		return
	}
	b.mu.Lock()
	rec := b.holdPressure
	byHotel := make(map[string]int, len(rec.ForkWaitingByHotel))
	for k, v := range rec.ForkWaitingByHotel {
		byHotel[k] = v
	}
	rec.ForkWaitingByHotel = byHotel
	b.mu.Unlock()
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		b.holdPressureDirty.Store(true)
		log.Printf("%s not written: %v", holdPressureFile, err)
		return
	}
	if err := writeFileDurable(filepath.Join(b.cfg.StateDir, holdPressureFile), raw); err != nil {
		b.holdPressureDirty.Store(true)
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
// a restart that dropped live waiters. holdGraceUntil is set only in
// loadBroker, before any request, so it is read without b.mu.
func (b *broker) underHoldGrace() bool {
	return !b.holdGraceUntil.IsZero() && time.Now().Before(b.holdGraceUntil)
}

// holdGraceAnswer turns the generic no_free_rooms refusal into 503
// capacity_recovering with Retry-After 30 while the restart grace runs. Any
// other answer (disk, snapshot or workspace hotel, hotels unavailable, not
// admitted, no matching hotel) is returned as it is.
func (b *broker) holdGraceAnswer(res createResult) createResult {
	if !b.underHoldGrace() || res.status != 429 || holdErrCode(res.doc) != "no_free_rooms" {
		return res
	}
	doc := errDoc("capacity_recovering", "the broker just restarted while creates were waiting; retry after Retry-After seconds")
	if r, ok := res.doc["reason"]; ok {
		doc["reason"] = r
	}
	return createResult{status: 503, header: http.Header{"Retry-After": {"30"}}, doc: doc}
}

// holdErrCode reads error.code from an errDoc.
func holdErrCode(doc map[string]any) string {
	e, _ := doc["error"].(map[string]string)
	return e["code"]
}
