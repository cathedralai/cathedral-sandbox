// Durable client state (#290). With state_dir set, the broker keeps in
// state_dir/client-state.json:
//   - the client id (UUID) and its owner, so an id still works after a restart;
//   - finished Idempotency-Key answers, so a repeated create after a restart
//     returns the first answer and starts no new room;
//   - deleted-room tombstones;
//   - room end records (ended.go);
//   - imported and built images. A build context is a separate file in
//     state_dir/build-contexts.
//
// The file has no registry login: the broker never stores one. It holds the
// answers that the guests got, so it is written with mode 0600.
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	stateFile      = "client-state.json"
	stateKeep      = 48 * time.Hour // idempotency answers and tombstones
	stateSaveEvery = time.Second
)

type savedIdem struct {
	Status int       `json:"status"`
	Body   []byte    `json:"body"`
	At     time.Time `json:"at"`
	// The native door's fields (idemEntry, spec 2c). Absent on a compat
	// entry, so its record is as before; an older binary reads this file
	// with plain json.Unmarshal (loadCompat) and ignores them.
	Door        string      `json:"door,omitempty"`
	Fingerprint string      `json:"fingerprint,omitempty"`
	Header      http.Header `json:"header,omitempty"`
}

type savedTomb struct {
	BID string    `json:"bid"`
	At  time.Time `json:"at"`
}

type savedState struct {
	UUIDGuests map[string]string                     `json:"uuid_guests,omitempty"` // client id -> owner when saved
	UUIDs      map[string]string                     `json:"uuids"`                 // client id -> broker room id
	Idem       map[string]savedIdem                  `json:"idempotency"`
	Tombs      map[string]savedTomb                  `json:"tombstones"`
	Images     map[string]*compatImage               `json:"images"`
	GuestRooms map[string]map[string]map[string]bool `json:"guest_rooms"` // guest -> hotel -> room id
	MinerExits []minerExit                           `json:"miner_exits"` // miner_exits.go
	EndedRooms []endRecord                           `json:"ended_rooms"` // ended.go
}

func (b *broker) markDirty() { b.dirty.Store(true) }

func (b *broker) saveLoop(ctx context.Context) {
	if b.cfg.StateDir == "" {
		return
	}
	// The native idempotency store saves in its own goroutine and never
	// under compat.mu (native_idem.go); its last batch is written at stop.
	nidemDone := b.nidem.start(ctx)
	defer func() { <-nidemDone }()
	t := time.NewTicker(stateSaveEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if b.dirty.Swap(false) { // the last second of changes goes to disk
				if err := b.saveCompat(); err != nil {
					log.Printf("client state not saved at stop: %v", err)
				}
			}
			b.saveRefillListsIfChanged()
			b.saveHoldPressureIfDirty() // hold_persist.go
			b.saveEscapeSlotsIfDirty()  // escape_destroy.go
			return
		case <-t.C:
			b.saveRefillListsIfChanged() // refill.go
			b.saveHoldPressureIfDirty()  // hold_persist.go
			b.saveEscapeSlotsIfDirty()   // escape_destroy.go
			if b.dirty.Swap(false) {
				if err := b.saveCompat(); err != nil {
					b.markDirty()
					log.Printf("client state not saved: %v", err)
				}
			}
		}
	}
}

// saveCompat writes the client state file. It drops entries older than stateKeep.
func (b *broker) saveCompat() error {
	if b.cfg.StateDir == "" {
		return nil
	}
	// One save at a time, from the snapshot to the rename: the save loop and a
	// direct save (the operator forget) share the temporary file, and a later
	// save must never be overwritten by an older snapshot.
	b.stateSaveMu.Lock()
	defer b.stateSaveMu.Unlock()
	st := savedState{
		UUIDs: map[string]string{}, UUIDGuests: map[string]string{}, Idem: map[string]savedIdem{}, Tombs: map[string]savedTomb{},
		Images: map[string]*compatImage{}, GuestRooms: map[string]map[string]map[string]bool{},
	}
	b.mu.Lock()
	for u, rm := range b.byUUID {
		if rm.id != "" {
			st.UUIDs[u] = rm.id
			st.UUIDGuests[u] = rm.guest
		}
	}
	// Ids read at start whose rooms the sync loop has not listed yet: keep
	// them, or a save before the first sync would drop every client id.
	for bid, u := range b.savedUUIDs {
		if _, taken := st.UUIDs[u]; !taken {
			st.UUIDs[u] = bid
			if owner := b.savedUUIDGuests[bid]; owner != "" {
				st.UUIDGuests[u] = owner
			}
		}
	}
	for guest, byHotel := range b.guestRooms {
		outHotel := map[string]map[string]bool{}
		for hotel, ids := range byHotel {
			outIDs := map[string]bool{}
			for id := range ids {
				outIDs[id] = true
			}
			if len(outIDs) > 0 {
				outHotel[hotel] = outIDs
			}
		}
		if len(outHotel) > 0 {
			st.GuestRooms[guest] = outHotel
		}
	}
	st.MinerExits = b.minerExitsSnapshot()
	st.EndedRooms = b.endedSnapshot(time.Now())
	b.mu.Unlock()
	now := time.Now()
	b.compat.mu.Lock()
	for k, e := range b.compat.idem {
		select {
		case <-e.done:
		default:
			continue // still running
		}
		if now.Sub(e.at) > stateKeep {
			delete(b.compat.idem, k)
			continue
		}
		st.Idem[k] = savedIdem{Status: e.status, Body: e.body, At: e.at, Door: e.door, Fingerprint: e.fingerprint, Header: e.header}
	}
	for u, t := range b.compat.tombs {
		if now.Sub(t.at) > stateKeep {
			delete(b.compat.tombs, u)
			continue
		}
		st.Tombs[u] = savedTomb{BID: t.bid, At: t.at}
	}
	b.compat.pruneExecsLocked(now) // execKeep and the memory bounds (AB#752)
	for id, img := range b.compat.images {
		st.Images[id] = img
	}
	raw, err := json.Marshal(st)
	b.compat.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		return err
	}
	afterStateSnapshot()
	tmp := filepath.Join(b.cfg.StateDir, stateFile+".tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(b.cfg.StateDir, stateFile))
}

// afterStateSnapshot runs between a save's snapshot and its write. Tests use
// it to hold one save there while another starts.
var afterStateSnapshot = func() {}

// keepCorruptState copies a state file that did not parse next to itself,
// so an operator can recover from it after the next save replaces it.
func (b *broker) keepCorruptState(raw []byte) {
	name := filepath.Join(b.cfg.StateDir, stateFile+".corrupt-"+time.Now().UTC().Format("20060102T150405Z"))
	if err := os.WriteFile(name, raw, 0o600); err != nil {
		log.Printf("corrupt client state not kept: %v", err)
		return
	}
	log.Printf("client state did not parse; kept a copy at %s", name)
}

// loadCompat reads the client state file, if there is one.
func (b *broker) loadCompat() error {
	if b.cfg.StateDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(b.cfg.StateDir, stateFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	// Read the file section by section: one record of another shape must
	// not lose every client id. A section that does not parse is skipped
	// and the file is copied aside, so nothing is lost to the next save.
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sections); err != nil {
		b.keepCorruptState(raw)
		return err
	}
	var st savedState
	var bad []string
	for name, into := range map[string]any{"uuids": &st.UUIDs, "uuid_guests": &st.UUIDGuests, "idempotency": &st.Idem, "tombstones": &st.Tombs,
		"images": &st.Images, "guest_rooms": &st.GuestRooms, "miner_exits": &st.MinerExits, "ended_rooms": &st.EndedRooms} {
		if v, ok := sections[name]; ok && len(v) > 0 {
			if err := json.Unmarshal(v, into); err != nil {
				bad = append(bad, name)
			}
		}
	}
	if len(bad) > 0 {
		b.keepCorruptState(raw)
		log.Printf("client state: sections %v did not parse and were skipped", bad)
	}
	b.mu.Lock()
	b.restoreMinerExits(st.MinerExits, time.Now())
	b.restoreEnded(st.EndedRooms, time.Now())
	b.savedUUIDs = map[string]string{}
	b.savedUUIDGuests = map[string]string{}
	for u, bid := range st.UUIDs {
		b.savedUUIDs[bid] = u
		b.savedUUIDGuests[bid] = st.UUIDGuests[u]
	}
	if len(st.GuestRooms) > 0 {
		b.guestRooms = map[string]map[string]map[string]struct{}{}
		for guest, byHotel := range st.GuestRooms {
			outHotel := map[string]map[string]struct{}{}
			for hotel, ids := range byHotel {
				outIDs := map[string]struct{}{}
				for id, ok := range ids {
					if ok && id != "" {
						outIDs[id] = struct{}{}
					}
				}
				if len(outIDs) > 0 {
					outHotel[hotel] = outIDs
				}
			}
			if len(outHotel) > 0 {
				b.guestRooms[guest] = outHotel
			}
		}
	}
	b.mu.Unlock()
	b.compat.mu.Lock()
	defer b.compat.mu.Unlock()
	for k, e := range st.Idem {
		done := make(chan struct{})
		close(done)
		b.compat.idem[k] = &idemEntry{done: done, status: e.Status, body: e.Body, at: e.At, door: e.Door, fingerprint: e.Fingerprint, header: e.Header}
	}
	for u, t := range st.Tombs {
		b.compat.tombs[u] = compatTomb{bid: t.BID, at: t.At}
	}
	for id, img := range st.Images {
		if img == nil {
			continue
		}
		img.ID = id
		b.compat.images[id] = img
	}
	return nil
}
