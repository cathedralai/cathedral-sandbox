package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHoldPressureSurvivesRestart(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	rg.b.mu.Lock()
	rg.b.createLine = []*createTicket{{since: time.Now(), guest: "g1"}}
	rg.b.noteHoldPressureLocked()
	rg.b.mu.Unlock()
	// A hold join does no disk I/O under b.mu: only saveLoop writes the file.
	if _, err := os.Stat(filepath.Join(c.StateDir, holdPressureFile)); !os.IsNotExist(err) {
		t.Fatalf("hold pressure written under b.mu: %v", err)
	}
	rg.b.saveHoldPressureIfDirty()

	raw, err := os.ReadFile(filepath.Join(c.StateDir, holdPressureFile))
	if err != nil {
		t.Fatal(err)
	}
	var saved holdPressureRecord
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.CreateWaiting != 1 {
		t.Fatalf("saved create_waiting: %d", saved.CreateWaiting)
	}

	b2, err := loadBroker(rg.path)
	if err != nil {
		t.Fatal(err)
	}
	if !b2.underHoldGrace() {
		t.Fatalf("want hold grace after restart with pressure; graceUntil=%v", b2.holdGraceUntil)
	}
}

func TestHoldPressureStaleSkipped(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	rec := holdPressureRecord{
		SavedAt:       time.Now().UTC().Add(-holdGrace - time.Minute),
		CreateWaiting: 9,
	}
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dir, holdPressureFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	rg := newReloadRig(t, c)
	if rg.b.underHoldGrace() {
		t.Fatal("stale pressure must not arm grace")
	}
}

// armHoldGrace puts the broker in the post-restart grace (as loadHoldPressure
// does after a restart with waiters). Set before any request.
func armHoldGrace(b *broker) { b.holdGraceUntil = time.Now().Add(time.Minute) }

// PR #1050 HOLD: during the grace, a create short only on disk still takes the
// Hippius storage fallback, as on main.
func TestHoldGraceKeepsHippiusDiskFallback(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	armHoldGrace(rt.b)
	status, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	if status != 202 {
		t.Fatalf("disk-only shortage under grace: want 202 with Hippius storage, got %d %v", status, doc)
	}
	if sv, _ := doc["storage"].(map[string]any); sv["kind"] != "hippius" {
		t.Fatalf("create answer storage %v", doc["storage"])
	}
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	rt.idle(t)
}

// PR #1050 HOLD: during the grace, disk sold out keeps its own answer
// (429 disk_sold_out, Retry-After 60), not capacity_recovering.
func TestHoldGraceKeepsDiskSoldOut(t *testing.T) {
	rt := newRoomStorageTest(t) // guest not listed: the Hippius gate is shut
	armHoldGrace(rt.b)
	status, hdr, doc := diskCall(t, rt.testChain, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"), "")
	wantDiskSoldOut(t, status, hdr, doc)
}

// PR #1050 HOLD: during the grace, hotels down or draining keep
// hotels_unavailable with its reason and Retry-After 5.
func TestHoldGraceKeepsHotelsUnavailable(t *testing.T) {
	tc := newChain(t)
	noCreateHold(tc)
	setHotel(tc, "a", func(h *hotel) { h.ok = false })
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	setFull(tc, "b", 0)
	setFull(tc, "c", 0)
	armHoldGrace(tc.b)
	s, doc, ra := holdCallKey(context.Background(), tc, "key1", map[string]any{"image": "alpine:3.20"})
	if r := reasonOf(doc); s != 503 || errCode(doc) != "hotels_unavailable" || ra != "5" || r["down"] != float64(1) || r["full"] != float64(2) {
		t.Fatalf("1 down + 2 full under grace: %d %v Retry-After=%q", s, doc, ra)
	}
}

// PR #1050: a real slot shortage gets 503 capacity_recovering with
// Retry-After 30 during the grace, and 429 no_free_rooms (Retry-After 5)
// once the grace is over.
func TestHoldGraceSlotShortageIsCapacityRecovering(t *testing.T) {
	tc := newChain(t)
	noCreateHold(tc)
	fillAllHotels(t, tc)
	body := map[string]any{"image": "alpine:3.20"}

	s, doc, ra := holdCallKey(context.Background(), tc, "key1", body)
	if s != 429 || errCode(doc) != "no_free_rooms" || ra != "5" {
		t.Fatalf("no grace: want 429 no_free_rooms Retry-After 5, got %d %v %q", s, doc, ra)
	}

	armHoldGrace(tc.b)
	s, doc, ra = holdCallKey(context.Background(), tc, "key1", body)
	if r := reasonOf(doc); s != 503 || errCode(doc) != "capacity_recovering" || ra != "30" || r["full"] != float64(3) {
		t.Fatalf("grace: want 503 capacity_recovering Retry-After 30 with reason, got %d %v %q", s, doc, ra)
	}

	tc.b.holdGraceUntil = time.Now().Add(-time.Second)
	s, doc, ra = holdCallKey(context.Background(), tc, "key1", body)
	if s != 429 || errCode(doc) != "no_free_rooms" || ra != "5" {
		t.Fatalf("grace over: want 429 no_free_rooms Retry-After 5, got %d %v %q", s, doc, ra)
	}
}
