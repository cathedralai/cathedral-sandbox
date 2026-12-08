package main

// Reproduction of 7 Dec non-fork create refusals when rooms are full or one
// hotel is disk-blocked / returning 507 while other hotels are slot-full. Uses
// only helpers present at e592880, so the same file runs on origin/main
// (positive control: fails) and on the fix (passes).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestReproCreateOnFullPoolWaitsForFreeRoom(t *testing.T) {
	tc := newChain(t)
	var roomB string
	for _, id := range []string{"a", "b", "c"} {
		rid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{id}})
		if id == "b" {
			roomB = rid
		}
		setFull(tc, id, 0)
	}
	go func() {
		time.Sleep(250 * time.Millisecond)
		tc.b.mu.Lock()
		if rm := tc.b.byBID(roomB); rm != nil {
			tc.b.release(rm.h, rm)
		}
		tc.b.mu.Unlock()
	}()
	s, doc, _ := holdCall(context.Background(), t, tc, map[string]any{"image": "alpine:3.20"})
	if s != 202 || doc["hotel"] != "b" {
		t.Fatalf("create on full pool whose hotel b frees a room in 250ms: got %d %v, want 202 on b", s, doc)
	}
}

func TestReproCreateDiskBlockedAndSlotFullWaitsInsteadOfDiskSoldOut(t *testing.T) {
	tc := newChain(t)
	// Hotel a (chi-ur shape): free slots, but over disk_admit_used_pct (80%).
	// Hotels b and c: healthy disk (40%), but slot-full with running rooms.
	setAdmitByUse(tc, "a", 80, pctp(85))
	setAdmitByUse(tc, "b", 80, pctp(40))
	setAdmitByUse(tc, "c", 80, pctp(40))
	roomB := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	setFull(tc, "b", 0)
	setFull(tc, "c", 0)

	go func() {
		time.Sleep(250 * time.Millisecond)
		tc.b.mu.Lock()
		if rm := tc.b.byBID(roomB); rm != nil {
			tc.b.release(rm.h, rm)
		}
		tc.b.mu.Unlock()
	}()
	s, doc, _ := holdCall(context.Background(), t, tc, map[string]any{"image": "alpine:3.20"})
	if s != 202 || doc["hotel"] != "b" {
		t.Fatalf("create with hotel a disk-blocked and b/c slot-full: got %d %v, want 202 on b", s, doc)
	}
}

func TestReproCreateAfter507SpillsIntoHoldQueue(t *testing.T) {
	tc := newChain(t)
	// Replace hotel a with a server returning 507 image_store_full, while b and c are slot-full.
	var calls507 atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/sandboxes" && r.Method == "POST":
			calls507.Add(1)
			writeErr(w, 507, "image_store_full", "not enough free disk for image pull")
		case r.URL.Path == "/v1/sandboxes" && r.Method == "GET":
			_ = json.NewEncoder(w).Encode(map[string]any{"sandboxes": []any{}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	t.Cleanup(srv.Close)
	setHotel(tc, "a", func(h *hotel) {
		h.cfg.API, h.cfg.Health = srv.URL, srv.URL
	})
	roomB := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	setFull(tc, "b", 0)
	setFull(tc, "c", 0)

	go func() {
		time.Sleep(250 * time.Millisecond)
		tc.b.mu.Lock()
		if rm := tc.b.byBID(roomB); rm != nil {
			tc.b.release(rm.h, rm)
		}
		tc.b.mu.Unlock()
	}()
	s, doc, _ := holdCall(context.Background(), t, tc, map[string]any{"image": "alpine:3.20"})
	if s != 202 || doc["hotel"] != "b" {
		t.Fatalf("create after 507 on a with b/c slot-full: got %d %v, want 202 on b", s, doc)
	}
	if calls507.Load() != 1 {
		t.Fatalf("hotel a got %d create calls, want 1", calls507.Load())
	}
}
