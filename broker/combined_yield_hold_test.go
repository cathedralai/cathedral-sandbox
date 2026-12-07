package main

import (
	"context"
	"testing"
	"time"
)

// Both 7 Dec fixes in one broker: the fork reserve (snapshot_hold.go) and a
// guest yield rule (yield.go) both cut the free rooms a pick sees in pickIn.
// The reserve is soft (a second pass drops it); a yield rule's
// min_free_rooms is not.

func TestYieldMinFreeRoomsAndForkReserveTogether(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30), ReserveRooms: ip(2)})
	setFull(tc, "c", 1)
	if s, doc, _ := holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID}); s != 202 {
		t.Fatalf("fork: %d %v", s, doc)
	}
	ci := placement{yield: []*yieldRule{{Labels: map[string]string{"purpose": "ci"}, MinFreeRooms: 4}}}
	pickOn := func(pl placement) string {
		tc.b.mu.Lock()
		defer tc.b.mu.Unlock()
		if h := tc.b.pick(map[*hotel]bool{}, pl); h != nil {
			return h.cfg.ID
		}
		return ""
	}
	// a and b full; c took a fork just now and has 5 free. CI must keep 4:
	// the reserve pass (5-2=3) has none for it, the soft second pass (5) has 1.
	setFull(tc, "a", 0)
	setFull(tc, "b", 0)
	setFull(tc, "c", 5)
	if got := pickOn(ci); got != "c" {
		t.Fatalf("CI with 5 free on c (reserve 2, keep 4): %q, want c", got)
	}
	// 4 free: CI keeps all 4 for others; a customer create still gets c.
	setFull(tc, "c", 4)
	if got := pickOn(ci); got != "" {
		t.Fatalf("CI with 4 free and min_free_rooms 4: %q, want no hotel", got)
	}
	if got := pickOn(placement{}); got != "c" {
		t.Fatalf("customer with 4 free on c: %q, want c", got)
	}
	// While a fork waits on c, CI and customers keep off c if another hotel
	// has room; CI there still keeps its 4.
	setFull(tc, "a", 5)
	tc.b.mu.Lock()
	c := tc.b.hotelByID("c")
	c.forkLine = append(c.forkLine, &forkTicket{since: time.Now()})
	tc.b.mu.Unlock()
	for i := 0; i < 30; i++ {
		if got := pickOn(placement{}); got != "a" {
			t.Fatalf("customer while a fork waits on c: %q, want a", got)
		}
		if got := pickOn(ci); got != "a" {
			t.Fatalf("CI while a fork waits on c, a has 5 free: %q, want a", got)
		}
	}
	tc.b.mu.Lock()
	c.forkLine = nil
	tc.b.mu.Unlock()
}

// A fork that a yield rule matches (our CI) is never held: its rule may keep
// it off the hotel for the whole wait, and while it waits it would hold the
// hotel's free rooms from customers. It is answered at once, as before.
func TestYieldingForkIsNotHeld(t *testing.T) {
	tc, snapID := holdSetup(t, snapshotHoldConfig{WaitSeconds: ip(30)})
	setYield(tc, yieldRule{Labels: map[string]string{"purpose": "ci"}, Hotels: []string{"a"}})
	t0 := time.Now()
	s, doc, _ := holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID, "labels": map[string]any{"purpose": "ci"}})
	if s == 202 || time.Since(t0) > 2*time.Second || lineLen(tc, "c") != 0 {
		t.Fatalf("CI fork pinned off its hotel: %d %v after %s, line %d; want an answer at once and no hold", s, doc, time.Since(t0), lineLen(tc, "c"))
	}
	// Same with the hotel only full: still not held (a customer fork would be).
	setYield(tc, yieldRule{Labels: map[string]string{"purpose": "ci"}, MinFreeRooms: 1})
	t0 = time.Now()
	s, doc, _ = holdCall(context.Background(), t, tc, map[string]any{"snapshot_id": snapID, "labels": map[string]any{"purpose": "ci"}})
	if s == 202 || time.Since(t0) > 2*time.Second || lineLen(tc, "c") != 0 {
		t.Fatalf("CI fork on a full hotel: %d %v after %s; want an answer at once", s, doc, time.Since(t0))
	}
}
