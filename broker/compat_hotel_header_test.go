package main

import (
	"encoding/json"
	"testing"
)

// A compat create's 201 names the hotel that holds the room in X-Broker-Hotel,
// as a native create does: a claimed ready room (and its replay on a retry of
// the same key) and a cold create alike.
func TestCompatCreateNamesItsHotel(t *testing.T) {
	cr := newClaimRig(t)
	cr.decide = func(n int, req map[string]any) claimResult {
		if n == 1 {
			return claimResult{win: cr.win(n, req)}
		}
		return claimResult{} // the hand-off: a cold create
	}
	claimed := cr.create(t, "key1", "K1", claimCreateBody("a"))
	if claimed.status != 201 || claimed.hdr.Get("X-Broker-Hotel") != "a" {
		t.Fatalf("claim: %d X-Broker-Hotel %q", claimed.status, claimed.hdr.Get("X-Broker-Hotel"))
	}
	again := cr.create(t, "key1", "K1", claimCreateBody("a"))
	if again.status != 201 || again.hdr.Get("X-Broker-Hotel") != "a" {
		t.Fatalf("claim replay: %d X-Broker-Hotel %q", again.status, again.hdr.Get("X-Broker-Hotel"))
	}

	cold := cr.create(t, "key1", "K2", claimCreateBody("b"))
	if cold.status != 201 {
		t.Fatalf("cold: %d %s", cold.status, cold.body)
	}
	var doc map[string]any
	_ = json.Unmarshal(cold.body, &doc)
	id, _ := doc["id"].(string)
	b := cr.tc.b
	b.mu.Lock()
	rm := b.byUUID[id]
	on := ""
	if rm != nil {
		on = rm.h.cfg.ID
	}
	b.mu.Unlock()
	if on == "" {
		t.Fatalf("cold: no room for id %q in %s", id, cold.body)
	}
	if got := cold.hdr.Get("X-Broker-Hotel"); got != on {
		t.Fatalf("cold: X-Broker-Hotel %q, room is on %q", got, on)
	}
}
