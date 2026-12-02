package main

import "testing"

func TestCapacityOperatorViewShowsRoomsInUse(t *testing.T) {
	tc := newChain(t)
	setHotel(tc, "a", func(h *hotel) { h.creating = 2 }) // creates in flight count, as in the hotel admin view
	status, doc := tc.call(t, "reader-key", "GET", "/v1/broker/capacity", nil)
	if status != 200 {
		t.Fatalf("status = %d, want 200", status)
	}
	hotels, ok := doc["hotels"].([]any)
	if !ok || len(hotels) != 3 {
		t.Fatalf("hotels = %v, want the three test hotels", doc["hotels"])
	}
	want := map[string]float64{"a": 2, "b": 0, "c": 0}
	for _, row := range hotels {
		m, ok := row.(map[string]any)
		if !ok {
			t.Fatalf("hotel row not a map: %T", row)
		}
		id, _ := m["id"].(string)
		if v, ok := m["rooms_in_use"]; !ok || v != want[id] {
			t.Fatalf("hotel %s rooms_in_use = %v, want %v", id, v, want[id])
		}
	}
	status, doc = tc.call(t, "key1", "GET", "/v1/broker/capacity", nil)
	if status != 200 {
		t.Fatalf("status = %d, want 200", status)
	}
	hotels, ok = doc["hotels"].([]any)
	if !ok || len(hotels) == 0 {
		t.Fatalf("guest view hotels = %v, want rows", doc["hotels"])
	}
	for _, row := range hotels {
		m, ok := row.(map[string]any)
		if !ok {
			t.Fatalf("hotel row not a map: %T", row)
		}
		if _, ok := m["rooms_in_use"]; ok {
			t.Fatalf("rooms_in_use present for guest key")
		}
	}
}
