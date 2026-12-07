package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// The operator's list of the workspaces a hotel holds (hotel_workspaces.go):
// the drain guard refuses a re-seal while it is not empty or not known.

func TestHotelWorkspacesJoinsEveryGuestsWorkspaces(t *testing.T) {
	tc := newWSChain(t)
	for _, c := range []struct{ key, name, hotel string }{
		{"key1", "repo", "b"}, {"key2", "data", "b"}, {"key2", "other", "c"},
	} {
		if status, doc := tc.call(t, c.key, "POST", "/v1/workspaces", map[string]any{"name": c.name, "hotels": []string{c.hotel}}); status != 201 {
			t.Fatalf("create %s: %d %v", c.name, status, doc)
		}
	}
	status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/hotels/b/workspaces", nil)
	if status != 200 || doc["hotel"] != "b" || doc["count"] != 2.0 || doc["count_known"] != true || len(doc["unanswered_guests"].([]any)) != 0 {
		t.Fatalf("list: %d %v", status, doc)
	}
	list := doc["workspaces"].([]any)
	first, second := list[0].(map[string]any), list[1].(map[string]any)
	if first["guest"] != "g1" || first["id"] != "b.repo" || first["name"] != "repo" {
		t.Fatalf("first entry: %v", first)
	}
	if second["guest"] != "g2" || second["id"] != "b.data" {
		t.Fatalf("second entry: %v", second)
	}
	for _, e := range list {
		for k := range e.(map[string]any) {
			switch k {
			case "guest", "id", "name", "created_at", "in_use", "persistent", "version_count":
			default:
				t.Fatalf("entry has field %q outside the allowlist: %v", k, e)
			}
		}
	}
	raw, _ := json.Marshal(doc)
	if strings.Contains(string(raw), "key1") || strings.Contains(string(raw), "key2") {
		t.Fatalf("answer carries a guest key: %s", raw)
	}
	_, empty := tc.call(t, "operator-key", "GET", "/v1/broker/hotels/a/workspaces", nil)
	if empty["count"] != 0.0 || empty["count_known"] != true {
		t.Fatalf("hotel a holds none: %v", empty)
	}
}

func TestHotelWorkspacesDoesNotReadAnUnansweredGuestAsEmpty(t *testing.T) {
	tc := newWSChain(t)
	tc.call(t, "key1", "POST", "/v1/workspaces", map[string]any{"name": "repo", "hotels": []string{"b"}})
	tc.ws["b"].wmu.Lock()
	tc.ws["b"].failFor = "g2"
	tc.ws["b"].wmu.Unlock()
	status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/hotels/b/workspaces", nil)
	un := doc["unanswered_guests"].([]any)
	if status != 200 || doc["count_known"] != false || len(un) != 1 || un[0] != "g2" || doc["count"] != 1.0 {
		t.Fatalf("unanswered guest: %d %v", status, doc)
	}
}

func TestHotelWorkspacesNeedsTheOperatorKeyAndAKnownHotel(t *testing.T) {
	tc := newWSChain(t)
	for _, key := range []string{"key1", "enroller-key", "nope"} {
		if status, _ := tc.call(t, key, "GET", "/v1/broker/hotels/b/workspaces", nil); status != 401 && status != 403 {
			t.Fatalf("key %s: %d", key, status)
		}
	}
	if status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/hotels/nope/workspaces", nil); status != 404 || errCode(doc) != "hotel_not_found" {
		t.Fatalf("unknown hotel: %d %v", status, doc)
	}
	if status, _ := tc.call(t, "operator-key", "POST", "/v1/broker/hotels/b/workspaces", map[string]any{}); status == 200 {
		t.Fatalf("POST answered 200")
	}
}
