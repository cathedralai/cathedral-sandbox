package main

import "testing"

// The operator's list of what a hotel holds (hotel_snapshots.go): the roll
// tool refuses while it is not empty, because a roll loses every snapshot.

func TestHotelSnapshotsListsEveryGuestsSnapshots(t *testing.T) {
	tc := newChain(t)
	id := snapshotOnB(t, tc, "keep")
	status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/hotels/b/snapshots", nil)
	if status != 200 || doc["count"] != 1.0 || doc["count_known"] != true {
		t.Fatalf("list: %d %v", status, doc)
	}
	s := doc["snapshots"].([]any)[0].(map[string]any)
	if s["guest"] != "g1" || s["snapshot_id"] != id || s["name"] != "keep" {
		t.Fatalf("snapshot entry: %v", s)
	}
	_, other := tc.call(t, "operator-key", "GET", "/v1/broker/hotels/a/snapshots", nil)
	if other["count"] != 0.0 || other["count_known"] != true {
		t.Fatalf("hotel a holds none: %v", other)
	}
}

func TestHotelSnapshotsDoesNotReadAnUnansweredHotelAsEmpty(t *testing.T) {
	tc := newChain(t)
	snapshotOnB(t, tc, "keep")
	tc.hotels["b"].mu.Lock()
	tc.hotels["b"].snapListFail = true
	tc.hotels["b"].mu.Unlock()
	status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/hotels/b/snapshots", nil)
	if status != 200 || doc["count_known"] != false || len(doc["unanswered_guests"].([]any)) == 0 {
		t.Fatalf("unanswered hotel: %d %v", status, doc)
	}
}

func TestHotelSnapshotsNeedsTheOperatorKeyAndAKnownHotel(t *testing.T) {
	tc := newChain(t)
	if status, _ := tc.call(t, "key1", "GET", "/v1/broker/hotels/b/snapshots", nil); status != 401 && status != 403 {
		t.Fatalf("a guest key: %d", status)
	}
	if status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/hotels/nope/snapshots", nil); status != 404 || errCode(doc) != "hotel_not_found" {
		t.Fatalf("unknown hotel: %d %v", status, doc)
	}
}
