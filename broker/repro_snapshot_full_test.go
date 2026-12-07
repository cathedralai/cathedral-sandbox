package main

// Reproduction of 7 Dec failure class 1 (snapshot_hotel_unavailable): a fork
// whose snapshot hotel is full. Uses only helpers present at 90ace1fc, so
// the same file runs on the live code and on the fix.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestReproForkOnFullSnapshotHotel(t *testing.T) {
	tc := newChain(t)
	room := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, doc := tc.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{})
	snapID := doc["result"].(map[string]any)["snapshot_id"].(string)
	// Hotel c (holds the snapshot) is full; a and b have room.
	tc.b.mu.Lock()
	h := tc.b.hotelByID("c")
	h.slots = h.used()
	tc.b.mu.Unlock()
	// A room on c ends 2 s later (7 Dec: fork rooms lived a median 106 s).
	go func() {
		time.Sleep(2 * time.Second)
		tc.b.mu.Lock()
		h.slots = h.used() + 1
		tc.b.mu.Unlock()
	}()
	body, _ := json.Marshal(map[string]any{"snapshot_id": snapID})
	req, _ := http.NewRequest("POST", tc.srv.URL+"/v1/sandboxes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer key1")
	t0 := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("REPRO fork on full snapshot hotel: HTTP %d after %.2f s, Retry-After %q, body %s",
		resp.StatusCode, time.Since(t0).Seconds(), resp.Header.Get("Retry-After"), bytes.TrimSpace(raw))
	// At 90ace1fc (live on 7 Dec) this was 503 snapshot_hotel_unavailable
	// after 0.00 s, Retry-After 5. With the hold (snapshot_hold.go) it waits.
	if resp.StatusCode != 202 {
		t.Fatalf("fork on a full snapshot hotel whose room frees in 2 s: %d", resp.StatusCode)
	}
}
