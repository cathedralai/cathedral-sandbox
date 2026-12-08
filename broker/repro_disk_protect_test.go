package main

// Reproduction of 7 Dec chi-ur 507 loop and unconfigured-hotel disk fill:
// (1) a hotel crossing 80% room_data_used_pct kept admitting new rooms with no
// manual config edit and emitted no OPS-ALERT; (2) a hotel answering 507
// image_store_full came off rest after 10 s and served 507 again. Uses only
// helpers present at e592880, so the same file runs on origin/main (positive
// control: fails) and on the fix (passes).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReproDiskSelfProtectAt80PctClearsAt75PctWithOpsAlert(t *testing.T) {
	tc := newChain(t)
	buf := captureLog(t)
	onA := map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}}

	// Cross 80% with zero per-hotel disk config: admission must pause and log [OPS-ALERT].
	tc.hotels["a"].healthLive = map[string]any{"room_data_used_pct": 80.5}
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("a"))
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 429 || errCode(doc) != "disk_sold_out" {
		t.Fatalf("hotel a at 80.5%%: got %d %v, want 429 disk_sold_out", status, doc)
	}
	if !strings.Contains(buf.String(), "[OPS-ALERT]") {
		t.Fatalf("expected [OPS-ALERT] when hotel a paused at 80.5%%, got:\n%s", buf.String())
	}

	// Hysteresis: 77% stays paused (clears only under 75%).
	tc.hotels["a"].healthLive = map[string]any{"room_data_used_pct": 77.0}
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("a"))
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 429 || errCode(doc) != "disk_sold_out" {
		t.Fatalf("hotel a at 77.0%% (inside hysteresis band): got %d %v, want 429 disk_sold_out", status, doc)
	}

	// Below 75%: resumes admission.
	tc.hotels["a"].healthLive = map[string]any{"room_data_used_pct": 74.9}
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("a"))
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 202 {
		t.Fatalf("hotel a at 74.9%%: got %d %v, want 202", status, doc)
	}
}

func TestReproImageStoreFull507LatchesPastShortBackoff(t *testing.T) {
	tc := newChain(t)
	buf := captureLog(t)
	var creates atomic.Int32
	var healthPct atomic.Int64
	healthPct.Store(780) // 78.0%

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/sandboxes" && r.Method == "POST":
			creates.Add(1)
			writeErr(w, 507, "image_store_full", "free disk 7.4 GiB below 14 GiB")
		case r.URL.Path == "/v1/sandboxes" && r.Method == "GET":
			_ = json.NewEncoder(w).Encode(map[string]any{"sandboxes": []any{}})
		case r.URL.Path == "/room/health":
			pct := float64(healthPct.Load()) / 10.0
			_ = json.NewEncoder(w).Encode(map[string]any{"slots": 100, "live": map[string]any{"room_data_used_pct": pct}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	t.Cleanup(srv.Close)
	setHotel(tc, "a", func(h *hotel) {
		h.cfg.API, h.cfg.Health = srv.URL, srv.URL
	})
	onA := map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}}

	// First create hits a and receives 507 image_store_full.
	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 507 {
		t.Fatalf("first create on a: got %d, want 507", status)
	}
	if !strings.Contains(buf.String(), "[OPS-ALERT]") {
		t.Fatalf("expected [OPS-ALERT] on 507 image_store_full, got:\n%s", buf.String())
	}

	// Simulate the 10 s hotelFailBackoff expiring: the 5-min 507 latch must still hold.
	setHotel(tc, "a", func(h *hotel) { h.backoffUntil = time.Time{} })
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 429 || errCode(doc) != "disk_sold_out" {
		t.Fatalf("second create after 10 s backoff: got %d %v, want 429 disk_sold_out", status, doc)
	}
	if creates.Load() != 1 {
		t.Fatalf("hotel a received %d creates, want 1 (latched after 507)", creates.Load())
	}

	// Health tick still at 78% does not clear early; under 75% clears early.
	time.Sleep(2 * time.Millisecond)
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("a"))
	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 429 {
		t.Fatalf("still at 78%%: got %d, want 429", status)
	}
	healthPct.Store(740) // 74.0%
	time.Sleep(2 * time.Millisecond)
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("a"))
	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 507 {
		t.Fatalf("after recovery under 75%%, create should reach a again: got %d, want 507", status)
	}
	if creates.Load() != 2 {
		t.Fatalf("hotel a received %d creates after clear, want 2", creates.Load())
	}
}
