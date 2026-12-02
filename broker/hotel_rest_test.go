package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// refusingHotel answers every create on hotel "b" with the status and body set
// last; status 0 lets the create through.
type refusingHotel struct {
	mu     sync.Mutex
	status int
	body   any
}

func (rh *refusingHotel) set(status int, body any) {
	rh.mu.Lock()
	rh.status, rh.body = status, body
	rh.mu.Unlock()
}

func (rh *refusingHotel) wrap(id string, f *fakeHotel, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rh.mu.Lock()
		status, body := rh.status, rh.body
		rh.mu.Unlock()
		if id == "b" && status != 0 && r.URL.Path == "/v1/sandboxes" && r.Method == "POST" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(body)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func restOf(tc *testChain, id string) (resting bool, failed int) {
	h := tc.b.hotelByID(id)
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	return time.Now().Before(h.backoffUntil), h.failed
}

// A 403 on the allow list (perRequestRefusal) is the front refusing that one
// create: the guest gets it, and the hotel stays in every other guest's
// placement. A 401, a 403 without a code, and a 403 with any code not on the
// list (https_required, or one the broker does not know) rest the hotel: a
// front refusing every create that way must not take every guest's create.
func TestOnlyHotelFaultsRestTheHotel(t *testing.T) {
	rh := &refusingHotel{}
	tc := r6Chain(t, "", rh.wrap)
	create := func() (int, map[string]any) {
		return tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	}
	clear := func() { setHotel(tc, "b", func(h *hotel) { h.backoffUntil, h.failed = time.Time{}, 0 }) }

	for _, refusal := range []string{"escape_fresh_disabled", "owner_signature_required", "owner_signature_launch_mismatch"} {
		rh.set(403, map[string]any{"error": map[string]any{"code": refusal, "message": "refused"}})
		if status, doc := create(); status != 403 || errCode(doc) != refusal {
			t.Fatalf("403 %s: the guest got %d %v", refusal, status, doc)
		}
		if resting, failed := restOf(tc, "b"); resting || failed != 0 {
			t.Fatalf("403 %s rested the hotel (resting %v, failed %d)", refusal, resting, failed)
		}
	}
	// The hotel takes the next create at once.
	rh.set(0, nil)
	if status, doc := create(); status != 202 {
		t.Fatalf("create after the refusals: %d %v", status, doc)
	}

	for _, c := range []struct {
		name   string
		status int
		body   any
	}{
		{"401", 401, map[string]any{"error": "unauthorized"}},
		{"403 without a code", 403, map[string]any{"error": "forbidden"}},
		{"403 https_required", 403, map[string]any{"error": map[string]any{"code": "https_required", "message": "wrong port"}}},
		{"403 with an unknown code", 403, map[string]any{"error": map[string]any{"code": "a_refusal_the_broker_does_not_know", "message": "no"}}},
		{"500", 500, map[string]any{"error": map[string]any{"code": "internal", "message": "boom"}}},
	} {
		clear()
		rh.set(c.status, c.body)
		if status, _ := create(); status != c.status {
			t.Fatalf("%s: the guest got %d", c.name, status)
		}
		if resting, failed := restOf(tc, "b"); !resting || failed != 1 {
			t.Fatalf("%s did not rest the hotel (resting %v, failed %d)", c.name, resting, failed)
		}
	}
}

// The start of a rest is logged once, with the hotel, the guest and the
// answer; extending a running rest is not logged again.
func TestRestStartIsLoggedOnce(t *testing.T) {
	tc := newChain(t)
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	h, g := tc.b.hotelByID("b"), tc.b.guests["g1"]
	tc.b.mu.Lock()
	tc.b.restHotelLocked(h, hotelFailBackoff, g, "answered 500 internal")
	tc.b.restHotelLocked(h, hotelFailBackoff, g, "answered 500 internal")
	tc.b.mu.Unlock()
	log.SetOutput(os.Stderr)
	want := "hotel b resting 10s: a create for guest g1 answered 500 internal"
	if n := strings.Count(buf.String(), "hotel b resting"); n != 1 || !strings.Contains(buf.String(), want) {
		t.Fatalf("want one line %q, got %d in:\n%s", want, n, buf.String())
	}
}

// A compat create no hotel took keeps the broker's reason counts, so a client
// (and an operator reading its answer) can tell resting hotels from down ones.
func TestCompatNoRoomAnswerKeepsTheReason(t *testing.T) {
	tc := newChain(t)
	setHotel(tc, "a", func(h *hotel) { h.ok = false })
	setHotel(tc, "c", func(h *hotel) { h.ok = false })
	setHotel(tc, "b", func(h *hotel) { h.backoffUntil = time.Now().Add(time.Minute) })
	status, doc := tc.clientCall(t, "POST", "/v1/sandboxes", mustMarshal(map[string]any{"template": "room-1x4"}), nil)
	d, _ := doc["detail"].(map[string]any)
	r, _ := d["reason"].(map[string]any)
	if status != 503 || d["error"] != "hotels_unavailable" || r["resting"] != float64(1) || r["down"] != float64(2) || r["matching"] != float64(3) {
		t.Fatalf("compat no-room answer: %d %v", status, doc)
	}
}
