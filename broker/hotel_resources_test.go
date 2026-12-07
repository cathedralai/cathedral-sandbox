package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// AB#1186: the hotel's resources block and open deletes reach the operator
// hotel view as sent; guests never see them; an older kit changes nothing.

type resourcesHotel struct {
	mu        sync.Mutex
	resources any // nil: the health answer has no "resources" key
	usage     map[string]any
}

func (rh *resourcesHotel) serve(t *testing.T, f *fakeHotel) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rh.mu.Lock()
		defer rh.mu.Unlock()
		switch r.URL.Path {
		case "/room/health":
			doc := map[string]any{"slots": 4}
			if rh.resources != nil {
				doc["resources"] = rh.resources
			}
			writeJSON(w, 200, doc)
		case "/v1/quota":
			writeJSON(w, 200, map[string]any{"usage": rh.usage})
		default:
			f.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (rh *resourcesHotel) set(resources any, usage map[string]any) {
	rh.mu.Lock()
	defer rh.mu.Unlock()
	rh.resources, rh.usage = resources, usage
}

func operatorEntry(t *testing.T, tc *testChain, key, id string) (map[string]any, bool) {
	t.Helper()
	status, doc := tc.call(t, key, "GET", "/v1/broker/capacity", nil)
	if status != 200 {
		t.Fatalf("capacity: %d %v", status, doc)
	}
	return catalogEntry(doc, id)
}

func TestHotelResourcesReachTheOperatorViewAsSent(t *testing.T) {
	tc := newChain(t)
	rh := &resourcesHotel{}
	srv := rh.serve(t, tc.hotels["b"])
	setHotel(tc, "b", func(h *hotel) { h.cfg.API, h.cfg.Health = srv.URL, srv.URL })
	sent := map[string]any{
		"memory":    map[string]any{"total_bytes": float64(128 << 30), "headroom_bytes": float64(21 << 30), "kernel_held_free_bytes": float64(49 << 30), "room_limits_bytes": float64(228 << 30)},
		"disk":      map[string]any{"measure": "df", "rooms_bytes": float64(1), "images_bytes": float64(2), "snapshots_bytes": float64(3), "other_bytes": float64(4), "free_bytes": float64(5)},
		"snapshots": map[string]any{"count": float64(54), "oldest_age_seconds": float64(86400)},
	}
	rh.set(sent, map[string]any{"deleting_sandboxes": 2, "deleting_stuck_sandboxes": 1, "oldest_deleting_seconds": 420})
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))

	e, ok := operatorEntry(t, tc, "operator-key", "b")
	if !ok {
		t.Fatalf("operator view lacks hotel b")
	}
	got, _ := json.Marshal(e["resources"])
	want, _ := json.Marshal(sent)
	if string(got) != string(want) {
		t.Fatalf("resources = %s, want %s", got, want)
	}
	del, _ := e["deletes"].(map[string]any)
	if del["open"] != float64(2) || del["stuck"] != float64(1) || del["oldest_age_seconds"] != float64(420) {
		t.Fatalf("deletes = %v", e["deletes"])
	}
	// A guest never sees another tenant's disk or the hotel's memory.
	if g, ok := operatorEntry(t, tc, "key1", "b"); ok {
		if _, has := g["resources"]; has {
			t.Fatalf("guest view shows resources: %v", g)
		}
		if _, has := g["deletes"]; has {
			t.Fatalf("guest view shows deletes: %v", g)
		}
	}

	// The hotel rolls back to a kit without the block and an API before AB#1162.
	rh.set(nil, map[string]any{"deleting_sandboxes": 0})
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	e, _ = operatorEntry(t, tc, "operator-key", "b")
	if v, has := e["resources"]; !has || v != nil {
		t.Fatalf("stale resources after a kit without them: %v (present %v)", v, has)
	}
	del, _ = e["deletes"].(map[string]any)
	if del["open"] != float64(0) || del["stuck"] != nil || del["oldest_age_seconds"] != nil {
		t.Fatalf("deletes from an old API = %v, want open 0 and unknown age", e["deletes"])
	}
}

func TestHotelWithoutResourcesShowsNullAndKeepsItsOtherFields(t *testing.T) {
	tc := newChain(t)
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	e, ok := operatorEntry(t, tc, "operator-key", "b")
	if !ok {
		t.Fatalf("operator view lacks hotel b")
	}
	if v, has := e["resources"]; !has || v != nil {
		t.Fatalf("resources = %v (present %v), want null", v, has)
	}
	if e["free_rooms"] == nil || e["slots"] == nil {
		t.Fatalf("other fields changed: %v", e)
	}
}

func TestResourcesOfKeepsOnlyABoundedObject(t *testing.T) {
	for _, c := range []struct {
		raw  string
		keep bool
	}{
		{`{"memory":{}}`, true},
		{` {"a":1} `, true},
		{``, false},
		{`null`, false},
		{`"text"`, false},
		{`[1,2]`, false},
		{`{"pad":"` + string(make([]byte, maxResourcesBytes)) + `"}`, false},
	} {
		if got := resourcesOf(json.RawMessage(c.raw)); (got != nil) != c.keep {
			t.Fatalf("resourcesOf(%.40q) kept=%v, want %v", c.raw, got != nil, c.keep)
		}
	}
}

func TestHotelResourcesShowInTheOperatorHotelView(t *testing.T) {
	tc := newChain(t)
	rh := &resourcesHotel{}
	srv := rh.serve(t, tc.hotels["b"])
	setHotel(tc, "b", func(h *hotel) { h.cfg.API, h.cfg.Health = srv.URL, srv.URL })
	rh.set(map[string]any{"memory": map[string]any{"headroom_bytes": float64(7)}}, map[string]any{"deleting_sandboxes": 1, "oldest_deleting_seconds": 30})
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/hotels/b", nil)
	if status != 200 {
		t.Fatalf("hotel view: %d %v", status, doc)
	}
	mem, _ := doc["resources"].(map[string]any)["memory"].(map[string]any)
	if mem["headroom_bytes"] != float64(7) {
		t.Fatalf("resources = %v", doc["resources"])
	}
	if del, _ := doc["deletes"].(map[string]any); del["open"] != float64(1) || del["oldest_age_seconds"] != float64(30) {
		t.Fatalf("deletes = %v", doc["deletes"])
	}
}

// The autopilot page (AB#1189) reads mem_pct from the operator list: the
// operator and read-only operator keys get the hotel's reading, a guest never.
func TestOperatorCapacityShowsMemPctToOperatorsOnly(t *testing.T) {
	tc := newChain(t)
	f := tc.hotels["b"]
	f.mu.Lock()
	f.healthLive = map[string]any{"host_mem_used_pct": 71.4, "host_mem_used_gib": 91.4, "load1": 1.0}
	f.mu.Unlock()
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	for _, key := range []string{"operator-key", "reader-key"} {
		e, ok := operatorEntry(t, tc, key, "b")
		if !ok || e["mem_pct"] != 71.4 {
			t.Fatalf("%s: mem_pct = %v (listed %v), want 71.4", key, e["mem_pct"], ok)
		}
	}
	status, doc := tc.call(t, "operator-key", "GET", "/v1/broker/hotels/b", nil)
	if status != 200 || doc["mem_pct"] != 71.4 {
		t.Fatalf("hotel view mem_pct: %d %v", status, doc["mem_pct"])
	}
	if g, ok := operatorEntry(t, tc, "key1", "b"); ok {
		if _, has := g["mem_pct"]; has {
			t.Fatalf("guest capacity view shows mem_pct: %v", g)
		}
	}
}
