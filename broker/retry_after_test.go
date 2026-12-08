package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// failingHotels answers every create with the status and body set last (or
// drops the connection: hotel_unreachable), and every call at all to a hotel
// marked down with 500, so its health and room list fail too.
type failingHotels struct {
	mu         sync.Mutex
	status     int
	body       any
	drop       bool
	retryAfter string // the hotel's own Retry-After header on its create answer
	down       map[string]bool
}

func (fh *failingHotels) setRetryAfter(v string) {
	fh.mu.Lock()
	fh.retryAfter = v
	fh.mu.Unlock()
}

func (fh *failingHotels) set(status int, body any, drop bool) {
	fh.mu.Lock()
	fh.status, fh.body, fh.drop = status, body, drop
	fh.mu.Unlock()
}

func (fh *failingHotels) setDown(id string, down bool) {
	fh.mu.Lock()
	if fh.down == nil {
		fh.down = map[string]bool{}
	}
	fh.down[id] = down
	fh.mu.Unlock()
}

func (fh *failingHotels) wrap(id string, f *fakeHotel, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fh.mu.Lock()
		status, body, drop, ra, down := fh.status, fh.body, fh.drop, fh.retryAfter, fh.down[id]
		fh.mu.Unlock()
		if down {
			http.Error(w, "down", 500)
			return
		}
		if r.URL.Path == "/v1/sandboxes" && r.Method == "POST" && (status != 0 || drop) {
			if drop {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if ra != "" {
				w.Header().Set("Retry-After", ra)
			}
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(body)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func retryAfterOf(t *testing.T, hdr http.Header) int {
	t.Helper()
	ra, err := strconv.Atoi(hdr.Get("Retry-After"))
	if err != nil {
		t.Fatalf("Retry-After %q: %v", hdr.Get("Retry-After"), err)
	}
	return ra
}

// A create every hotel fails answers with Retry-After and retry_after: the
// rest left on the hotel that answered (hotelFailBackoff, 10 s, at once).
// Before, a 502 or 504 had neither, and the next create got a 503 that did.
func TestHotelFailureCreateCarriesRetryAfter(t *testing.T) {
	fh := &failingHotels{}
	tc := r6Chain(t, "", fh.wrap)
	clear := func() {
		for _, id := range []string{"a", "b", "c"} {
			setHotel(tc, id, func(h *hotel) { h.backoffUntil, h.failed = time.Time{}, 0 })
		}
	}
	rest := int(hotelFailBackoff / time.Second)
	for _, c := range []struct {
		name   string
		status int
		body   any
		drop   bool
		code   string
	}{
		{"504 docker_timeout", 504, map[string]any{"error": map[string]any{"code": "docker_timeout", "message": "docker did not answer"}}, false, "docker_timeout"},
		{"502 hotel_unreachable", 0, nil, true, "hotel_unreachable"},
		{"502 from the hotel", 502, map[string]any{"error": map[string]any{"code": "bad_gateway", "message": "proxy"}}, false, "bad_gateway"},
		{"500 internal", 500, map[string]any{"error": map[string]any{"code": "internal", "message": "boom"}}, false, "internal"},
	} {
		clear()
		fh.set(c.status, c.body, c.drop)
		want := c.status
		if c.drop {
			want = 502
		}
		// Native single create: every hotel is tried and fails.
		status, hdr, doc := tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
		if status != want || errCode(doc) != c.code {
			t.Fatalf("%s: native create got %d %v", c.name, status, doc)
		}
		ra := retryAfterOf(t, hdr)
		if ra < rest-1 || ra > rest || doc["retry_after"] != float64(ra) {
			t.Fatalf("%s: Retry-After %d, retry_after %v; want %d (the rest left) in both", c.name, ra, doc["retry_after"], rest)
		}
		if resting, failed := restOf(tc, "b"); !resting || failed != 1 {
			t.Fatalf("%s: hotel b not rested (resting %v, failed %d)", c.name, resting, failed)
		}

		// Native batch, every room failed: the same header and field.
		clear()
		status, hdr, doc = tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "count": 2})
		if status != want || doc["count"] != float64(0) {
			t.Fatalf("%s: native batch got %d %v", c.name, status, doc)
		}
		if ra := retryAfterOf(t, hdr); ra < 1 || ra > rest || doc["retry_after"] != float64(ra) {
			t.Fatalf("%s: batch Retry-After %d, retry_after %v", c.name, ra, doc["retry_after"])
		}

		// Compat create: the header, and retry_after_s as its other 5xx have.
		clear()
		status, cdoc := tc.clientCall(t, "POST", "/v1/sandboxes", mustMarshal(map[string]any{"template": "room-1x4"}), nil)
		d, _ := cdoc["detail"].(map[string]any)
		if status != want || d["error"] != c.code {
			t.Fatalf("%s: compat create got %d %v", c.name, status, cdoc)
		}
		if ra, _ := d["retry_after_s"].(float64); ra < 1 || ra > float64(rest) {
			t.Fatalf("%s: compat retry_after_s %v", c.name, d["retry_after_s"])
		}
	}
}

// A 502 that is the guest's own image fault does not rest the hotel, so it
// gets the fixed failRetryAfter.
func TestGuestImageFaultGetsFixedRetryAfter(t *testing.T) {
	fh := &failingHotels{}
	tc := r6Chain(t, "", fh.wrap)
	fh.set(502, map[string]any{"error": map[string]any{"code": "image_pull_failed", "message": "manifest unknown"}}, false)
	status, hdr, doc := tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	if status != 502 || errCode(doc) != "image_pull_failed" {
		t.Fatalf("create got %d %v", status, doc)
	}
	if resting, _ := restOf(tc, "b"); resting {
		t.Fatal("a guest image fault rested the hotel")
	}
	if ra := retryAfterOf(t, hdr); ra != failRetryAfter || doc["retry_after"] != float64(failRetryAfter) {
		t.Fatalf("Retry-After %d, retry_after %v; want %d", ra, doc["retry_after"], failRetryAfter)
	}
}

// Broker-made answers keep their own Retry-After: the 503 a create gets
// while every hotel rests is still 5 s, now with retry_after in the body.
func TestRestingHotelsAnswerKeepsItsRetryAfter(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setHotel(tc, id, func(h *hotel) { h.backoffUntil = time.Now().Add(time.Minute) })
	}
	status, hdr, doc := tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 503 || errCode(doc) != "hotels_unavailable" || hdr.Get("Retry-After") != "5" || doc["retry_after"] != float64(5) {
		t.Fatalf("got %d %v %v", status, hdr.Get("Retry-After"), doc)
	}
}

func TestRestRetryAfterRoundsUpTheRestLeft(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		until time.Time
		want  int
	}{
		{now.Add(10 * time.Second), 10},
		{now.Add(2300 * time.Millisecond), 3},
		{now.Add(200 * time.Millisecond), 1},
		{now, failRetryAfter},
		{now.Add(-time.Second), failRetryAfter},
		{time.Time{}, failRetryAfter},
	} {
		if got := restRetryAfter(&hotel{backoffUntil: c.until}, now); got != c.want {
			t.Fatalf("rest until %v: %d, want %d", c.until.Sub(now), got, c.want)
		}
	}
	if got := restRetryAfter(nil, now); got != failRetryAfter {
		t.Fatalf("nil hotel: %d", got)
	}
}

func capacityRow(t *testing.T, tc *testChain, key, path, id string) map[string]any {
	t.Helper()
	status, doc := tc.call(t, key, "GET", path, nil)
	if status != 200 {
		t.Fatalf("%s: %d %v", path, status, doc)
	}
	rows, _ := doc["hotels"].([]any)
	for _, r := range rows {
		if row, _ := r.(map[string]any); row["id"] == id {
			return row
		}
	}
	t.Fatalf("%s: no hotel %s in %v", path, id, doc)
	return nil
}

// Capacity and the hotel list name each hotel's state: resting during the
// rest a failed create starts (with resting_until), up after it, down once
// no health or room answer came inside okWindow. Every field the rows had
// before is still there.
func TestCapacityShowsHotelState(t *testing.T) {
	fh := &failingHotels{}
	tc := r6Chain(t, "", fh.wrap)
	views := []struct{ key, path string }{
		{"key1", "/v1/broker/capacity"},
		{"operator-key", "/v1/broker/capacity"},
		{"key1", "/v1/broker/hotels"},
	}
	// Up: the old fields unchanged, plus state and resting_until.
	before := map[string][]string{
		"key1 /v1/broker/capacity": {"admission", "class", "disk_admit_used_pct", "disk_full", "disk_used_pct", "down_since", "drain", "free_rooms",
			"guest_port_ws", "health_late", "id", "labels", "last_ok_at", "list_silent", "reserved_for", "slots", "source", "tier", "up"},
		"operator-key /v1/broker/capacity": {"admission", "big_room_free_gib", "big_room_held_gib", "class", "deletes", "disk_admit_used_pct", "disk_extra_gib", "disk_extra_used_gib", "disk_full", "down_since", "drain",
			"forks_waiting", "free_rooms", "free_rooms_by_mem_gib", "guest_port_ws", "health_late", "hippius_admit_used_pct", "id", "labels", "last_ok_at", "lent_from", "list_silent",
			"mem_limit_free_gib", "mem_pct", "mem_quota_admit", "quota_mem_free_gib", "quota_mem_gib", "quota_mem_held_gib", "quota_mem_read_age_seconds", "quota_mem_used_gib", "reserved_for",
			"resources", "room_data_used_pct", "rooms_in_use", "scratch_gib", "slots", "source", "up"},
		"key1 /v1/broker/hotels": {"down_since", "drain", "free_rooms", "id", "labels", "list_silent", "name", "up"},
	}
	for _, v := range views {
		row := capacityRow(t, tc, v.key, v.path, "b")
		if row["state"] != "up" || row["resting_until"] != nil || row["up"] != true {
			t.Fatalf("%s %s: up hotel row %v", v.key, v.path, row)
		}
		got := slices.DeleteFunc(keysOf(row), func(k string) bool { return k == "state" || k == "resting_until" })
		if want := before[v.key+" "+v.path]; !slices.Equal(got, want) {
			t.Fatalf("%s %s: fields %v, want %v", v.key, v.path, got, want)
		}
	}

	// A failed create rests b: resting, until the rest ends (rounded up).
	fh.set(504, map[string]any{"error": map[string]any{"code": "docker_timeout", "message": "slow"}}, false)
	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}}); status != 504 {
		t.Fatalf("create got %d", status)
	}
	fh.set(0, nil, false)
	var until time.Time
	setHotel(tc, "b", func(h *hotel) { until = h.backoffUntil })
	for _, v := range views {
		row := capacityRow(t, tc, v.key, v.path, "b")
		s, _ := row["resting_until"].(string)
		at, err := time.Parse(time.RFC3339, s)
		if row["state"] != "resting" || err != nil || at.Before(until) || at.Sub(until) >= time.Second || row["up"] != true {
			t.Fatalf("%s %s: resting row %v (rest until %v)", v.key, v.path, row, until)
		}
		if v.path == "/v1/broker/capacity" && row["free_rooms"] != float64(0) {
			t.Fatalf("%s: a resting hotel shows free rooms: %v", v.key, row)
		}
	}

	// The rest is over: up again.
	setHotel(tc, "b", func(h *hotel) { h.backoffUntil = time.Now().Add(-time.Millisecond) })
	for _, v := range views {
		if row := capacityRow(t, tc, v.key, v.path, "b"); row["state"] != "up" || row["resting_until"] != nil {
			t.Fatalf("%s %s: after the rest %v", v.key, v.path, row)
		}
	}

	// No health and no room answer for longer than okWindow: down. A rest
	// still running does not hide it.
	fh.setDown("b", true)
	setHotel(tc, "b", func(h *hotel) {
		old := time.Now().Add(-okWindow - time.Second)
		h.lastOK = old
		h.lastAnswer.Store(old.UnixNano())
		h.backoffUntil = time.Now().Add(time.Minute)
	})
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("b"))
	for _, v := range views {
		if row := capacityRow(t, tc, v.key, v.path, "b"); row["state"] != "down" || row["resting_until"] != nil || row["up"] != false || row["down_since"] == nil {
			t.Fatalf("%s %s: down row %v", v.key, v.path, row)
		}
	}
}

// clientRaw is clientCall with the answer's headers.
func (tc *testChain) clientRaw(t *testing.T, body []byte) (int, http.Header, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", tc.srv.URL+"/v1/sandboxes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer key1")
	req.Header.Set("User-Agent", "cathedral-harbor/0.1.5")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	return resp.StatusCode, resp.Header, doc
}

// The hotel's own value wins: a usable retry_after in its body (the header
// then says the same), else its own Retry-After header. A value the broker
// cannot use (not whole seconds, or over maxHotelRetryAfter) is replaced by
// the rest left, in the header and the body alike.
func TestHotelsOwnRetryAfterIsKept(t *testing.T) {
	fh := &failingHotels{}
	tc := r6Chain(t, "", fh.wrap)
	rest := int(hotelFailBackoff / time.Second)
	errBody := func(extra any) map[string]any {
		d := map[string]any{"error": map[string]any{"code": "docker_timeout", "message": "slow"}}
		if extra != nil {
			d["retry_after"] = extra
		}
		return d
	}
	for _, c := range []struct {
		name      string
		body      map[string]any
		header    string
		want      int
		wantField any // the body's retry_after as the guest reads it
	}{
		{"body value", errBody(42), "", 42, float64(42)},
		{"body value over the header", errBody(42), "30", 42, float64(42)},
		{"header only", errBody(nil), "30", 30, float64(30)},
		{"body value not whole seconds", errBody(2.5), "", rest, float64(rest)},
		{"body value a string", errBody("soon"), "", rest, float64(rest)},
		{"body value too large", errBody(maxHotelRetryAfter + 1), "", rest, float64(rest)},
		{"header too large", errBody(nil), strconv.Itoa(maxHotelRetryAfter + 1), rest, float64(rest)},
	} {
		for _, id := range []string{"a", "b", "c"} {
			setHotel(tc, id, func(h *hotel) { h.backoffUntil, h.failed = time.Time{}, 0 })
		}
		fh.set(504, c.body, false)
		fh.setRetryAfter(c.header)
		status, hdr, doc := tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
		ra := retryAfterOf(t, hdr)
		ok := ra == c.want || (c.want == rest && ra == rest-1) // the rest left, read a moment later
		if status != 504 || !ok || doc["retry_after"] != float64(ra) || errCode(doc) != "docker_timeout" {
			t.Fatalf("%s: %d Retry-After %d, body %v; want %d in both", c.name, status, ra, doc, c.want)
		}
		if c.want != rest && doc["retry_after"] != c.wantField {
			t.Fatalf("%s: body retry_after %v, want the hotel's %v", c.name, doc["retry_after"], c.wantField)
		}
		// Compat reads the header: the same value.
		for _, id := range []string{"a", "b", "c"} {
			setHotel(tc, id, func(h *hotel) { h.backoffUntil, h.failed = time.Time{}, 0 })
		}
		cstatus, chdr, cdoc := tc.clientRaw(t, mustMarshal(map[string]any{"template": "room-1x4"}))
		d, _ := cdoc["detail"].(map[string]any)
		if cra := retryAfterOf(t, chdr); cstatus != 504 || d["retry_after_s"] != float64(cra) || (c.want != rest && cra != c.want) {
			t.Fatalf("%s: compat %d Retry-After %d, %v", c.name, cstatus, cra, cdoc)
		}
	}
}

// A 2xx gets neither Retry-After nor retry_after (native 202, compat 201),
// and neither does a 4xx that had no Retry-After before (a hotel's 400 passed
// through, even when the hotel sent a Retry-After header with it).
func TestNoRetryAfterOnSuccessOrPlain4xx(t *testing.T) {
	fh := &failingHotels{}
	tc := r6Chain(t, "", fh.wrap)
	status, hdr, doc := tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if _, has := doc["retry_after"]; status != 202 || hdr.Get("Retry-After") != "" || has {
		t.Fatalf("native 202: %d %q %v", status, hdr.Get("Retry-After"), doc)
	}
	status, hdr, doc = tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "count": 2})
	if _, has := doc["retry_after"]; status != 202 || hdr.Get("Retry-After") != "" || has {
		t.Fatalf("native batch 202: %d %q %v", status, hdr.Get("Retry-After"), doc)
	}
	status, hdr, doc = tc.clientRaw(t, mustMarshal(map[string]any{"template": "room-1x4"}))
	if _, has := doc["retry_after"]; status != 201 || hdr.Get("Retry-After") != "" || has || doc["retry_after_s"] != nil {
		t.Fatalf("compat 201: %d %q %v", status, hdr.Get("Retry-After"), doc)
	}

	fh.set(400, map[string]any{"error": map[string]any{"code": "invalid_resources", "message": "no"}}, false)
	fh.setRetryAfter("7")
	status, hdr, doc = tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	if _, has := doc["retry_after"]; status != 400 || errCode(doc) != "invalid_resources" || hdr.Get("Retry-After") != "" || has {
		t.Fatalf("hotel 400: %d %q %v", status, hdr.Get("Retry-After"), doc)
	}
	status, hdr, cdoc := tc.clientRaw(t, mustMarshal(map[string]any{"template": "room-1x4", "hotels": []string{"b"}}))
	d, _ := cdoc["detail"].(map[string]any)
	if status != 400 || d["error"] != "invalid_resources" || hdr.Get("Retry-After") != "" || d["retry_after_s"] != nil {
		t.Fatalf("compat hotel 400: %d %q %v", status, hdr.Get("Retry-After"), cdoc)
	}
}
