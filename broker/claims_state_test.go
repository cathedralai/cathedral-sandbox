package main

// Tests of the mapping from a claimed ready room to the customer's run
// (AB#894 phase 2 PR 4; design table 8.1): one test per row, with a mapping
// injected through mapRoomLocked, the function the win (PR 6) and the
// restart use.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// mappedHotel wraps a fakePoolHotel with the hotel routes the mapping paths
// call and the pool's own tests do not: a list filtered by label, one room's
// document, freeze, exec, usage, bulk delete, and room deletes that fail. It
// is a new file's wrapper so the pool's fake and its tests stay as they are.
type mappedHotel struct {
	f       *fakePoolHotel
	mu      sync.Mutex
	created map[string]time.Time // room id -> created_at; absent: the wrapper's start
	frozen  map[string]bool
	delFail map[string]int  // room id -> the status its delete answers
	hidden  map[string]bool // room ids the room list leaves out, as a list built before the room landed
	start   time.Time
	// receiptsGate, when set, holds every receipts read until it is closed
	// or the reader gives up (a hotel that does not answer).
	receiptsGate chan struct{}
	// intercept, when set, sees every request first and has answered it when
	// it returns true (PR 7: held, failed or upgraded hotel calls).
	intercept func(w http.ResponseWriter, r *http.Request) bool
}

func (m *mappedHotel) setIntercept(f func(w http.ResponseWriter, r *http.Request) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.intercept = f
}

func (m *mappedHotel) createdAt(id string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.created[id]; ok {
		return t
	}
	return m.start
}

// doc is room r as the hotel documents it. Caller holds m.f.mu.
func (m *mappedHotel) doc(r *fakePoolRoom) map[string]any {
	m.mu.Lock()
	state := "running"
	if m.frozen[r.id] {
		state = "frozen"
	}
	m.mu.Unlock()
	return map[string]any{"id": r.id, "state": state, "labels": r.labels, "ttl_seconds": 14400,
		"resources":  map[string]any{"vcpu": 1, "memory_gib": 4, "disk_gib": 10},
		"created_at": m.createdAt(r.id).UTC().Format(time.RFC3339Nano), "expires_at": r.expires.UTC().Format(time.RFC3339)}
}

func (m *mappedHotel) record(r *http.Request) {
	m.f.mu.Lock()
	m.f.calls = append(m.f.calls, fakePoolCall{at: time.Now(), method: r.Method, path: r.URL.Path, header: r.Header.Clone()})
	m.f.mu.Unlock()
}

func (m *mappedHotel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, q := r.URL.Path, r.URL.Query()
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	id, tail, _ := strings.Cut(strings.TrimPrefix(p, "/v1/sandboxes/"), "/")
	room := strings.HasPrefix(p, "/v1/sandboxes/") && id != ""
	m.mu.Lock()
	hiding, ic := len(m.hidden) > 0, m.intercept
	m.mu.Unlock()
	if ic != nil && ic(w, r) {
		return
	}
	switch {
	case p == "/v1/sandboxes" && r.Method == "GET" && (len(q["label"]) > 0 || hiding):
		m.f.mu.Lock()
		list := []map[string]any{}
		for _, rm := range m.f.rooms {
			m.mu.Lock()
			hide := m.hidden[rm.id]
			m.mu.Unlock()
			if !hide && labelsMatch(rm.labels, q["label"]) {
				list = append(list, m.doc(rm))
			}
		}
		m.f.mu.Unlock()
		reply(200, map[string]any{"sandboxes": list})
	case p == "/v1/sandboxes" && r.Method == "DELETE":
		m.record(r)
		m.f.mu.Lock()
		n := 0
		for rid, rm := range m.f.rooms {
			if labelsMatch(rm.labels, q["label"]) {
				delete(m.f.rooms, rid)
				n++
			}
		}
		m.f.mu.Unlock()
		reply(200, map[string]any{"deleted": n})
	case p == "/v1/usage" && r.Method == "GET":
		key := strings.TrimPrefix(q.Get("group_by"), "label.")
		if key == "" {
			key = "job"
		}
		groups := map[string]any{}
		m.f.mu.Lock()
		for _, rm := range m.f.rooms {
			if !labelsMatch(rm.labels, q["label"]) {
				continue
			}
			name := rm.labels[key]
			if name == "" {
				name = "unlabelled"
			}
			hours := time.Since(m.createdAt(rm.id)).Hours()
			g, _ := groups[name].(map[string]any)
			if g == nil {
				g = map[string]any{"sandbox_hours": 0.0, "vcpu_hours": 0.0, "gib_hours": 0.0}
				groups[name] = g
			}
			g["sandbox_hours"] = g["sandbox_hours"].(float64) + hours
			g["vcpu_hours"] = g["vcpu_hours"].(float64) + hours
			g["gib_hours"] = g["gib_hours"].(float64) + 4*hours
		}
		m.f.mu.Unlock()
		reply(200, map[string]any{"group_by": "label." + key, "groups": groups})
	case room && tail == "freeze" && r.Method == "POST":
		m.record(r)
		m.mu.Lock()
		m.frozen[id] = true
		m.mu.Unlock()
		reply(200, map[string]any{"id": id, "state": "frozen"})
	case room && tail == "exec" && r.Method == "POST":
		m.record(r)
		reply(200, map[string]any{"exit_code": 0, "stdout": "ok", "stderr": ""})
	case room && tail == "" && r.Method == "GET":
		m.f.mu.Lock()
		rm := m.f.rooms[id]
		var doc map[string]any
		if rm != nil {
			doc = m.doc(rm)
		}
		m.f.mu.Unlock()
		if doc == nil {
			reply(404, map[string]any{"error": map[string]any{"code": "sandbox_not_found"}})
			return
		}
		reply(200, doc)
	case room && tail == "receipts" && r.Method == "GET" && m.gate() != nil:
		select {
		case <-m.gate():
		case <-r.Context().Done():
			m.record(r) // the read the broker gave up on
			return
		}
		m.f.ServeHTTP(w, r)
	case p == "/v1/sandboxes" && r.Method == "POST":
		// The hotel answers a create 202 (createOne takes 200 or 202; the
		// pool takes 201 too), so a customer's cold create runs here.
		m.f.ServeHTTP(accepted{w}, r)
	case room && tail == "" && r.Method == "DELETE" && m.failsDelete(id) != 0:
		m.record(r)
		reply(m.failsDelete(id), map[string]any{"error": "delete failed"})
	default:
		m.f.ServeHTTP(w, r)
	}
}

// accepted writes a 201 as 202.
type accepted struct{ http.ResponseWriter }

func (a accepted) WriteHeader(status int) {
	if status == 201 {
		status = 202
	}
	a.ResponseWriter.WriteHeader(status)
}

func (m *mappedHotel) gate() chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.receiptsGate
}

func (m *mappedHotel) failsDelete(id string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.delFail[id]
}

// newMappedChain is a pool chain over one hotel "a" behind a mappedHotel,
// with guests g1 (key1) and g2 (key2), a meter key, and rooms ready rooms
// sbx-1 to sbx-<rooms>.
func newMappedChain(t *testing.T, rooms int) (*poolChain, *mappedHotel) {
	t.Helper()
	return newMappedChainWith(t, rooms, nil)
}

// newMappedChainWith is newMappedChain with mutate applied to its config.
func newMappedChainWith(t *testing.T, rooms int, mutate func(c *config)) (*poolChain, *mappedHotel) {
	t.Helper()
	pc := newPoolChain(t, []string{"a"}, func(c *config) {
		c.Guests = append(c.Guests, guestConfig{ID: "g2", KeySHA256: sha("key2")})
		c.MeterKeySHA256 = sha("meter-key")
		if mutate != nil {
			mutate(c)
		}
	})
	mh := &mappedHotel{f: pc.hotels["a"], created: map[string]time.Time{}, frozen: map[string]bool{}, delFail: map[string]int{}, hidden: map[string]bool{}, start: time.Now()}
	srv := httptest.NewServer(mh)
	t.Cleanup(srv.Close)
	raw, err := os.ReadFile(pc.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Hotels[0].API, cfg.Hotels[0].Health = srv.URL, srv.URL
	raw, _ = json.Marshal(cfg)
	if err := os.WriteFile(pc.cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	pc.start()
	pc.up("a")
	pc.target(rooms)
	pc.fill("a", rooms)
	return pc, mh
}

// mapRoom does to ready room hid of hotel a what a won claim does (PR 6):
// the front signs the claim receipt, and the broker maps the room to guest.
// It returns the run id.
func (pc *poolChain) mapRoom(hid, guest string, labels map[string]string, wonAt time.Time) string {
	pc.t.Helper()
	run := newUUID()
	f := pc.hotels["a"]
	f.mu.Lock()
	r := f.rooms[hid]
	if r == nil || len(r.receipts) == 0 {
		f.mu.Unlock()
		pc.t.Fatalf("no ready room %s with its receipt 1 on the fake hotel", hid)
	}
	prev := sha256.Sum256(r.receipts[len(r.receipts)-1])
	r.receipts = append(r.receipts, f.receipt(f.priv, map[string]any{"schema": sealedReceiptSchema, "binding_sha256": f.binding,
		"action": "claim", "sandbox_id": hid, "status": 200, "room_sequence": len(r.receipts) + 1,
		"room_previous_receipt_sha256": hex.EncodeToString(prev[:]), "cathedral_sandbox_id": run}))
	f.mu.Unlock()
	h := pc.b.hotelByID("a")
	pc.b.mu.Lock()
	rm := h.rooms[hid]
	if rm == nil {
		pc.b.mu.Unlock()
		pc.t.Fatalf("room %s not in the broker's room map", hid)
	}
	pc.b.mapRoomLocked(h, rm, guest, testMapping(run, labels, wonAt, pc.roomExpires(hid)))
	pc.b.mu.Unlock()
	return run
}

// testWinLifetime is the lifetime a test claim grants (the pool's own).
const testWinLifetime = 14400

// testMapping is the mapping a won claim of run at wonAt leaves, with the
// test claim's grant and expires as its first confirmed expiry (design 8.5).
func testMapping(run string, labels map[string]string, wonAt, expires time.Time) roomMapping {
	return roomMapping{run: run, customerLabels: labels, wonAt: wonAt, vcpu: 1, memGiB: 4,
		grant: wonAt.Add(testWinLifetime * time.Second), lifetime: testWinLifetime, expires: expires}
}

// roomExpires is the expires_at hotel a lists for room hid, to the second.
func (pc *poolChain) roomExpires(hid string) time.Time {
	f := pc.hotels["a"]
	f.mu.Lock()
	defer f.mu.Unlock()
	if r := f.rooms[hid]; r != nil {
		return r.expires.Truncate(time.Second)
	}
	return time.Time{}
}

// writeWon appends the mapping part of a won record (design 2.1) to the
// running broker's claim journal, as PR 5 will write it.
func (pc *poolChain) writeWon(guest, hid, run string, labels map[string]string, wonAt time.Time) {
	pc.t.Helper()
	body, _ := json.Marshal(map[string]any{"request_key": "key-" + run, "guest": guest,
		"winner": map[string]any{"attempt_id": run, "room": "a." + hid},
		"run": map[string]any{"run_id": run, "started_at": wonAt.UnixMilli(), "vcpu": 1, "memory_gib": 4,
			"lifetime_seconds": testWinLifetime, "expires_at": pc.roomExpires(hid).UTC().Format(time.RFC3339)},
		"customer_labels": labels})
	if err := <-pc.b.pool.journal.append(claimRecord{Kind: "won", Body: body}); err != nil {
		pc.t.Fatal(err)
	}
}

// as calls the broker with a guest key (or the meter key); compat: as a
// compat client.
func (pc *poolChain) as(key, method, path string, compat bool) (int, map[string]any) {
	pc.t.Helper()
	var body *bytes.Reader
	if method == "POST" {
		body = bytes.NewReader([]byte(`{"cmd":["true"]}`))
	} else {
		body = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, pc.srv.URL+path, body)
	req.Header.Set("Authorization", "Bearer "+key)
	if compat {
		req.Header.Set("User-Agent", "ctcli/test")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		pc.t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	return resp.StatusCode, doc
}

// listIDs is the room ids a list answer holds.
func listIDs(doc map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	list, _ := doc["sandboxes"].([]any)
	for _, x := range list {
		if s, ok := x.(map[string]any); ok {
			id, _ := s["id"].(string)
			out[id] = s
		}
	}
	return out
}

func labelsOf(doc map[string]any) map[string]string {
	out := map[string]string{}
	m, _ := doc["labels"].(map[string]any)
	for k, v := range m {
		out[k], _ = v.(string)
	}
	return out
}

func sameLabels(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func endedCount(rs []usageReading) int {
	n := 0
	for _, r := range rs {
		if r.State == "ended" {
			n++
		}
	}
	return n
}

var jobA = map[string]string{"job": "a"}

// Row "meter sighting": a claimed room's readings are the customer's run,
// billable; the physical id never carries the customer.
func TestMappedRoomSightingIsTheCustomersRun(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	run := pc.mapRoom("sbx-1", "g1", jobA, time.Now())
	pc.sync("a")
	pc.sync("a")
	rs := pc.readingsOfRun(run)
	if len(rs) == 0 || rs[0].Guest != "g1" || rs[0].Hotel != "a" || rs[0].Billable != nil {
		t.Fatalf("readings of the customer's run %s: %+v, want g1's, billable", run, rs)
	}
	for _, r := range pc.readingsOfRun("a.sbx-1") {
		if r.Guest == "g1" && !notBillable(r) {
			t.Fatalf("the physical id carries the customer, billable: %+v", r)
		}
	}
}

// Row "meter single-delete hook": the customer's delete ends the customer's
// run, native and compat.
func TestMappedRoomDeleteEndsTheCustomersRun(t *testing.T) {
	for _, compat := range []bool{false, true} {
		name := map[bool]string{false: "native", true: "compat"}[compat]
		t.Run(name, func(t *testing.T) {
			pc, _ := newMappedChain(t, 1)
			run := pc.mapRoom("sbx-1", "g1", jobA, time.Now())
			pc.sync("a")
			path := "/v1/sandboxes/a.sbx-1"
			if compat {
				path = "/v1/sandboxes/" + run
			}
			if st, doc := pc.as("key1", "DELETE", path, compat); st != 204 && st != 200 {
				t.Fatalf("delete %s: %d %v", path, st, doc)
			}
			if rs := pc.readingsOfRun(run); endedCount(rs) != 1 || rs[len(rs)-1].State != "ended" {
				t.Fatalf("readings of the customer's run after its delete: %+v, want one ended reading last", rs)
			}
		})
	}
}

// Row "meter leftover and orphan sightings": a mapped room listed by its
// hotel is sighted as the customer's run, never by its physical id.
func TestMappedRoomNeverSightedByPhysicalID(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	run := pc.mapRoom("sbx-1", "g1", jobA, time.Now())
	h := pc.b.hotelByID("a")
	pc.b.mu.Lock()
	s := pc.b.usageSightingOfListed(h, "sbx-1", map[string]string{poolLabel: "1", guestLabel: poolGuestID}, nil)
	pc.b.mu.Unlock()
	if s.run != run || s.guest != "g1" || !s.billable {
		t.Fatalf("sighting of the listed mapped room: %+v, want run %s of g1, billable", s, run)
	}
}

// Row "meter hotel pass": the customer's run stays present while its room
// runs; the pass does not end it.
func TestMappedRunStaysPresentInTheHotelPass(t *testing.T) {
	pc, mh := newMappedChain(t, 1)
	run := pc.mapRoom("sbx-1", "g1", jobA, time.Now())
	for i := 0; i < 3; i++ {
		pc.sync("a")
	}
	// One list that misses the room (built before a change landed): the room
	// map still holds it, so its run is present.
	mh.mu.Lock()
	mh.hidden["sbx-1"] = true
	mh.mu.Unlock()
	pc.sync("a")
	mh.mu.Lock()
	delete(mh.hidden, "sbx-1")
	mh.mu.Unlock()
	pc.b.usageMeter.mu.Lock()
	open := pc.b.usageMeter.runs[run] != nil
	pc.b.usageMeter.mu.Unlock()
	if rs := pc.readingsOfRun(run); !open || endedCount(rs) != 0 {
		t.Fatalf("customer's run open %v, readings %+v; want open with no ended reading", open, rs)
	}
}

// Rows "bulk delete" and "bulk delete meter pre-list": a customer's bulk
// delete by label removes its claimed rooms whose customer labels match and
// ends their runs; the others stay.
func TestBulkDeleteEndsMatchingMappedRuns(t *testing.T) {
	pc, _ := newMappedChain(t, 2)
	runA := pc.mapRoom("sbx-1", "g1", jobA, time.Now())
	runB := pc.mapRoom("sbx-2", "g1", map[string]string{"job": "b"}, time.Now())
	pc.sync("a")
	if st, doc := pc.as("key1", "DELETE", "/v1/sandboxes?label="+url.QueryEscape("job=a"), false); st != 200 {
		t.Fatalf("bulk delete: %d %v", st, doc)
	}
	f := pc.hotels["a"]
	if f.roomCount() != 1 || len(f.callsOf("DELETE", "/v1/sandboxes/sbx-1")) != 1 || len(f.callsOf("DELETE", "/v1/sandboxes/sbx-2")) != 0 {
		t.Fatalf("hotel rooms %d, deletes of sbx-1 %d, of sbx-2 %d; want sbx-1 deleted once, sbx-2 kept",
			f.roomCount(), len(f.callsOf("DELETE", "/v1/sandboxes/sbx-1")), len(f.callsOf("DELETE", "/v1/sandboxes/sbx-2")))
	}
	if rs := pc.readingsOfRun(runA); endedCount(rs) != 1 {
		t.Fatalf("matching claimed run: %+v, want ended once", rs)
	}
	if rs := pc.readingsOfRun(runB); endedCount(rs) != 0 {
		t.Fatalf("claimed run of another label: %+v, want it running", rs)
	}
}

// A one-by-one delete of a claimed room whose hotel delete fails after the
// hotel bulk delete answered: the room is revoked (fenced, its run ended at
// the revoke), the answer names it deleting, never deleted, and the cleanup
// retries the hotel delete until it is accepted and the room is gone (PR 7
// replaces PR 4's 409 bulk_delete_incomplete; design 4's table).
func TestBulkDeleteNeverReportsARunningClaimedRoomGone(t *testing.T) {
	pc, mh := newMappedChain(t, 1)
	old := revokeHotelWait
	revokeHotelWait = 300 * time.Millisecond
	t.Cleanup(func() { revokeHotelWait = old })
	run := pc.mapRoom("sbx-1", "g1", jobA, time.Now())
	pc.sync("a")
	mh.mu.Lock()
	mh.delFail["sbx-1"] = 500
	mh.mu.Unlock()
	path := "/v1/sandboxes?label=" + url.QueryEscape("job=a")
	st, doc := pc.as("key1", "DELETE", path, false)
	claimed, _ := doc["claimed"].(map[string]any)
	if st != 200 || claimed["a.sbx-1"] != "deleting" {
		t.Fatalf("bulk delete with the claimed room's delete failing: %d %v, want 200 with claimed a.sbx-1 deleting", st, doc)
	}
	if st, doc := pc.as("key1", "GET", "/v1/sandboxes/a.sbx-1", false); st != 409 || errCode(doc) != "sandbox_deleting" {
		t.Fatalf("the revoked room: GET %d %v, want 409 sandbox_deleting", st, doc)
	}
	if rs := pc.readingsOfRun(run); endedCount(rs) != 1 {
		t.Fatalf("run of the revoked room: %+v, want ended at the revoke", rs)
	}
	mh.mu.Lock()
	delete(mh.delFail, "sbx-1")
	mh.mu.Unlock()
	waitFor(t, "the cleanup removes the room", func() bool {
		pc.b.mu.Lock()
		defer pc.b.mu.Unlock()
		return pc.b.hotelByID("a").rooms["sbx-1"] == nil
	})
	if rs := pc.readingsOfRun(run); endedCount(rs) != 1 {
		t.Fatalf("run after the cleanup: %+v, want ended once", rs)
	}
}

// Rows "native list, compat list": the customer lists its claimed rooms with
// its own labels and the win time; filters use those labels; the pool's other
// rooms and another customer's claimed rooms never appear.
func TestMappedRoomListedWithCustomerLabels(t *testing.T) {
	pc, _ := newMappedChain(t, 3)
	wonAt := time.Now().Add(-time.Minute)
	run1 := pc.mapRoom("sbx-1", "g1", jobA, wonAt)
	run2 := pc.mapRoom("sbx-2", "g2", jobA, wonAt)
	pc.sync("a")
	_, doc := pc.as("key1", "GET", "/v1/sandboxes", false)
	ids := listIDs(doc)
	s := ids["a.sbx-1"]
	if s == nil || ids["a.sbx-2"] != nil || ids["a.sbx-3"] != nil {
		t.Fatalf("native list of g1: %v, want a.sbx-1 only of the ready rooms", doc)
	}
	if !sameLabels(labelsOf(s), jobA) || s["created_at"] != wonAt.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("listed claimed room %v, want labels %v and created_at the win", s, jobA)
	}
	for filter, want := range map[string]bool{"job=a": true, "job=b": false, poolLabel + "=1": false} {
		_, doc := pc.as("key1", "GET", "/v1/sandboxes?label="+url.QueryEscape(filter), false)
		if got := listIDs(doc)["a.sbx-1"] != nil; got != want {
			t.Fatalf("list with label %s: a.sbx-1 listed %v, want %v", filter, got, want)
		}
	}
	_, doc = pc.as("key1", "GET", "/v1/sandboxes", true)
	ids = listIDs(doc)
	if ids[run1] == nil || ids[run2] != nil || len(ids) != 1 {
		t.Fatalf("compat list of g1: %v, want only %s", doc, run1)
	}
}

// Row "usage parts": a claimed room's hours count from the win, never its
// pool time, and never another customer's claimed room.
func TestUsageCountsMappedRoomFromTheWin(t *testing.T) {
	pc, mh := newMappedChain(t, 3)
	mh.mu.Lock()
	for _, id := range []string{"sbx-1", "sbx-2", "sbx-3"} {
		mh.created[id] = time.Now().Add(-3 * time.Hour) // pool time before the win
	}
	mh.mu.Unlock()
	pc.mapRoom("sbx-1", "g1", jobA, time.Now().Add(-time.Hour))
	pc.mapRoom("sbx-2", "g2", jobA, time.Now().Add(-2*time.Hour))
	pc.mapRoom("sbx-3", "g1", map[string]string{"job": "b"}, time.Now().Add(-30*time.Minute))
	pc.sync("a")
	if st, _ := pc.as("key1", "DELETE", "/v1/sandboxes/a.sbx-3", false); st != 204 {
		t.Fatalf("delete of a.sbx-3: %d", st)
	}
	pc.sync("a")
	pc.letGo("a") // sbx-3 leaves the room map: its end record holds its hours
	_, doc := pc.as("key1", "GET", "/v1/usage?group_by=label.job", false)
	hotels, _ := doc["hotels"].(map[string]any)
	part, _ := hotels["a"].(map[string]any)
	groups, _ := part["groups"].(map[string]any)
	near := func(name string, want float64) {
		g, _ := groups[name].(map[string]any)
		got, _ := g["sandbox_hours"].(float64)
		if got < want-0.02 || got > want+0.02 {
			t.Fatalf("group %s: %v sandbox hours, want %.2f (from the win, no pool time, no other customer); answer %v", name, got, want, doc)
		}
		if gib, _ := g["gib_hours"].(float64); gib < 4*want-0.08 || gib > 4*want+0.08 {
			t.Fatalf("group %s: %v GiB hours, want %.2f", name, gib, 4*want)
		}
	}
	near("a", 1.0)
	near("b", 0.5)
}

// Row "meter-key rooms and freeze-all": the meter sees and freezes the
// guest's claimed rooms, never the pool's or another customer's.
func TestMeterRoutesSeeAndFreezeMappedRooms(t *testing.T) {
	pc, mh := newMappedChain(t, 3)
	wonAt := time.Now().Add(-time.Minute)
	pc.mapRoom("sbx-1", "g1", jobA, wonAt)
	pc.mapRoom("sbx-2", "g2", jobA, wonAt)
	pc.sync("a")
	_, doc := pc.as("meter-key", "GET", "/v1/broker/guests/g1/rooms", false)
	ids := map[string]map[string]any{}
	list, _ := doc["rooms"].([]any)
	for _, x := range list {
		if s, ok := x.(map[string]any); ok {
			id, _ := s["id"].(string)
			ids[id] = s
		}
	}
	if s := ids["a.sbx-1"]; s == nil || ids["a.sbx-2"] != nil || ids["a.sbx-3"] != nil || s["created_at"] != wonAt.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("meter rooms of g1: %v, want a.sbx-1 only, created at the win", doc)
	}
	_, doc = pc.as("meter-key", "POST", "/v1/broker/guests/g1/freeze-all", false)
	frozen, _ := doc["frozen"].([]any)
	mh.mu.Lock()
	f1, f2, f3 := mh.frozen["sbx-1"], mh.frozen["sbx-2"], mh.frozen["sbx-3"]
	mh.mu.Unlock()
	if len(frozen) != 1 || frozen[0] != "a.sbx-1" || !f1 || f2 || f3 {
		t.Fatalf("freeze-all of g1: %v; hotel frozen sbx-1 %v sbx-2 %v sbx-3 %v; want only sbx-1", doc, f1, f2, f3)
	}
}

// Row "room GET": the customer's GET shows its labels and the win time,
// native and compat; another customer's claimed room is not found.
func TestMappedRoomGetShowsCustomerLabelsAndWinTime(t *testing.T) {
	pc, _ := newMappedChain(t, 2)
	wonAt := time.Now().Add(-time.Minute)
	run1 := pc.mapRoom("sbx-1", "g1", jobA, wonAt)
	run2 := pc.mapRoom("sbx-2", "g2", jobA, wonAt)
	pc.sync("a")
	for _, c := range []struct {
		path   string
		compat bool
	}{{"/v1/sandboxes/a.sbx-1", false}, {"/v1/sandboxes/" + run1, true}} {
		st, doc := pc.as("key1", "GET", c.path, c.compat)
		if st != 200 || !sameLabels(labelsOf(doc), jobA) || doc["created_at"] != wonAt.UTC().Format(time.RFC3339Nano) {
			t.Fatalf("GET %s (compat %v): %d %v, want labels %v and created_at the win", c.path, c.compat, st, doc, jobA)
		}
	}
	if st, _ := pc.as("key1", "GET", "/v1/sandboxes/a.sbx-2", false); st != 404 {
		t.Fatalf("g1 GET of g2's claimed room: %d, want 404", st)
	}
	if st, doc := pc.as("key1", "GET", "/v1/sandboxes/"+run2, true); st != 404 {
		t.Fatalf("g1 compat GET of g2's claimed room: %d %v, want 404", st, doc)
	}
}

// Row "quota views": a claimed room counts as the guest's running room. The
// hotel's quota is hotel-wide and the guest count goes by rm.guest, so no
// code changes for it: this test pins that.
func TestQuotaCountsMappedRooms(t *testing.T) {
	pc, _ := newMappedChain(t, 2)
	pc.mapRoom("sbx-1", "g1", jobA, time.Now())
	pc.sync("a")
	_, doc := pc.as("key1", "GET", "/v1/quota", false)
	guest, _ := doc["guest"].(map[string]any)
	if guest["running_sandboxes"] != float64(1) {
		t.Fatalf("quota of g1: %v, want 1 running sandbox (its claimed room)", doc)
	}
}

// Row "end records": a claimed room's end record carries the customer, its
// client id and the win time; label attribution of a bulk delete uses the
// customer's labels.
func TestMappedRoomEndRecordCarriesCustomerAndWinTime(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	wonAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	run := pc.mapRoom("sbx-1", "g1", jobA, wonAt)
	pc.sync("a")
	h := pc.b.hotelByID("a")
	pc.b.mu.Lock()
	pc.b.addTombstone("g1", []string{"job=a"}, time.Now())
	attributed := pc.b.bulkDeleted(h.rooms["sbx-1"])
	pc.b.mu.Unlock()
	if !attributed {
		t.Fatal("a bulk delete by the customer's label is not attributed to the claimed room")
	}
	f := pc.hotels["a"]
	f.mu.Lock()
	delete(f.rooms, "sbx-1") // the room goes at the hotel
	f.mu.Unlock()
	pc.sync("a")
	pc.letGo("a")
	rec := pc.b.endedByUUID("g1", run)
	if rec == nil || rec.Guest != "g1" || rec.UUID != run || rec.CreatedAt == nil || !rec.CreatedAt.Equal(wonAt) {
		t.Fatalf("end record %+v, want g1's, client id %s, created at the win %s", rec, run, wonAt)
	}
}

// Row "noteListed and the creation time": syncs keep the customer's labels,
// guest and win time.
func TestSyncKeepsCustomerLabelsAndWinTime(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	wonAt := time.Now().Add(-time.Minute)
	run := pc.mapRoom("sbx-1", "g1", jobA, wonAt)
	for i := 0; i < 10; i++ {
		pc.sync("a")
	}
	h := pc.b.hotelByID("a")
	pc.b.mu.Lock()
	rm := h.rooms["sbx-1"]
	ok := rm != nil && rm.guest == "g1" && rm.uuid == run && rm.born.Equal(wonAt) && rm.mapping != nil && sameLabels(rm.viewLabels(), jobA)
	pc.b.mu.Unlock()
	if !ok {
		t.Fatalf("after ten syncs: %+v, want g1's room %s born at the win with labels %v", rm, run, jobA)
	}
	if _, doc := pc.as("key1", "GET", "/v1/sandboxes/a.sbx-1", false); !sameLabels(labelsOf(doc), jobA) {
		t.Fatalf("GET after ten syncs: %v, want labels %v", doc, jobA)
	}
}

// Row "receipt ownership history and attestation lookup": the claimed room
// stays the customer's for receipts after it leaves the room map.
func TestMappedRoomReceiptsStayTheCustomersAfterRelease(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	pc.mapRoom("sbx-1", "g1", jobA, time.Now())
	pc.sync("a")
	f := pc.hotels["a"]
	f.mu.Lock()
	delete(f.rooms, "sbx-1")
	f.mu.Unlock()
	pc.sync("a")
	pc.letGo("a")
	pc.b.mu.Lock()
	gone := pc.b.hotelByID("a").rooms["sbx-1"] == nil
	pc.b.mu.Unlock()
	if !gone || !pc.b.guestRoomIDs("g1", "a")["sbx-1"] {
		t.Fatalf("room released %v; g1's receipt rooms %v, want sbx-1 kept", gone, pc.b.guestRoomIDs("g1", "a"))
	}
}

// mappedRestart maps sbx-1 to g1 with its won record, meters it, and
// restarts the broker over the same state; broken: the journal is made
// incomplete first ("segment": a segment removed, nothing readable; "tail":
// the active segment's last line lost, so the won before it stays readable).
// It returns the run and the room's readings before.
func mappedRestart(t *testing.T, pc *poolChain, wonAt time.Time, broken string) (string, []usageReading) {
	t.Helper()
	run := pc.mapRoom("sbx-1", "g1", jobA, wonAt)
	pc.writeWon("g1", "sbx-1", run, jobA, wonAt)
	pc.sync("a")
	time.Sleep(1100 * time.Millisecond)
	pc.sync("a")
	before := pc.readingsOfRun(run)
	if err := pc.b.saveCompat(); err != nil { // client-state.json as the one-second save leaves it
		t.Fatal(err)
	}
	switch broken {
	case "segment":
		pc.breakJournal()
	case "tail":
		pc.writeRecord("abandoned", map[string]any{"attempt_id": newUUID(), "why": "test"})
		pc.b.pool.close()
		segs, _ := filepath.Glob(filepath.Join(pc.stateDir, claimJournalDirName, "gen-*", "*.jsonl"))
		if len(segs) != 1 {
			t.Fatalf("%d journal segments, want 1", len(segs))
		}
		raw, err := os.ReadFile(segs[0])
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.SplitAfter(strings.TrimSuffix(string(raw), "\n"), "\n")
		if err := os.WriteFile(segs[0], []byte(strings.Join(lines[:len(lines)-1], "")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pc.start()
	return run, before
}

// Row "sync adoption after a restart" (work order): after a restart the
// journal's mapping comes back before the first sync adopts the room: the
// customer's guest, client id, run, labels and win time; the run goes on.
func TestMappedRunContinuesAcrossRestart(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	wonAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	run, before := mappedRestart(t, pc, wonAt, "")
	if len(before) == 0 {
		t.Fatalf("no reading of the customer's run %s before the restart", run)
	}
	pc.up("a")
	pc.sync("a")
	h := pc.b.hotelByID("a")
	pc.b.mu.Lock()
	rm := h.rooms["sbx-1"]
	ok := rm != nil && rm.guest == "g1" && rm.uuid == run && rm.runID() == run && rm.born.Equal(wonAt) && sameLabels(rm.viewLabels(), jobA)
	pc.b.mu.Unlock()
	if !ok {
		t.Fatalf("after the restart: %+v, want g1's room %s, born %s, labels %v", rm, run, wonAt, jobA)
	}
	if st, doc := pc.as("key1", "GET", "/v1/sandboxes/"+run, true); st != 200 || !sameLabels(labelsOf(doc), jobA) {
		t.Fatalf("compat GET after the restart: %d %v", st, doc)
	}
	time.Sleep(1100 * time.Millisecond)
	pc.sync("a")
	pc.b.usageMeter.checkpoint(time.Now()) // the reading a clean stop writes: seconds since the last one
	after := pc.readingsOfRun(run)
	last, first := after[len(after)-1], before[len(before)-1]
	if len(after) <= len(before) || endedCount(after) != 0 || last.Guest != "g1" || last.Billable != nil ||
		last.StartedAt != before[0].StartedAt || last.Seconds <= first.Seconds {
		t.Fatalf("readings of %s after the restart: %+v, want the same run going on (g1's, billable, same start, more seconds than %d, none ended)", run, after, first.Seconds)
	}
	for i := 1; i < len(after); i++ {
		if after[i].Seconds < after[i-1].Seconds {
			t.Fatalf("run seconds went back: %+v", after)
		}
	}
}

// Work order: a mapped room is never the pool's after a restart: no receipts
// read, not in the pool's counts or bound, not quarantined, no alarm.
func TestMappedRoomNeverAdoptedAsPool(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	mappedRestart(t, pc, time.Now().Add(-time.Minute), "")
	f := pc.hotels["a"]
	reads := len(f.callsOf("GET", "/v1/sandboxes/sbx-1/receipts"))
	pc.up("a")
	for i := 0; i < 4; i++ {
		pc.sync("a")
		pc.step("a")
	}
	pc.b.mu.Lock()
	ph := pc.b.pool.hotel("a")
	pr, alarm := ph.rooms["sbx-1"], ph.alarm
	pc.b.mu.Unlock()
	if n := len(f.callsOf("GET", "/v1/sandboxes/sbx-1/receipts")) - reads; n != 0 || pr != nil || alarm != "" {
		t.Fatalf("after the restart: %d receipts reads of the mapped room, pool record %+v, alarm %q; want none", n, pr, alarm)
	}
	if c := pc.counts("a"); c.quarantined != 0 || c.unverified != 0 {
		t.Fatalf("pool counts %+v, want the mapped room in none", c)
	}
}

// Decision 1: on an incomplete journal a claimed room is not the customer's
// any more: not found on GET, exec and list; its run ended by the meter as
// an absent room; nothing of its later time charged.
func TestIncompleteJournalLeavesClaimedRoomUnreachableAndEnded(t *testing.T) {
	for _, broken := range []string{"segment", "tail"} {
		t.Run(broken, func(t *testing.T) { incompleteJournalCase(t, broken) })
	}
}

// incompleteJournalCase is one way of losing part of the journal; in "tail"
// the won itself is still readable and must still not map.
func incompleteJournalCase(t *testing.T, broken string) {
	pc, _ := newMappedChain(t, 1)
	run, before := mappedRestart(t, pc, time.Now().Add(-time.Minute), broken)
	if pc.b.pool.journalState != "incomplete" {
		t.Fatalf("journal %s, want incomplete", pc.b.pool.journalState)
	}
	if len(before) == 0 {
		t.Fatalf("no reading of the customer's run %s before the restart", run)
	}
	pc.up("a")
	for i := 0; i < 3; i++ {
		pc.sync("a")
		pc.step("a")
	}
	for _, c := range []struct {
		method, path string
		compat       bool
	}{{"GET", "/v1/sandboxes/a.sbx-1", false}, {"POST", "/v1/sandboxes/a.sbx-1/exec", false}, {"GET", "/v1/sandboxes/" + run, true}} {
		if st, doc := pc.as("key1", c.method, c.path, c.compat); st != 404 && !(c.compat && st == 200 && doc["state"] == "deleted") {
			t.Fatalf("%s %s (compat %v) on an incomplete journal: %d %v, want not found", c.method, c.path, c.compat, st, doc)
		}
	}
	if _, doc := pc.as("key1", "GET", "/v1/sandboxes", false); listIDs(doc)["a.sbx-1"] != nil {
		t.Fatalf("g1 lists the set-aside room: %v", doc)
	}
	rs := pc.readingsOfRun(run)
	last := before[len(before)-1]
	if endedCount(rs) != 1 || rs[len(rs)-1].State != "ended" || rs[len(rs)-1].Seconds > last.Seconds {
		t.Fatalf("customer's run after the restart: %+v, want ended once with no seconds past %d", rs, last.Seconds)
	}
	for _, r := range pc.readingsOfRun("a.sbx-1") {
		if r.At > last.At && (r.Guest != poolGuestID || !notBillable(r)) {
			t.Fatalf("a reading of the room after the restart is not the pool's, not billable: %+v", r)
		}
	}
	if n := len(pc.hotels["a"].roomDeletes()); n != 0 {
		t.Fatalf("%d deletes of the set-aside room, want none", n)
	}
}

// Rule 1 of the late open tells a claim run from a physical run by the shape
// of its id. This pins both shapes: an attempt id as the claim path makes it
// (newUUID) and a broker room id taken from a real sync's room map. If either
// shape changes, this test fails first.
func TestUsageClaimRunShapes(t *testing.T) {
	for i := 0; i < 100; i++ {
		if id := newUUID(); !usageClaimRun(id) {
			t.Fatalf("attempt id %q is not a claim run", id)
		}
	}
	pc, _ := newMappedChain(t, 1)
	pc.b.mu.Lock()
	var ids []string
	for _, rm := range pc.b.hotelByID("a").rooms {
		ids = append(ids, rm.id, rm.runID())
	}
	pc.b.mu.Unlock()
	if len(ids) == 0 {
		t.Fatal("no room in the room map")
	}
	for _, id := range ids {
		if usageClaimRun(id) {
			t.Fatalf("broker room id %q reads as a claim run", id)
		}
	}
	if usageClaimRun("") {
		t.Fatal("an empty id reads as a claim run")
	}
}

// writeRecord appends a record of kind with body to the running broker's
// claim journal.
func (pc *poolChain) writeRecord(kind string, body map[string]any) {
	pc.t.Helper()
	raw, _ := json.Marshal(body)
	if err := <-pc.b.pool.journal.append(claimRecord{Kind: kind, Body: raw}); err != nil {
		pc.t.Fatal(err)
	}
}

// The replay keeps a won's mapping only while no later cancel or removed
// names its run: those rooms stay the pool's after a restart.
func TestReplayDropsCancelledAndRemovedRuns(t *testing.T) {
	pc, _ := newMappedChain(t, 3)
	wonAt := time.Now().Add(-time.Minute)
	runs := map[string]string{}
	for _, hid := range []string{"sbx-1", "sbx-2", "sbx-3"} {
		runs[hid] = pc.mapRoom(hid, "g1", jobA, wonAt)
		pc.writeWon("g1", hid, runs[hid], jobA, wonAt)
	}
	pc.writeRecord("cancel", map[string]any{"run_id": runs["sbx-1"]})
	pc.writeRecord("removed", map[string]any{"run_id": runs["sbx-2"]})
	pc.sync("a")
	mustFlush(t, pc.b.usageMeter) // the runs' first readings on disk, as PR 6 requires before a claim's answer
	pc.start()
	pc.up("a")
	pc.sync("a")
	h := pc.b.hotelByID("a")
	pc.b.mu.Lock()
	got := map[string]string{}
	for _, hid := range []string{"sbx-1", "sbx-2", "sbx-3"} {
		if rm := h.rooms[hid]; rm != nil {
			got[hid] = rm.guest
		}
	}
	pc.b.mu.Unlock()
	if got["sbx-1"] != poolGuestID || got["sbx-2"] != poolGuestID || got["sbx-3"] != "g1" {
		t.Fatalf("guests after the restart %v; want sbx-1 (cancelled) and sbx-2 (removed) the pool's, sbx-3 g1's", got)
	}
}

// A run the usage meter has already ended is never mapped back at a restart:
// the meter would write nothing more for it, so the room stays set aside. The
// customer's GET answers 410 sandbox_gone from the end record of its run
// (endSetAsideClaimLocked).
func TestEndedRunIsNotMappedAtRestart(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	wonAt := time.Now().Add(-time.Minute)
	run := pc.mapRoom("sbx-1", "g1", jobA, wonAt)
	pc.writeWon("g1", "sbx-1", run, jobA, wonAt)
	pc.sync("a")
	pc.b.usageMeter.end(run, time.Now(), false) // as a delete answered 204 while the hotel kept the room
	before := pc.readingsOfRun(run)
	pc.start()
	pc.up("a")
	for i := 0; i < 3; i++ {
		pc.sync("a")
	}
	pc.b.mu.Lock()
	rm := pc.b.hotelByID("a").rooms["sbx-1"]
	guest := ""
	if rm != nil {
		guest = rm.guest
	}
	pc.b.mu.Unlock()
	if guest != poolGuestID {
		t.Fatalf("room of an ended run after the restart: guest %q, want the pool's (set aside)", guest)
	}
	if st, doc := pc.as("key1", "GET", "/v1/sandboxes/a.sbx-1", false); st != 410 || errCode(doc) != "sandbox_gone" {
		t.Fatalf("g1 GET of the set-aside room: %d %v, want 410 sandbox_gone", st, doc)
	}
	if after := pc.readingsOfRun(run); len(after) != len(before) || endedCount(after) != 1 {
		t.Fatalf("readings of the ended run: before %d, after %d (%+v); want no new reading, ended once", len(before), len(after), after)
	}
}

// setAsideAfterDelete is review finding (d) on #667: g1's claimed room, won
// an hour ago, has its run ended by the meter (a delete answered just before
// the restart while the hotel still lists the room); the state is saved and
// the broker restarts, and the room is set aside. It returns the run and the
// meter's end of it as the replay reads it (whole seconds).
func setAsideAfterDelete(t *testing.T, pc *poolChain) (string, time.Time) {
	t.Helper()
	wonAt := time.Now().Add(-time.Hour)
	run := pc.mapRoom("sbx-1", "g1", jobA, wonAt)
	pc.writeWon("g1", "sbx-1", run, jobA, wonAt)
	pc.sync("a")
	end := time.Now()
	pc.b.usageMeter.end(run, end, false)
	if rs := pc.readingsOfRun(run); endedCount(rs) != 1 {
		t.Fatalf("readings of the customer's run before the restart: %+v, want ended once", rs)
	}
	if err := pc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	pc.start()
	pc.up("a")
	for i := 0; i < 3; i++ {
		pc.sync("a")
	}
	pc.b.mu.Lock()
	rm := pc.b.hotelByID("a").rooms["sbx-1"]
	setAside := rm != nil && rm.guest == poolGuestID && rm.mapping == nil && rm.uuid != run
	pc.b.mu.Unlock()
	if !setAside {
		t.Fatalf("room after the restart: %+v, want the pool's, set aside, with a client id of its own", rm)
	}
	return run, time.Unix(end.Unix(), 0)
}

// Review finding (d) on #667: the customer of a room set aside at a restart
// still sees its run's hours in its usage view, from the win to the meter's
// end of the run: about 1.00 sandbox hour for a run won an hour before.
func TestSetAsideEndedRunKeepsItsUsageHours(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	setAsideAfterDelete(t, pc)
	_, doc := pc.as("key1", "GET", "/v1/usage?group_by=label.job", false)
	hotels, _ := doc["hotels"].(map[string]any)
	part, _ := hotels["a"].(map[string]any)
	groups, _ := part["groups"].(map[string]any)
	g, _ := groups["a"].(map[string]any)
	hours, _ := g["sandbox_hours"].(float64)
	vcpu, _ := g["vcpu_hours"].(float64)
	gib, _ := g["gib_hours"].(float64)
	if len(groups) != 1 || hours < 1.0-0.02 || hours > 1.0+0.02 || vcpu < 1.0-0.02 || vcpu > 1.0+0.02 || gib < 4.0-0.08 || gib > 4.0+0.08 {
		t.Fatalf("g1 usage after the restart: group a %v sandbox hours, %v vCPU hours, %v GiB hours (groups %v); want 1.00, 1.00 and 4.00 in group a only", hours, vcpu, gib, groups)
	}
}

// goneFields flattens a 410 answer into "object.key" -> value, failing on a
// value that is neither a string nor an object.
func goneFields(t *testing.T, doc map[string]any) map[string]string {
	t.Helper()
	out := map[string]string{}
	for k, v := range doc {
		obj, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("410 answer field %s is %T, want an object: %v", k, v, doc)
		}
		for kk, vv := range obj {
			s, ok := vv.(string)
			if !ok {
				t.Fatalf("410 answer field %s.%s is %T, want a string: %v", k, kk, vv, doc)
			}
			out[k+"."+kk] = s
		}
	}
	return out
}

// The 410 of a room set aside at a restart holds only the customer's own end
// record: the keys and values a delete of a claimed room answers, apart from
// the times and the reason, and nothing of the pool (its guest, its labels,
// the room's own client id or pool run). For a claimed room the customer's
// native id is the broker room id <hotel>.<hotel room id> (rm.id stays the
// physical id, claims_state.go), so both answers name it as the sandbox the
// customer asked for, and nowhere else.
func TestSetAsideGoneAnswerIsTheCustomersOwn(t *testing.T) {
	// A claimed room deleted by its customer and let go by the sync loop.
	pd, _ := newMappedChain(t, 1)
	pd.mapRoom("sbx-1", "g1", jobA, time.Now().Add(-time.Hour))
	pd.sync("a")
	if st, doc := pd.as("key1", "DELETE", "/v1/sandboxes/a.sbx-1", false); st != 204 {
		t.Fatalf("delete of the claimed room: %d %v", st, doc)
	}
	pd.sync("a")
	pd.letGo("a")
	st, deleted := pd.as("key1", "GET", "/v1/sandboxes/a.sbx-1", false)
	if st != 410 {
		t.Fatalf("GET of the deleted claimed room: %d %v, want 410", st, deleted)
	}

	pc, _ := newMappedChain(t, 1)
	run, end := setAsideAfterDelete(t, pc)
	st, aside := pc.as("key1", "GET", "/v1/sandboxes/a.sbx-1", false)
	if st != 410 {
		t.Fatalf("GET of the set-aside room: %d %v, want 410", st, aside)
	}

	keys := []string{"error.code", "error.message", "sandbox.gone_at", "sandbox.hotel", "sandbox.id", "sandbox.reason", "sandbox.state"}
	df, af := goneFields(t, deleted), goneFields(t, aside)
	for name, f := range map[string]map[string]string{"delete": df, "set aside": af} {
		if len(f) != len(keys) {
			t.Fatalf("%s 410 fields %v, want exactly %v", name, f, keys)
		}
		for _, k := range keys {
			if _, ok := f[k]; !ok {
				t.Fatalf("%s 410 fields %v, want exactly %v", name, f, keys)
			}
		}
	}
	for _, k := range []string{"error.code", "sandbox.hotel", "sandbox.id", "sandbox.state"} {
		if df[k] != af[k] {
			t.Fatalf("410 field %s: delete %q, set aside %q; want the same", k, df[k], af[k])
		}
	}
	want := map[string]string{"error.code": "sandbox_gone", "sandbox.hotel": "a", "sandbox.id": "a.sbx-1", "sandbox.state": "gone",
		"sandbox.reason": endUnknown, "error.message": "sandbox a.sbx-1 is gone: " + endUnknown, "sandbox.gone_at": end.UTC().Format(time.RFC3339Nano)}
	for k, v := range want {
		if af[k] != v {
			t.Fatalf("set-aside 410 field %s = %q, want %q (answer %v)", k, af[k], v, aside)
		}
	}
	if df["sandbox.reason"] != endDeleted || df["error.message"] != "sandbox a.sbx-1 is gone: "+endDeleted {
		t.Fatalf("delete 410 reason %q, message %q; want %s", df["sandbox.reason"], df["error.message"], endDeleted)
	}

	pc.b.mu.Lock()
	rm := pc.b.hotelByID("a").rooms["sbx-1"]
	forbidden := []string{poolGuestID, rm.uuid}
	if rm.periodRun != "" {
		forbidden = append(forbidden, rm.periodRun)
	}
	for k, v := range rm.labels {
		forbidden = append(forbidden, k)
		if len(v) > 1 {
			forbidden = append(forbidden, v)
		}
	}
	pc.b.mu.Unlock()
	raw, _ := json.Marshal(aside)
	for _, s := range forbidden {
		if strings.Contains(string(raw), s) {
			t.Fatalf("set-aside 410 %s holds %q, which is the pool's", raw, s)
		}
	}
	if n := strings.Count(string(raw), "a.sbx-1"); n != 2 {
		t.Fatalf("set-aside 410 %s names a.sbx-1 %d times, want 2 (sandbox.id and the message)", raw, n)
	}
	// The record behind it is the customer's run: its client id, the win, its
	// labels and size.
	rec := pc.b.endedByUUID("g1", run)
	if rec == nil || rec.ID != "a.sbx-1" || rec.Guest != "g1" || rec.Claim == nil || !sameLabels(rec.Claim.Labels, jobA) || rec.Claim.VCPU != 1 || rec.Claim.MemoryGiB != 4 {
		t.Fatalf("g1's end record of run %s: %+v, want a.sbx-1 with the claim's labels %v and size", run, rec, jobA)
	}
}

// A claimed room leaves the pool's records at its win: the pool does not
// count it as a ready room, and no pool rule (over target, retirement) ever
// deletes it.
func TestMappedRoomLeavesThePool(t *testing.T) {
	pc, _ := newMappedChain(t, 3)
	pc.mapRoom("sbx-1", "g1", jobA, time.Now())
	if c := pc.counts("a"); c.ready != 2 {
		t.Fatalf("pool counts after a win %+v, want 2 ready (the claimed room is not the pool's)", c)
	}
	pc.target(0) // every ready room is over target now
	pc.steps("a", 3)
	f := pc.hotels["a"]
	if n := len(f.callsOf("DELETE", "/v1/sandboxes/sbx-1")); n != 0 {
		t.Fatalf("the pool deleted the claimed room %d times", n)
	}
	if n := len(f.roomDeletes()); n != 2 {
		t.Fatalf("%d pool deletes at target 0, want the 2 ready rooms", n)
	}
}

// No mapping, nothing changes: an unmapped room's run stays present in the
// hotel pass while the room is listed (the existing meter tests do not drive
// usageMeterHotel with a room that stays, so this pins today's rule).
func TestHotelPassKeepsAnUnmappedRoomsRunPresent(t *testing.T) {
	pc, mh := newMappedChain(t, 1)
	pc.hotels["a"].addCustomerRooms(1)
	for i := 0; i < 3; i++ {
		pc.sync("a")
	}
	// One list that misses both rooms (built before they landed): the room
	// map still holds them, so their runs are present.
	f := pc.hotels["a"]
	f.mu.Lock()
	mh.mu.Lock()
	for id := range f.rooms {
		mh.hidden[id] = true
	}
	mh.mu.Unlock()
	f.mu.Unlock()
	pc.sync("a")
	mh.mu.Lock()
	mh.hidden = map[string]bool{}
	mh.mu.Unlock()
	h := pc.b.hotelByID("a")
	pc.b.mu.Lock()
	var runs []string
	for _, rm := range h.rooms {
		runs = append(runs, rm.id)
	}
	pc.b.mu.Unlock()
	if len(runs) != 2 {
		t.Fatalf("%d rooms in the room map, want the pool room and the customer room", len(runs))
	}
	for _, run := range runs {
		pc.b.usageMeter.mu.Lock()
		open := pc.b.usageMeter.runs[run] != nil
		pc.b.usageMeter.mu.Unlock()
		if !open || endedCount(pc.readingsOfRun(run)) != 0 {
			t.Fatalf("run %s of a listed room: open %v, readings %+v; want open, never ended", run, open, pc.readingsOfRun(run))
		}
	}
}

// lateOpen maps sbx-1 to g1 with its won record, meters it for a while, and
// restarts with the journal not opening at first (decision 2, the late open).
// endRun: the meter ends the customer's run before the restart, as a delete
// answered 204 while the hotel kept the room. It returns the run and its
// readings before the restart.
func lateOpen(t *testing.T, pc *poolChain, endRun bool) (string, []usageReading) {
	t.Helper()
	wonAt := time.Now().Add(-time.Minute)
	run := pc.mapRoom("sbx-1", "g1", jobA, wonAt)
	pc.writeWon("g1", "sbx-1", run, jobA, wonAt)
	pc.sync("a")
	time.Sleep(1100 * time.Millisecond)
	pc.sync("a")
	pc.b.usageMeter.checkpoint(time.Now())
	if endRun {
		pc.b.usageMeter.end(run, time.Now(), false)
	}
	before := pc.readingsOfRun(run)
	if err := pc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	failJournalOpens(t, 1, errors.New("disk busy"))
	pc.start()
	if pc.b.pool.journalState != "unavailable" {
		t.Fatalf("journal %s at start, want unavailable", pc.b.pool.journalState)
	}
	pc.up("a")
	return run, before
}

// openLate is the retry's open succeeding.
func (pc *poolChain) openLate() {
	pc.t.Helper()
	j, _, err := poolOpenJournal(pc.stateDir)
	if !pc.b.noteJournalOpen(j, err) || pc.b.pool.journalState != "complete" {
		pc.t.Fatalf("late open: %v, journal %s", err, pc.b.pool.journalState)
	}
}

// Decision 2: the journal opens late. In the gap the claimed room is the
// pool's and the customer cannot reach it, but the meter ends no claim run by
// absence (a cold room's run still ends as today). The late open maps the
// room back in place and the customer's run goes on: one run, one first
// reading, cumulative, no ended reading, and its seconds are the time before
// the restart plus the time after the mapping, not a second more: the gap is
// not charged.
func TestLateJournalOpenResumesTheOpenRunOnce(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	f := pc.hotels["a"]
	f.addCustomerRooms(1)
	pc.sync("a")
	cold := ""
	f.mu.Lock()
	for id := range f.rooms {
		if strings.HasPrefix(id, "cust-") {
			cold = "a." + id
		}
	}
	f.mu.Unlock()
	run, before := lateOpen(t, pc, false)
	gapStart := time.Now()
	f.mu.Lock()
	delete(f.rooms, strings.TrimPrefix(cold, "a.")) // a cold room goes in the gap
	f.mu.Unlock()
	for i := 0; i < 3; i++ {
		pc.sync("a")
		time.Sleep(700 * time.Millisecond)
	}
	pc.letGo("a")
	if !pc.b.usageMeter.runOpen(run) || endedCount(pc.readingsOfRun(run)) != 0 {
		t.Fatalf("customer's run in the gap: open %v, readings %+v; want held open", pc.b.usageMeter.runOpen(run), pc.readingsOfRun(run))
	}
	if n := endedCount(pc.readingsOfRun(cold)); n != 1 {
		t.Fatalf("the cold room's run %s in the gap: %d ended readings, want 1 (it ends by absence as today)", cold, n)
	}
	if st, _ := pc.as("key1", "GET", "/v1/sandboxes/a.sbx-1", false); st != 404 {
		t.Fatalf("customer GET in the gap: %d, want 404 (the room is the pool's until the journal is read)", st)
	}
	gap := time.Since(gapStart)
	pc.openLate()
	h := pc.b.hotelByID("a")
	pc.b.mu.Lock()
	rm := h.rooms["sbx-1"]
	ok := rm != nil && rm.guest == "g1" && rm.runID() == run && pc.b.pool.hotel("a").rooms["sbx-1"] == nil
	pc.b.mu.Unlock()
	if !ok {
		t.Fatalf("after the late open: %+v, want g1's room %s, out of the pool's records", rm, run)
	}
	if st, doc := pc.as("key1", "GET", "/v1/sandboxes/a.sbx-1", false); st != 200 || !sameLabels(labelsOf(doc), jobA) {
		t.Fatalf("customer GET after the late open: %d %v", st, doc)
	}
	t1 := time.Now()
	pc.sync("a")
	t1e := time.Now()
	time.Sleep(1500 * time.Millisecond)
	t2 := time.Now()
	pc.sync("a")
	t2e := time.Now()
	pc.b.usageMeter.checkpoint(time.Now())
	after := pc.readingsOfRun(run)
	last, was := after[len(after)-1], before[len(before)-1]
	for i, r := range after {
		if r.StartedAt != after[0].StartedAt || r.Guest != "g1" || r.Billable != nil || r.State != "running" || (i > 0 && r.Seconds < after[i-1].Seconds) {
			t.Fatalf("customer's run is not one billable run going on: %+v", after)
		}
	}
	lo, hi := int64(t2.Sub(t1e)/time.Second), int64(t2e.Sub(t1)/time.Second)
	if got := last.Seconds - was.Seconds; got < lo || got > hi || float64(got) >= gap.Seconds() {
		t.Fatalf("charged seconds after the late open: %d more than before the restart, want %d to %d (the time after the mapping), never the %.1f s gap", got, lo, hi, gap.Seconds())
	}
}

// Decision 2, rule 2: a run the meter had already ended before the late open
// is not mapped back: the room stays set aside, the customer cannot reach it
// (410 sandbox_gone from the end record of its run), and nothing more is
// written under that run.
func TestLateJournalOpenLeavesAnEndedRunSetAside(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	run, before := lateOpen(t, pc, true)
	for i := 0; i < 2; i++ {
		pc.sync("a")
		pc.step("a")
	}
	pc.openLate()
	for i := 0; i < 2; i++ {
		pc.sync("a")
		pc.step("a")
	}
	pc.b.mu.Lock()
	rm := pc.b.hotelByID("a").rooms["sbx-1"]
	guest := ""
	if rm != nil {
		guest = rm.guest
	}
	pc.b.mu.Unlock()
	if guest != poolGuestID {
		t.Fatalf("room of an ended run after the late open: guest %q, want the pool's (set aside)", guest)
	}
	for _, c := range []struct {
		method, path string
		compat       bool
	}{{"GET", "/v1/sandboxes/a.sbx-1", false}, {"POST", "/v1/sandboxes/a.sbx-1/exec", false}, {"GET", "/v1/sandboxes/" + run, true}} {
		st, doc := pc.as("key1", c.method, c.path, c.compat)
		if !c.compat && (st != 410 || errCode(doc) != "sandbox_gone") {
			t.Fatalf("%s %s after the late open: %d %v, want 410 sandbox_gone", c.method, c.path, st, doc)
		}
		if c.compat && st != 404 && !(st == 200 && doc["state"] == "deleted") {
			t.Fatalf("%s %s (compat) after the late open: %d %v, want not found", c.method, c.path, st, doc)
		}
	}
	if _, doc := pc.as("key1", "GET", "/v1/sandboxes", false); listIDs(doc)["a.sbx-1"] != nil {
		t.Fatalf("g1 lists the set-aside room: %v", doc)
	}
	if after := pc.readingsOfRun(run); len(after) != len(before) {
		t.Fatalf("readings of the ended run: %d before, %d after the late open; want none new", len(before), len(after))
	}
	if n := len(pc.hotels["a"].roomDeletes()); n != 0 {
		t.Fatalf("%d deletes of the set-aside room, want none", n)
	}
}

// periodRuns is the readings of every pool period run of the room physical
// (<physical>:<unix ms>), by run id.
func (pc *poolChain) periodRuns(physical string) map[string][]usageReading {
	pc.t.Helper()
	mustFlush(pc.t, pc.b.usageMeter)
	out := map[string][]usageReading{}
	for _, r := range logReadings(pc.t, filepath.Join(pc.stateDir, usageDirName)) {
		if strings.HasPrefix(r.Run, physical+":") {
			out[r.Run] = append(out[r.Run], r)
		}
	}
	return out
}

// onePoolRun fails unless rs is one pool run: the pool guest, never billable,
// one first reading, and ended ended readings, the last one if any.
func onePoolRun(t *testing.T, what string, rs []usageReading, ended int) {
	t.Helper()
	if len(rs) == 0 {
		t.Fatalf("%s: no readings", what)
	}
	for i, r := range rs {
		if r.Guest != poolGuestID || r.Billable == nil || r.StartedAt != rs[0].StartedAt {
			t.Fatalf("%s: reading %d is not a pool run's (guest %q, billable %v): %+v", what, i, r.Guest, r.Billable, rs)
		}
		if r.State == "ended" && i != len(rs)-1 {
			t.Fatalf("%s: a reading follows the ended one: %+v", what, rs)
		}
	}
	if n := endedCount(rs); n != ended {
		t.Fatalf("%s: %d ended readings, want %d: %+v", what, n, ended, rs)
	}
}

// The API's importer accepts a run id of letters, digits and "._:-" only
// (polariscomputer polaris/services/cathedral_direct_meter.py, _RUN). A
// period run must fit it, must not be a claim run, and must not be the
// physical id.
func TestPoolPeriodRunShape(t *testing.T) {
	importerRun := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)
	at := time.UnixMilli(1795400000123)
	run := poolPeriodRun("a.sbx-1", at)
	if run != "a.sbx-1:1795400000123" {
		t.Fatalf("period run %q, want a.sbx-1:1795400000123", run)
	}
	if !importerRun.MatchString(run) {
		t.Fatalf("period run %q does not fit the importer's run id rule", run)
	}
	if usageClaimRun(run) {
		t.Fatalf("period run %q reads as a claim run; the journal hold would keep it", run)
	}
	if poolPeriodRun("a.sbx-1", at.Add(time.Millisecond)) == run {
		t.Fatal("two periods a millisecond apart share a run id")
	}
}

// Decision A, the gap: the journal opens late. Until then the claimed room is
// the pool's, and its physical run already has its ended reading from the
// win. The gap sits on its own pool run, once; the physical id gets nothing
// more; the late open maps the room back, the gap's run ends, and the
// customer's run goes on with no ended reading.
func TestLateOpenGapSitsOnItsOwnPoolRun(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	run, _ := lateOpen(t, pc, false)
	physBefore := pc.readingsOfRun("a.sbx-1")
	if endedCount(physBefore) != 1 {
		t.Fatalf("the room's physical run before the gap: %+v, want its one ended reading from the win", physBefore)
	}
	for i := 0; i < 3; i++ {
		pc.sync("a")
		time.Sleep(400 * time.Millisecond)
	}
	gap := pc.periodRuns("a.sbx-1")
	if len(gap) != 1 {
		t.Fatalf("pool period runs in the gap: %d (%v), want exactly one", len(gap), gap)
	}
	gapRun := ""
	for id, rs := range gap {
		gapRun = id
		onePoolRun(t, "the gap's run "+id, rs, 0)
	}
	if gapRun == "a.sbx-1" || gapRun == run || usageClaimRun(gapRun) {
		t.Fatalf("the gap's run id %q reuses the physical or the customer's id, or reads as a claim run", gapRun)
	}
	if after := pc.readingsOfRun("a.sbx-1"); len(after) != len(physBefore) {
		t.Fatalf("physical run a.sbx-1: %d readings before the gap, %d in it; an ended id takes nothing more", len(physBefore), len(after))
	}
	if !pc.b.usageMeter.runOpen(run) || endedCount(pc.readingsOfRun(run)) != 0 {
		t.Fatalf("the customer's run in the gap is not held open: %+v", pc.readingsOfRun(run))
	}
	pc.openLate()
	pc.b.mu.Lock()
	rm := pc.b.hotelByID("a").rooms["sbx-1"]
	mapped := rm != nil && rm.guest == "g1" && rm.runID() == run && rm.periodRun == ""
	pc.b.mu.Unlock()
	if !mapped {
		t.Fatalf("after the late open: %+v, want g1's room on run %s with no period run", rm, run)
	}
	pc.sync("a")
	pc.letGo("a")
	gap = pc.periodRuns("a.sbx-1")
	if len(gap) != 1 {
		t.Fatalf("pool period runs after the late open: %d, want still the one", len(gap))
	}
	onePoolRun(t, "the gap's run after the late open", gap[gapRun], 1)
	if pc.b.usageMeter.runOpen(gapRun) {
		t.Fatalf("the gap's run %s is still open after the room was mapped back", gapRun)
	}
	if !pc.b.usageMeter.runOpen(run) || endedCount(pc.readingsOfRun(run)) != 0 {
		t.Fatalf("the customer's run after the late open: %+v, want open, no ended reading", pc.readingsOfRun(run))
	}
}

// Decision A, set aside: the customer's run has its ended reading, so the
// late open maps nothing and the room stays the pool's. That time sits on a
// pool run too: the gap and the set-aside time after the open are one period
// on one run, and a restart begins a second period on a second run. No run
// id is used twice, the physical id and the customer's ended run get nothing.
func TestSetAsidePeriodsEachSitOnTheirOwnPoolRun(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	run, custBefore := lateOpen(t, pc, true)
	physBefore := pc.readingsOfRun("a.sbx-1")
	for i := 0; i < 2; i++ {
		pc.sync("a")
		time.Sleep(300 * time.Millisecond)
	}
	pc.openLate()
	for i := 0; i < 2; i++ {
		pc.sync("a")
		time.Sleep(300 * time.Millisecond)
	}
	first := pc.periodRuns("a.sbx-1")
	if len(first) != 1 {
		t.Fatalf("pool period runs before the restart: %d (%v), want one (the gap and the set-aside time are one period)", len(first), first)
	}
	firstRun := ""
	for id, rs := range first {
		firstRun = id
		onePoolRun(t, "the first period "+id, rs, 0)
	}
	pc.b.mu.Lock()
	rm := pc.b.hotelByID("a").rooms["sbx-1"]
	aside := rm != nil && rm.guest == poolGuestID && rm.mapping == nil && rm.runID() == firstRun
	pc.b.mu.Unlock()
	if !aside {
		t.Fatalf("after the late open: %+v, want the pool's room on its period run %s", rm, firstRun)
	}
	if err := pc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond) // a new period begins at a later millisecond
	pc.start()
	pc.up("a")
	for i := 0; i < 2; i++ {
		pc.sync("a")
		time.Sleep(300 * time.Millisecond)
	}
	pc.letGo("a")
	both := pc.periodRuns("a.sbx-1")
	if len(both) != 2 {
		t.Fatalf("pool period runs after the restart: %d (%v), want two", len(both), both)
	}
	for id, rs := range both {
		if id == firstRun {
			onePoolRun(t, "the first period after the restart", rs, 1)
		} else {
			onePoolRun(t, "the second period "+id, rs, 0)
		}
	}
	if after := pc.readingsOfRun("a.sbx-1"); len(after) != len(physBefore) {
		t.Fatalf("physical run a.sbx-1 took %d more readings after its ended one", len(after)-len(physBefore))
	}
	if after := pc.readingsOfRun(run); len(after) != len(custBefore) {
		t.Fatalf("the customer's ended run took %d more readings", len(after)-len(custBefore))
	}
	if n := len(pc.hotels["a"].roomDeletes()); n != 0 {
		t.Fatalf("%d deletes of the set-aside room, want none", n)
	}
}

// Decision A when the meter no longer remembers the physical run's ended
// reading (it forgets an ended id after usageEndedKeep): the journal still
// names the room, its customer's run is ended, so it is set aside, and that
// alone gives it a period run. Without it the physical id would start a
// second run under an id already ended.
func TestSetAsideRoomGetsAPeriodRunWhenThePhysicalEndIsForgotten(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	wonAt := time.Now().Add(-time.Minute)
	run := pc.mapRoom("sbx-1", "g1", jobA, wonAt)
	pc.writeWon("g1", "sbx-1", run, jobA, wonAt)
	pc.sync("a")
	time.Sleep(1100 * time.Millisecond)
	pc.sync("a")
	pc.b.usageMeter.checkpoint(time.Now())
	pc.b.usageMeter.end(run, time.Now(), false)
	physBefore := pc.readingsOfRun("a.sbx-1")
	if endedCount(physBefore) != 1 {
		t.Fatalf("the room's physical run after the win: %+v, want its one ended reading", physBefore)
	}
	if err := pc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	pc.start() // the journal is read at this start: no gap
	if pc.b.pool.journalState != "complete" {
		t.Fatalf("journal %s at start, want complete", pc.b.pool.journalState)
	}
	m := pc.b.usageMeter
	m.mu.Lock()
	if m.ended["a.sbx-1"] == nil {
		m.mu.Unlock()
		t.Fatal("the meter does not hold the physical run's ended reading after the replay; the test would prove nothing")
	}
	delete(m.ended, "a.sbx-1") // what pruneEndedLocked does after usageEndedKeep
	m.mu.Unlock()
	pc.up("a")
	for i := 0; i < 2; i++ {
		pc.sync("a")
		time.Sleep(300 * time.Millisecond)
	}
	periods := pc.periodRuns("a.sbx-1")
	if len(periods) != 1 {
		t.Fatalf("pool period runs of the set-aside room: %d (%v), want one", len(periods), periods)
	}
	for id, rs := range periods {
		onePoolRun(t, "the set-aside period "+id, rs, 0)
	}
	if after := pc.readingsOfRun("a.sbx-1"); len(after) != len(physBefore) {
		t.Fatalf("physical run a.sbx-1 took %d more readings: an ended id started again", len(after)-len(physBefore))
	}
	// Bugbot on #667: the state file still names the claim run as this room's
	// client id. A set-aside room is the pool's: it must not answer to the
	// customer's id, nor carry it into its end record.
	pc.b.mu.Lock()
	defer pc.b.mu.Unlock()
	rm := pc.b.byBID("a.sbx-1")
	if rm == nil {
		t.Fatal("the set-aside room is not in the room map")
	}
	if rm.uuid == run || pc.b.byUUID[run] != nil {
		t.Fatalf("the set-aside pool room answers to the claim run %s (room uuid %s)", run, rm.uuid)
	}
	if rm.uuid == "" || pc.b.byUUID[rm.uuid] != rm {
		t.Fatalf("the set-aside room has no client id of its own (uuid %q)", rm.uuid)
	}
}

// A pool room that was never claimed keeps its physical run: no period run.
func TestNeverClaimedPoolRoomKeepsItsPhysicalRun(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	pc.sync("a")
	if err := pc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	pc.start()
	pc.up("a")
	pc.sync("a")
	pc.b.mu.Lock()
	n, period := 0, 0
	for _, rm := range pc.b.hotelByID("a").rooms {
		if rm.guest == poolGuestID {
			n++
			if rm.periodRun != "" || rm.runID() != rm.id {
				period++
			}
		}
	}
	pc.b.mu.Unlock()
	if n == 0 || period != 0 {
		t.Fatalf("%d pool rooms after a restart, %d on a period run; want some rooms and none on a period run", n, period)
	}
}

// Codex on #667: a key given twice in the query takes its last value, as the
// hotel reads it (_parse_label_filters) and as the broker's own
// parseLabelFilters does for ordinary rooms. Matching each filter on its own
// wanted both values at once, so "?label=job=old&label=job=new" skipped a
// claimed room labelled job=new in lists, usage and bulk deletion.
func TestLabelsMatchTakesTheLastValueOfARepeatedKey(t *testing.T) {
	labels := map[string]string{"job": "new", "bare": ""}
	for _, c := range []struct {
		filters []string
		want    bool
	}{
		{nil, true},
		{[]string{"job=new"}, true},
		{[]string{"job=old"}, false},
		{[]string{"job=old", "job=new"}, true},
		{[]string{"job=new", "job=old"}, false},
		{[]string{"bare"}, true},
		{[]string{"bare=x", "bare"}, true},
		{[]string{"missing"}, false},
	} {
		if got := labelsMatch(labels, c.filters); got != c.want {
			t.Errorf("labelsMatch(%v) = %v, want %v", c.filters, got, c.want)
		}
	}
}

// Codex on #667: one sync list that misses a claimed room marks it deleting
// without confirming it gone (no deleteSent), and keeps it until a later list
// decides. A bulk delete by its customer label in that interval must still
// delete it at the hotel: the hotel's own bulk delete cannot reach it under
// the pool's labels, and skipping it answered 200 while the room ran and its
// run stayed open.
func TestBulkDeleteReachesAClaimedRoomOneListMissed(t *testing.T) {
	pc, mh := newMappedChain(t, 1)
	run := pc.mapRoom("sbx-1", "g1", jobA, time.Now())
	pc.sync("a")
	pc.b.mu.Lock()
	pc.b.byBID("a.sbx-1").since = time.Now().Add(-time.Minute) // past the sync's 5 s grace for a new room
	pc.b.mu.Unlock()
	mh.mu.Lock()
	mh.hidden["sbx-1"] = true
	mh.mu.Unlock()
	pc.sync("a")
	pc.b.mu.Lock()
	rm := pc.b.byBID("a.sbx-1")
	if rm == nil || rm.state != stDeleting || rm.deleteSent {
		pc.b.mu.Unlock()
		t.Fatalf("after one list that missed it: room %+v, want it kept as deleting and unconfirmed; the test would prove nothing", rm)
	}
	pc.b.mu.Unlock()
	if st, doc := pc.as("key1", "DELETE", "/v1/sandboxes?label="+url.QueryEscape("job=a"), false); st != 200 {
		t.Fatalf("bulk delete: %d %v", st, doc)
	}
	f := pc.hotels["a"]
	if n := len(f.callsOf("DELETE", "/v1/sandboxes/sbx-1")); n != 1 || f.roomCount() != 0 {
		t.Fatalf("deletes of the claimed room at the hotel: %d, hotel rooms %d; want it deleted once and gone", n, f.roomCount())
	}
	if rs := pc.readingsOfRun(run); endedCount(rs) != 1 {
		t.Fatalf("the customer's run: %+v, want ended once", rs)
	}
}
