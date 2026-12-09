package main

// Tests of the billing deadline of claimed rooms (AB#894 phase 2 PR 8;
// design 8.5; claims_deadline.go). The rig is the recovery rig
// (claim_recovery_test.go): rooms claimed through the real win path, so the
// won carries the initial grant and the claim answer's expires_at, over a
// hotel whose lifetime routes and room list a termHotel answers. Billing is
// read from the usage meter: sightings at chosen times, as lists answering
// then would make them, so a deadline minutes away is tested without waiting.

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// termHotel answers the lifetime routes of hotel a (POST and PATCH
// heartbeat and lifetime, PATCH on a room) as the hotel does
// (cathedral/sandbox_provider.py heartbeat): expires_at = its own now plus
// ttl_seconds, on a clock offset from the broker's. It can also answer the
// room list without expires_at, or hold one list.
type termHotel struct {
	mh            *mappedHotel
	mu            sync.Mutex
	offset        time.Duration        // the guest clock: ahead when positive
	plan          func(n int) termPlan // call n (from 1); nil: answer at once
	calls         []*termCall
	listNoExpires bool
	listHold      *listHold
}

// termPlan is how the hotel treats one lifetime call.
type termPlan struct {
	hold      chan struct{} // answer only once closed, or when the broker gives up
	late      bool          // apply only after hold, or after the broker gave up
	status    int           // not 0: refuse with it, nothing applied
	none      bool          // apply nothing, ever: with hold, a call the broker gives up on that never landed
	drop      bool          // apply, then close the connection: no answer is read
	lost      bool          // close the connection, nothing applied
	noExpires bool          // a success without expires_at
	offset    *time.Duration
}

// termCall is one lifetime call the hotel got. The fields after done are
// set under termHotel.mu: read them through snap.
type termCall struct {
	room     string
	body     []byte
	at       time.Time
	done     chan struct{} // closed when the hotel is done with the call
	applied  time.Time     // when the room's expiry was set; zero: never
	expires  time.Time     // what it was set to
	gaveUp   time.Time     // when the broker gave the call up; zero: it did not
	answered time.Time     // when the answer was written; zero: none
}

// listHold holds the next room list: its content is taken when it is asked
// for (asked closes), its answer goes when release is closed.
type listHold struct {
	asked, release chan struct{}
}

func (lh *termHotel) serve(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	if p == "/v1/sandboxes" && r.Method == "GET" && len(r.URL.Query()["label"]) == 0 {
		return lh.list(w)
	}
	id, tail, _ := strings.Cut(strings.TrimPrefix(p, "/v1/sandboxes/"), "/")
	life := strings.HasPrefix(p, "/v1/sandboxes/") && id != "" &&
		((tail == "heartbeat" || tail == "lifetime") && (r.Method == "POST" || r.Method == "PATCH") || tail == "" && r.Method == "PATCH")
	if !life {
		return false
	}
	body, _ := io.ReadAll(r.Body) // read first: the server sees a broker that gave up only after the body
	ttl := 14400.0
	var doc struct {
		TTL *float64 `json:"ttl_seconds"`
	}
	if json.Unmarshal(body, &doc) == nil && doc.TTL != nil {
		ttl = *doc.TTL
	}
	c := &termCall{room: id, body: body, at: time.Now(), done: make(chan struct{})}
	defer close(c.done)
	lh.mu.Lock()
	lh.calls = append(lh.calls, c)
	plan := termPlan{}
	if lh.plan != nil {
		plan = lh.plan(len(lh.calls))
	}
	offset := lh.offset
	lh.mu.Unlock()
	if plan.offset != nil {
		offset = *plan.offset
	}
	apply := func() {
		if plan.none {
			return
		}
		f := lh.mh.f
		f.mu.Lock()
		e := time.Now().Add(offset + time.Duration(ttl*float64(time.Second)))
		if rm := f.rooms[id]; rm != nil {
			rm.expires = e
		}
		f.mu.Unlock()
		lh.mu.Lock()
		c.applied, c.expires = time.Now(), e
		lh.mu.Unlock()
	}
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if plan.status != 0 {
		reply(plan.status, map[string]any{"error": map[string]any{"code": "internal", "message": "refused"}})
		return true
	}
	if ttl < 1 || ttl > 48*3600 { // as the hotel checks it, before it applies anything (sandbox_provider.py heartbeat)
		reply(400, map[string]any{"error": map[string]any{"code": "invalid_ttl", "message": "ttl_seconds must be between 1 and 172800"}})
		return true
	}
	if plan.lost || plan.drop {
		if plan.drop {
			apply()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
		return true
	}
	if !plan.late {
		apply()
	}
	gaveUp := false
	switch {
	case plan.hold != nil:
		select {
		case <-plan.hold:
		case <-r.Context().Done():
			gaveUp = true
		}
	case plan.late:
		<-r.Context().Done()
		gaveUp = true
	}
	if gaveUp {
		lh.mu.Lock()
		c.gaveUp = time.Now()
		lh.mu.Unlock()
	}
	if plan.late {
		apply()
	}
	if gaveUp {
		return true
	}
	lh.mu.Lock()
	e := c.expires
	c.answered = time.Now()
	lh.mu.Unlock()
	out := map[string]any{"id": id, "state": "running", "ttl_seconds": int(ttl)}
	if !plan.noExpires {
		out["expires_at"] = e.UTC().Format(time.RFC3339Nano)
	}
	reply(200, out)
	return true
}

// list answers the room list itself only when it must leave out expires_at
// or hold the answer; otherwise the fake hotel's own list answers.
func (lh *termHotel) list(w http.ResponseWriter) bool {
	lh.mu.Lock()
	noExp, hold := lh.listNoExpires, lh.listHold
	lh.listHold = nil
	lh.mu.Unlock()
	if !noExp && hold == nil {
		return false
	}
	f := lh.mh.f
	f.mu.Lock()
	list := []map[string]any{}
	for id, rm := range f.rooms {
		s := map[string]any{"id": id, "state": "running", "labels": rm.labels,
			"resources": map[string]any{"vcpu": 1, "memory_gib": 4, "disk_gib": 10}}
		if !noExp {
			s["expires_at"] = rm.expires.UTC().Format(time.RFC3339)
		}
		list = append(list, s)
	}
	f.mu.Unlock()
	if hold != nil {
		close(hold.asked)
		<-hold.release
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"sandboxes": list})
	return true
}

func (lh *termHotel) set(fn func(lh *termHotel)) {
	lh.mu.Lock()
	defer lh.mu.Unlock()
	fn(lh)
}

// call is lifetime call n (from 1), once the hotel got it; nil when it did
// not come within d.
func (lh *termHotel) call(n int, d time.Duration) *termCall {
	deadline := time.Now().Add(d)
	for {
		lh.mu.Lock()
		if len(lh.calls) >= n {
			c := lh.calls[n-1]
			lh.mu.Unlock()
			return c
		}
		lh.mu.Unlock()
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// snap is a copy of lifetime call n (from 1); the zero call when the hotel
// has not got it.
func (lh *termHotel) snap(n int) termCall {
	lh.mu.Lock()
	defer lh.mu.Unlock()
	if len(lh.calls) < n {
		return termCall{}
	}
	return *lh.calls[n-1]
}

// deadlineRig is a recovery rig over a termHotel, its claim journal over a
// revokeDisk, and one claimed room.
type deadlineRig struct {
	*recoveryRig
	d      *revokeDisk
	lh     *termHotel
	hid    string    // the claimed room's hotel room id
	run    string    // its customer run, the compat id
	alarms []alarmAt // usageDeadlineAlarm calls
	amu    sync.Mutex
}

type alarmAt struct {
	run string
	d   time.Time
}

// newDeadlineRig builds the rig. Bounds and hooks a test changes are set
// before it.
func newDeadlineRig(t *testing.T) *deadlineRig {
	t.Helper()
	dr := &deadlineRig{}
	setHook(t, &usageDeadlineAlarm, func(run string, d time.Time) {
		dr.amu.Lock()
		dr.alarms = append(dr.alarms, alarmAt{run, d})
		dr.amu.Unlock()
	})
	dr.d = withRevokeDisk(t)
	dr.recoveryRig = newRecoveryRig(t, 2)
	dr.lh = &termHotel{mh: dr.mh}
	dr.mh.setIntercept(dr.lh.serve)
	return dr
}

// claim claims a ready room for g1 through the win path. The hotel's
// lifetime result for the claim sets the room's expiry to expires; the claim
// answer carries it unless omit. It returns the claim's lifetime (600 s,
// claimCreateBody).
func (dr *deadlineRig) claim(expires time.Time, omit bool) {
	dr.t.Helper()
	dr.mu.Lock()
	dr.decide = func(n int, req map[string]any) claimResult {
		hid := dr.takeReady()
		w := dr.win(req, hid)
		f := dr.pc.hotels["a"]
		f.mu.Lock()
		f.rooms[hid].expires = expires
		f.mu.Unlock()
		if omit {
			delete(w.doc, "expires_at")
		} else {
			w.doc["expires_at"] = expires.UTC().Format(time.RFC3339)
		}
		return claimResult{win: w}
	}
	dr.mu.Unlock()
	_, run := dr.claimed("idem-" + newUUID())
	b := dr.pc.b
	b.mu.Lock()
	rm := b.byUUID[run]
	b.mu.Unlock()
	if rm == nil {
		dr.t.Fatalf("claimed run %s is not in the room map", run)
	}
	dr.run, dr.hid = run, rm.hid
}

// deadline is the meter's billing deadline of the claimed run.
func (dr *deadlineRig) deadline() time.Time {
	dr.t.Helper()
	d, has := dr.pc.b.usageMeter.deadlineOf(dr.run)
	if !has {
		dr.t.Fatalf("claimed run %s has no billing deadline", dr.run)
	}
	return d
}

// sight sights the claimed room's run at each of ats, as hotel lists that
// answered then would.
func (dr *deadlineRig) sight(ats ...time.Time) {
	b := dr.pc.b
	h := b.hotelByID("a")
	b.mu.Lock()
	s := usageSightingOf(h, h.rooms[dr.hid], nil)
	b.mu.Unlock()
	for _, at := range ats {
		b.usageMeter.seen(s, at)
	}
}

// observed is the claimed run's observed time so far.
func (dr *deadlineRig) observed() time.Duration {
	m := dr.pc.b.usageMeter
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.runs[dr.run]; r != nil {
		return r.observed
	}
	return -1
}

// billed sights the run at each of ats and returns how much its observed
// time grew from the first to the last.
func (dr *deadlineRig) billed(ats ...time.Time) time.Duration {
	dr.sight(ats[0])
	o := dr.observed()
	dr.sight(ats[1:]...)
	return dr.observed() - o
}

// grants is the deadlines of the granted records written so far.
func (dr *deadlineRig) grants() []time.Time {
	var out []time.Time
	for _, rec := range dr.d.records("granted") {
		ms, _ := rec["deadline"].(float64)
		out = append(out, time.UnixMilli(int64(ms)))
	}
	return out
}

func (dr *deadlineRig) lastGrant() time.Time {
	dr.t.Helper()
	g := dr.grants()
	if len(g) == 0 {
		dr.t.Fatal("no granted record was written")
	}
	return g[len(g)-1]
}

// extend sends a lifetime change of ttl seconds: compat through the compat
// lifetime route, else the native heartbeat.
func (dr *deadlineRig) extend(ttl int, compat bool) revReply {
	if compat {
		return revCall(dr.pc, "POST", "/v1/sandboxes/"+dr.run+"/lifetime", true, map[string]any{"lifetime_seconds": ttl})
	}
	return revCall(dr.pc, "POST", "/v1/sandboxes/a."+dr.hid+"/heartbeat", false, map[string]any{"ttl_seconds": ttl})
}

func (dr *deadlineRig) alarmsOf(run string) []time.Time {
	dr.amu.Lock()
	defer dr.amu.Unlock()
	var out []time.Time
	for _, a := range dr.alarms {
		if a.run == run {
			out = append(out, a.d)
		}
	}
	return out
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// expiry is the claim's confirmed expiry in these tests: whole seconds, as
// the hotel lists it, 600 s from now (the claim's lifetime).
func expiry() time.Time { return time.Now().Truncate(time.Second).Add(600 * time.Second) }

// Work order: past its deadline a claimed run's seconds stop growing and an
// alarm is logged; the room is not deleted and its run is not ended.
func TestClaimRunStopsAtItsDeadline(t *testing.T) {
	dr := newDeadlineRig(t)
	e1 := expiry()
	dr.claim(e1, false)
	d1 := e1.Add(claimDeadlineSlack)
	if got := dr.deadline(); !got.Equal(d1) {
		t.Fatalf("deadline %v, want the claim answer's expires_at plus 60 s, %v", got, d1)
	}
	got := dr.billed(d1.Add(-20*time.Second), d1.Add(-10*time.Second), d1.Add(10*time.Second), d1.Add(20*time.Second), d1.Add(50*time.Second))
	if got != 20*time.Second {
		t.Fatalf("billed %v from 20 s before the deadline to 50 s past it, want 20s", got)
	}
	if a := dr.alarmsOf(dr.run); len(a) != 1 || !a[0].Equal(d1) {
		t.Fatalf("alarms %v, want one at the deadline %v", a, d1)
	}
	if !roomHeld(dr.pc, dr.hid) || dr.deletes(dr.hid) != 0 || !dr.pc.b.usageMeter.runOpen(dr.run) {
		t.Fatalf("room held %v, hotel deletes %d, run open %v: the deadline must never end the room", roomHeld(dr.pc, dr.hid), dr.deletes(dr.hid), dr.pc.b.usageMeter.runOpen(dr.run))
	}
}

// Work order: a lifetime answer with expires_at moves the deadline at once,
// before any list; native and compat.
func TestExtensionAnswerMovesTheDeadlineAtOnce(t *testing.T) {
	for _, compat := range []bool{true, false} {
		t.Run(map[bool]string{true: "compat", false: "native"}[compat], func(t *testing.T) {
			dr := newDeadlineRig(t)
			dr.lh.set(func(lh *termHotel) { lh.offset = -2 * time.Second }) // its expiry falls before the grant
			e1 := expiry()
			dr.claim(e1, false)
			if r := dr.extend(3000, compat); r.status != 200 {
				t.Fatalf("extension: %d %s", r.status, r.body)
			}
			want := earlier(dr.lh.snap(1).expires, dr.lastGrant()).Add(claimDeadlineSlack)
			if got := dr.deadline(); !got.Equal(want) || !got.After(e1.Add(2000*time.Second)) {
				t.Fatalf("deadline right after the answer, no list: %v, want %v (the answer's expires_at plus 60 s)", got, want)
			}
		})
	}
}

// Work order: the hotel extends the room and the broker dies before it
// reads the answer; after the restart the list shows the new expires_at and
// billing goes on to it, inside the grant written before the call.
func TestSentExtensionBillsFromTheNextList(t *testing.T) {
	dr := newDeadlineRig(t)
	e1 := expiry()
	dr.claim(e1, false)
	d1 := e1.Add(claimDeadlineSlack)
	dr.lh.set(func(lh *termHotel) { lh.plan = func(int) termPlan { return termPlan{drop: true} } })
	if r := dr.extend(3000, false); r.status < 500 {
		t.Fatalf("extension whose answer is lost: %d %s, want a 5xx", r.status, r.body)
	}
	if got := dr.deadline(); !got.Equal(d1) {
		t.Fatalf("deadline %v after an answer never read, want it unchanged at %v", got, d1)
	}
	g := dr.lastGrant()
	dr.restart()
	dr.settle()
	listed := dr.pc.roomExpires(dr.hid)
	want := earlier(listed, g).Add(claimDeadlineSlack)
	if got := dr.deadline(); !got.Equal(want) || !got.After(d1.Add(2000*time.Second)) {
		t.Fatalf("deadline after the restart and a list: %v, want the listed expires_at %v, capped by the grant %v, plus 60 s", got, listed, g)
	}
	if got := dr.billed(d1.Add(-10*time.Second), d1.Add(10*time.Second), d1.Add(30*time.Second)); got != 40*time.Second {
		t.Fatalf("billed %v across the old deadline after the restart, want 40s", got)
	}
}

// Work order: granted written, then the broker dies before the call; a long
// command keeps the room listed past its old limit: billing stops at the old
// expiry plus 60 s. The grant alone never bills.
func TestUnsentExtensionNeverBills(t *testing.T) {
	dr := newDeadlineRig(t)
	e1 := expiry()
	dr.claim(e1, false)
	d1 := e1.Add(claimDeadlineSlack)
	dr.lh.set(func(lh *termHotel) { lh.plan = func(int) termPlan { return termPlan{lost: true} } })
	dr.extend(3000, true)
	if g := dr.lastGrant(); !g.After(e1.Add(2000 * time.Second)) {
		t.Fatalf("granted deadline %v, want the extension's, written before the call", g)
	}
	if listed := dr.pc.roomExpires(dr.hid); !listed.Equal(e1) {
		t.Fatalf("the hotel's expiry moved to %v; the call never reached it", listed)
	}
	dr.restart()
	dr.settle()
	if got := dr.deadline(); !got.Equal(d1) {
		t.Fatalf("deadline after the restart %v, want the old expiry plus 60 s, %v", got, d1)
	}
	if got := dr.billed(d1.Add(-10*time.Second), d1.Add(10*time.Second), d1.Add(30*time.Second), d1.Add(60*time.Second)); got != 10*time.Second {
		t.Fatalf("billed %v with the room listed past its old limit, want 10s: stop at the old expiry plus 60 s", got)
	}
}

// Work order (revision 6): a granted above the old expiry, then an answer
// and lists without the field: billing stops at the old expiry plus 60 s.
func TestMissingExpiresAtNeverBillsOnTheGrant(t *testing.T) {
	dr := newDeadlineRig(t)
	e1 := expiry()
	dr.claim(e1, false)
	d1 := e1.Add(claimDeadlineSlack)
	dr.lh.set(func(lh *termHotel) {
		lh.plan = func(int) termPlan { return termPlan{noExpires: true} }
		lh.listNoExpires = true
	})
	if r := dr.extend(3000, true); r.status != 200 {
		t.Fatalf("extension: %d %s", r.status, r.body)
	}
	for i := 0; i < 3; i++ {
		dr.pc.sync("a")
	}
	if g := dr.lastGrant(); !g.After(e1.Add(2000*time.Second)) || !dr.deadline().Equal(d1) {
		t.Fatalf("grant %v, deadline %v: want the grant above the old expiry and the deadline still %v", g, dr.deadline(), d1)
	}
	if got := dr.billed(d1.Add(-10*time.Second), d1.Add(10*time.Second), d1.Add(30*time.Second)); got != 10*time.Second {
		t.Fatalf("billed %v, want 10s: never on the grant alone", got)
	}
}

// Work order (revision 6): a list asked for before an extension's answer
// that finishes after it with the old expires_at cannot undo the extension.
// A list asked for after the answer still lowers it.
func TestOlderListCannotUndoAnExtension(t *testing.T) {
	dr := newDeadlineRig(t)
	e1 := expiry()
	dr.claim(e1, false)
	hold := &listHold{asked: make(chan struct{}), release: make(chan struct{})}
	dr.lh.set(func(lh *termHotel) { lh.listHold = hold })
	synced := make(chan struct{})
	go func() {
		defer close(synced)
		dr.pc.sync("a")
	}()
	<-hold.asked // the list holds the old expires_at
	if r := dr.extend(3000, true); r.status != 200 {
		close(hold.release)
		t.Fatalf("extension: %d %s", r.status, r.body)
	}
	extended := dr.deadline()
	close(hold.release)
	<-synced
	if got := dr.deadline(); !got.Equal(extended) || !extended.After(e1.Add(2000*time.Second)) {
		t.Fatalf("deadline %v after the older list, want the extended %v", got, extended)
	}
	lower := e1.Add(100 * time.Second)
	f := dr.pc.hotels["a"]
	f.mu.Lock()
	f.rooms[dr.hid].expires = lower
	f.mu.Unlock()
	dr.pc.sync("a")
	if got, want := dr.deadline(), lower.Add(claimDeadlineSlack); !got.Equal(want) {
		t.Fatalf("deadline %v after a list asked for after the answer, want it lowered to %v", got, want)
	}
}

// Work order (revision 6): the broker's call times out and the hotel applies
// it afterwards: the next list raises the confirmed expiry, never past the
// grant.
func TestTimedOutCallAppliedLater(t *testing.T) {
	setDur(t, &claimLifetimeTimeout, 300*time.Millisecond)
	dr := newDeadlineRig(t)
	e1 := expiry()
	dr.claim(e1, false)
	d1 := e1.Add(claimDeadlineSlack)
	ahead := 500 * time.Second // the late call lands past its grant
	dr.lh.set(func(lh *termHotel) { lh.plan = func(int) termPlan { return termPlan{late: true, offset: &ahead} } })
	if r := dr.extend(3000, true); r.status != 504 {
		t.Fatalf("extension that timed out: %d %s, want 504", r.status, r.body)
	}
	if got := dr.deadline(); !got.Equal(d1) {
		t.Fatalf("deadline %v right after the timeout, want it unchanged at %v", got, d1)
	}
	waitFor(t, "the late call applied at the hotel", func() bool { return !dr.lh.snap(1).applied.IsZero() })
	dr.pc.sync("a")
	g := dr.lastGrant()
	if listed := dr.pc.roomExpires(dr.hid); !listed.After(g) {
		t.Fatalf("the hotel lists %v, want past the grant %v for this test", listed, g)
	}
	if got, want := dr.deadline(), g.Add(claimDeadlineSlack); !got.Equal(want) {
		t.Fatalf("deadline %v after the list that shows the late call, want the grant plus 60 s, %v", got, want)
	}
}

// Work order (revision 6): billing stopped at the old deadline, then a later
// confirmation moves it: the seconds in between are not billed afterwards.
func TestNoRetroactiveBillingAfterAStop(t *testing.T) {
	dr := newDeadlineRig(t)
	e1 := expiry()
	dr.claim(e1, false)
	d1 := e1.Add(claimDeadlineSlack)
	dr.sight(d1.Add(-10 * time.Second))
	o := dr.observed()
	dr.sight(d1.Add(10 * time.Second))
	if got := dr.observed() - o; got != 10*time.Second {
		t.Fatalf("billed %v to 10 s past the deadline, want 10s", got)
	}
	if r := dr.extend(3000, true); r.status != 200 {
		t.Fatalf("extension: %d %s", r.status, r.body)
	}
	if !dr.deadline().After(d1.Add(100 * time.Second)) {
		t.Fatalf("deadline %v, want moved by the extension", dr.deadline())
	}
	dr.sight(d1.Add(20*time.Second), d1.Add(40*time.Second))
	if got := dr.observed() - o; got != 30*time.Second {
		t.Fatalf("billed %v in all, want 30s: 10 s to the deadline, then from the first sighting after the confirmation", got)
	}
}

// HOLD at f9599c1c: an extension confirmed after the deadline had passed,
// with no sighting in between, bills only up to the old deadline and then
// from the next sighting, the same as when a sighting stopped the run first
// (TestNoRetroactiveBillingAfterAStop). A renewal confirmed before the
// deadline passed bills the whole gap: the room was covered throughout.
func TestExtensionConfirmedAfterTheDeadlineBillsOnlyToIt(t *testing.T) {
	for _, tc := range []struct {
		name      string
		confirmAt time.Duration // after the old deadline d1
		want      time.Duration // billed for sightings at d1-10s, d1+10s, d1+30s
	}{
		{"confirmed 5 s after the deadline", 5 * time.Second, 10*time.Second + 20*time.Second},
		{"renewed 5 s before the deadline", -5 * time.Second, 40 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dr := newDeadlineRig(t)
			e1 := expiry()
			dr.claim(e1, false)
			d1 := e1.Add(claimDeadlineSlack)
			dr.sight(d1.Add(-10 * time.Second))
			o := dr.observed()
			usageClock = func() time.Time { return d1.Add(tc.confirmAt) }
			t.Cleanup(func() { usageClock = time.Now })
			if r := dr.extend(3000, true); r.status != 200 {
				t.Fatalf("extension: %d %s", r.status, r.body)
			}
			if !dr.deadline().After(d1.Add(100 * time.Second)) {
				t.Fatalf("deadline %v, want moved by the extension", dr.deadline())
			}
			dr.sight(d1.Add(10*time.Second), d1.Add(30*time.Second))
			if got := dr.observed() - o; got != tc.want {
				t.Fatalf("billed %v, want %v", got, tc.want)
			}
		})
	}
}

// Work order (revision 7): a claim answer without expires_at: nothing is
// billed until a list or a lifetime answer confirms an expiry, and the
// seconds before that are never billed.
func TestClaimAnswerWithoutExpiresAtBillsNothingUntilConfirmed(t *testing.T) {
	dr := newDeadlineRig(t)
	dr.lh.set(func(lh *termHotel) { lh.listNoExpires = true })
	e1 := expiry()
	dr.claim(e1, true)
	wons := dr.d.records("won")
	if len(wons) != 1 {
		t.Fatalf("%d won records, want 1", len(wons))
	}
	if run, _ := wons[0]["run"].(map[string]any); run["expires_at"] != nil || run["lifetime_seconds"] != float64(600) {
		t.Fatalf("won's run %v, want the initial grant (600 s) and no expires_at", run)
	}
	if d := dr.deadline(); !d.IsZero() {
		t.Fatalf("deadline %v, want none: no permission to bill", d)
	}
	now := time.Now()
	dr.sight(now.Add(10*time.Second), now.Add(20*time.Second))
	dr.pc.sync("a") // a list without the field confirms nothing
	if got := dr.observed(); got != 0 || !dr.deadline().IsZero() {
		t.Fatalf("observed %v, deadline %v before any confirmation, want 0 and none", got, dr.deadline())
	}
	dr.lh.set(func(lh *termHotel) { lh.listNoExpires = false })
	dr.pc.sync("a")
	if got, want := dr.deadline(), e1.Add(claimDeadlineSlack); !got.Equal(want) {
		t.Fatalf("deadline %v after a list with expires_at, want %v", got, want)
	}
	dr.sight(now.Add(30*time.Second), now.Add(50*time.Second))
	if got := dr.observed(); got != 20*time.Second {
		t.Fatalf("observed %v, want 20s: from the first sighting after the confirmation only", got)
	}
}

// grantNow is the claimed room's grant in force.
func (dr *deadlineRig) grantNow() time.Time {
	b := dr.pc.b
	b.mu.Lock()
	defer b.mu.Unlock()
	if rm := b.byUUID[dr.run]; rm != nil && rm.bill != nil {
		return rm.bill.grant
	}
	return time.Time{}
}

// HOLD at dac545a4: a lifetime call the hotel answers with no success
// leaves the deadline and the grant in force as they were, in memory and
// after a restart: the call's granted record is followed by one that puts
// the previous grant back. Shorter calls the hotel refuses with a status it
// chose, on a route it does not serve, or as ttl 0 (a sub-second compat
// lifetime), or fails with a 500; and a longer call it refuses.
func TestFailedLifetimeCallKeepsTheDeadline(t *testing.T) {
	cases := []struct {
		name   string
		status int // the hotel's planned answer; 0: its own
		call   func(dr *deadlineRig) revReply
	}{
		{"native 400", 400, func(dr *deadlineRig) revReply { return dr.extend(60, false) }},
		{"compat 400", 400, func(dr *deadlineRig) revReply { return dr.extend(60, true) }},
		{"native 500", 500, func(dr *deadlineRig) revReply { return dr.extend(60, false) }},
		{"unserved PUT heartbeat", 0, func(dr *deadlineRig) revReply {
			return revCall(dr.pc, "PUT", "/v1/sandboxes/a."+dr.hid+"/heartbeat", false, map[string]any{"ttl_seconds": 1})
		}},
		{"compat sub-second", 0, func(dr *deadlineRig) revReply {
			return revCall(dr.pc, "POST", "/v1/sandboxes/"+dr.run+"/lifetime", true, map[string]any{"lifetime_seconds": 0.5})
		}},
		{"longer 400", 400, func(dr *deadlineRig) revReply { return dr.extend(3000, false) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dr := newDeadlineRig(t)
			e1 := expiry()
			dr.claim(e1, false)
			d1 := e1.Add(claimDeadlineSlack)
			prev := dr.grantNow()
			if tc.status != 0 {
				dr.lh.set(func(lh *termHotel) { lh.plan = func(int) termPlan { return termPlan{status: tc.status} } })
			}
			if r := tc.call(dr); r.status < 400 {
				t.Fatalf("lifetime call: %d %s, want the hotel's failure", r.status, r.body)
			}
			if g := dr.grants(); len(g) != 2 || !g[1].Equal(time.UnixMilli(prev.UnixMilli())) {
				t.Fatalf("granted records %v, want the call's, then the previous grant %v put back", g, prev)
			}
			dr.pc.sync("a") // the hotel still lists the old limit
			if got := dr.deadline(); !got.Equal(d1) || !dr.grantNow().Equal(prev) {
				t.Fatalf("deadline %v, grant %v after the failure and a list, want both unchanged: %v, %v", got, dr.grantNow(), d1, prev)
			}
			dr.restart()
			dr.settle()
			if got := dr.deadline(); !got.Equal(d1) {
				t.Fatalf("deadline after the restart %v, want %v: the failed call's grant must not come back", got, d1)
			}
			now := time.Now()
			if got := dr.billed(now.Add(100*time.Second), now.Add(120*time.Second), now.Add(140*time.Second), now.Add(160*time.Second), now.Add(180*time.Second)); got != 80*time.Second {
				t.Fatalf("billed %v past the failed call's grant, inside the room's real limit, want 80s", got)
			}
		})
	}
}

// HOLD at dac545a4: a shorter lifetime call the broker gives up on has an
// unknown outcome. The longer grant in force stays: a call that never
// landed cuts no billing short, now or after a restart; one that landed is
// billed only to the expiry the next list shows, never past the hotel's.
func TestTimedOutLifetimeCallKeepsTheLongerGrant(t *testing.T) {
	for _, landed := range []bool{false, true} {
		t.Run(map[bool]string{false: "never landed", true: "landed"}[landed], func(t *testing.T) {
			setDur(t, &claimLifetimeTimeout, 300*time.Millisecond)
			dr := newDeadlineRig(t)
			e1 := expiry()
			dr.claim(e1, false)
			d1 := e1.Add(claimDeadlineSlack)
			prev := dr.grantNow()
			never := make(chan struct{}) // the hotel answers only once the broker gave up
			dr.lh.set(func(lh *termHotel) { lh.plan = func(int) termPlan { return termPlan{hold: never, none: !landed} } })
			if r := dr.extend(60, false); r.status != 504 {
				t.Fatalf("lifetime call that timed out: %d %s, want 504", r.status, r.body)
			}
			if got := dr.deadline(); !got.Equal(d1) || !dr.grantNow().Equal(prev) {
				t.Fatalf("deadline %v, grant %v right after the timeout, want both unchanged: %v, %v", got, dr.grantNow(), d1, prev)
			}
			if g := dr.lastGrant(); !g.Equal(time.UnixMilli(prev.UnixMilli())) {
				t.Fatalf("last granted record %v, want the previous grant %v put back", g, prev)
			}
			if !landed {
				dr.restart()
				dr.settle()
				if got := dr.deadline(); !got.Equal(d1) {
					t.Fatalf("deadline after the restart %v, want %v", got, d1)
				}
				now := time.Now()
				if got := dr.billed(now.Add(100*time.Second), now.Add(120*time.Second), now.Add(140*time.Second), now.Add(160*time.Second), now.Add(180*time.Second)); got != 80*time.Second {
					t.Fatalf("billed %v past the failed call's grant, inside the room's real limit, want 80s", got)
				}
				return
			}
			dr.pc.sync("a") // lists the shorter expiry the call set
			listed := dr.pc.roomExpires(dr.hid)
			want := listed.Add(claimDeadlineSlack)
			if got := dr.deadline(); !got.Equal(want) || !listed.Before(e1.Add(-400*time.Second)) {
				t.Fatalf("deadline %v after a list showing %v, want the hotel's expiry plus 60 s, %v", got, listed, want)
			}
			if got := dr.billed(want.Add(-10*time.Second), want.Add(10*time.Second), want.Add(30*time.Second)); got != 10*time.Second {
				t.Fatalf("billed %v, want 10s: never past the expiry the hotel lists", got)
			}
		})
	}
}

// HOLD at dac545a4: while a lifetime call is in flight its grant is
// provisional: the deadline in force stays, a list included. The hotel's
// success moves it at once: to the answer's expires_at, or with none to
// the call's grant, since the hotel confirmed the lifetime the call sent.
func TestLifetimeDeadlineMovesOnlyOnTheAnswer(t *testing.T) {
	for _, noExpires := range []bool{false, true} {
		t.Run(map[bool]string{false: "expires_at", true: "no expires_at"}[noExpires], func(t *testing.T) {
			dr := newDeadlineRig(t)
			e1 := expiry()
			dr.claim(e1, false)
			d1 := e1.Add(claimDeadlineSlack)
			prev := dr.grantNow()
			gate := make(chan struct{})
			dr.lh.set(func(lh *termHotel) {
				lh.plan = func(int) termPlan { return termPlan{hold: gate, late: true, noExpires: noExpires} }
			})
			done := make(chan revReply, 1)
			go func() { done <- dr.extend(60, false) }()
			if dr.lh.call(1, 5*time.Second) == nil {
				close(gate)
				t.Fatal("the lifetime call never reached the hotel")
			}
			dr.pc.sync("a") // not applied yet: the hotel lists the old limit
			if got := dr.deadline(); !got.Equal(d1) || !dr.grantNow().Equal(prev) {
				close(gate)
				<-done
				t.Fatalf("deadline %v, grant %v while the call is in flight, want both unchanged: %v, %v", got, dr.grantNow(), d1, prev)
			}
			close(gate)
			if r := <-done; r.status != 200 {
				t.Fatalf("lifetime call: %d %s", r.status, r.body)
			}
			g := dr.lastGrant()
			want := g.Add(claimDeadlineSlack)
			if !noExpires {
				want = earlier(dr.lh.snap(1).expires, g).Add(claimDeadlineSlack)
			}
			if got := dr.deadline(); !got.Equal(want) || !dr.grantNow().Equal(g) || !want.Before(e1) {
				t.Fatalf("deadline %v, grant %v right after the success, no list: want %v and the call's grant %v", got, dr.grantNow(), want, g)
			}
			// A longer call then cut off before it landed raises only the cap:
			// the deadline stays at what the hotel confirmed.
			dr.lh.set(func(lh *termHotel) { lh.plan = func(int) termPlan { return termPlan{lost: true} } })
			if r := dr.extend(3000, false); r.status != 502 {
				t.Fatalf("lifetime call cut off: %d %s, want 502", r.status, r.body)
			}
			if got := dr.deadline(); !got.Equal(want) || !dr.grantNow().After(want) {
				t.Fatalf("deadline %v, grant %v after a longer call that never landed, want the deadline still %v under a raised cap", got, dr.grantNow(), want)
			}
		})
	}
}

// Work order: lifetime changes of one room are serialized: a second waits
// until the first has its answer or its timeout.
func TestLifetimeChangesAreSerialized(t *testing.T) {
	setDur(t, &claimLifetimeTimeout, 400*time.Millisecond)
	dr := newDeadlineRig(t)
	dr.claim(expiry(), false)
	gate := make(chan struct{})
	dr.lh.set(func(lh *termHotel) {
		lh.plan = func(n int) termPlan {
			switch n {
			case 1:
				return termPlan{hold: gate}
			case 3:
				return termPlan{hold: make(chan struct{})} // never answered: the broker's timeout ends it
			}
			return termPlan{}
		}
	})
	var wg sync.WaitGroup
	start := func(ttl int, compat bool) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dr.extend(ttl, compat)
		}()
	}
	start(1000, true)
	first := dr.lh.call(1, 5*time.Second)
	if first == nil {
		t.Fatal("the first lifetime call never reached the hotel")
	}
	start(2000, false)
	if c := dr.lh.call(2, 300*time.Millisecond); c != nil {
		t.Fatal("a second lifetime call reached the hotel while the first had no answer")
	}
	close(gate)
	if dr.lh.call(2, 5*time.Second) == nil {
		t.Fatal("the second lifetime call never reached the hotel")
	}
	<-first.done
	if one, two := dr.lh.snap(1), dr.lh.snap(2); !two.at.After(one.answered) {
		t.Fatalf("second call at %v, the first answered at %v: want it after the answer", two.at, one.answered)
	}
	wg.Wait()
	start(3000, true)
	if dr.lh.call(3, 5*time.Second) == nil {
		t.Fatal("the third lifetime call never reached the hotel")
	}
	start(4000, false)
	if dr.lh.call(4, 5*time.Second) == nil {
		t.Fatal("the fourth lifetime call never reached the hotel")
	}
	wg.Wait()
	if three, four := dr.lh.snap(3), dr.lh.snap(4); four.at.Sub(three.at) < claimLifetimeTimeout-50*time.Millisecond {
		t.Fatalf("fourth call %v after the third, which the hotel never answered: want it only after the third's %v timeout", four.at.Sub(three.at), claimLifetimeTimeout)
	}
}

// Work order: overlapping lifetime changes cannot overbill. A shorter change
// the hotel applies only once released, then a longer one: were both in
// flight, the longer would land first and its answer, read last, would set a
// deadline past the room's real limit. Serialized, the deadline never
// passes what the hotel holds.
func TestOverlapCannotOverbill(t *testing.T) {
	dr := newDeadlineRig(t)
	dr.claim(expiry(), false)
	shortGate, longGate := make(chan struct{}), make(chan struct{})
	dr.lh.set(func(lh *termHotel) {
		lh.plan = func(n int) termPlan {
			if lh.calls[n-1].body != nil && strings.Contains(string(lh.calls[n-1].body), `"ttl_seconds":700`) {
				return termPlan{hold: shortGate, late: true}
			}
			return termPlan{hold: longGate}
		}
	})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); dr.extend(700, true) }()
	if dr.lh.call(1, 5*time.Second) == nil {
		t.Fatal("the shorter change never reached the hotel")
	}
	go func() { defer wg.Done(); dr.extend(3000, false) }()
	dr.lh.call(2, time.Second) // serialized: it does not come yet; were it not, it would land first
	close(shortGate)
	if dr.lh.call(2, 5*time.Second) == nil {
		t.Fatal("the longer change never reached the hotel")
	}
	close(longGate)
	wg.Wait()
	real := dr.pc.roomExpires(dr.hid)
	if got := dr.deadline(); got.After(real.Add(claimDeadlineSlack).Add(time.Second)) {
		t.Fatalf("deadline %v, past the hotel's real limit %v plus 60 s", got, real)
	}
}

// Work order: a guest clock ahead of the broker's is capped by the grant.
func TestGuestClockAheadCappedByGrant(t *testing.T) {
	dr := newDeadlineRig(t)
	dr.lh.set(func(lh *termHotel) { lh.offset = 1000 * time.Second })
	dr.claim(expiry(), false)
	if r := dr.extend(3000, true); r.status != 200 {
		t.Fatalf("extension: %d %s", r.status, r.body)
	}
	dr.pc.sync("a")
	g := dr.lastGrant()
	want := g.Add(claimDeadlineSlack)
	if c := dr.lh.snap(1); !c.expires.After(g.Add(900*time.Second)) || !dr.deadline().Equal(want) {
		t.Fatalf("hotel expiry %v, deadline %v: want the grant %v plus 60 s", c.expires, dr.deadline(), g)
	}
	if got := dr.billed(want.Add(-10*time.Second), want.Add(10*time.Second), want.Add(30*time.Second)); got != 10*time.Second {
		t.Fatalf("billed %v, want 10s: past the grant plus 60 s nothing", got)
	}
}

// Work order: a guest clock behind the broker's stops billing early by the
// offset (customer's favour).
func TestGuestClockBehindStopsEarly(t *testing.T) {
	dr := newDeadlineRig(t)
	dr.lh.set(func(lh *termHotel) { lh.offset = -100 * time.Second })
	dr.claim(expiry(), false)
	if r := dr.extend(3000, true); r.status != 200 {
		t.Fatalf("extension: %d %s", r.status, r.body)
	}
	dr.pc.sync("a")
	g := dr.lastGrant()
	e := dr.pc.roomExpires(dr.hid)
	want := e.Add(claimDeadlineSlack)
	if !e.Before(g.Add(-90*time.Second)) || !dr.deadline().Equal(want) {
		t.Fatalf("hotel expiry %v, grant %v, deadline %v: want the hotel's earlier expiry plus 60 s", e, g, dr.deadline())
	}
	if got := dr.billed(want.Add(-10*time.Second), want.Add(10*time.Second), want.Add(30*time.Second), g.Add(claimDeadlineSlack)); got != 10*time.Second {
		t.Fatalf("billed %v, want 10s: billing stops at the guest's earlier expiry", got)
	}
}

// Must not change: a room with no mapping has no billing deadline: it bills
// past its listed expiry as today, and its lifetime calls go to the hotel
// as sent, with no granted record and no turn.
func TestUnmappedRoomHasNoBillingDeadline(t *testing.T) {
	dr := newDeadlineRig(t)
	f := dr.pc.hotels["a"]
	f.addCustomerRooms(1)
	f.mu.Lock()
	var hid string
	for id, rm := range f.rooms {
		if strings.HasPrefix(id, "cust-") {
			hid = id
			rm.expires = time.Now().Add(-10 * time.Minute)
		}
	}
	f.mu.Unlock()
	dr.pc.sync("a") // adopted
	dr.pc.sync("a") // listed again, past its expires_at
	b := dr.pc.b
	h := b.hotelByID("a")
	b.mu.Lock()
	rm := h.rooms[hid]
	var s usageSighting
	if rm != nil {
		s = usageSightingOf(h, rm, nil)
	}
	b.mu.Unlock()
	if rm == nil || rm.guest != "g1" || rm.mapping != nil || rm.bill != nil {
		t.Fatalf("customer room %s: %+v, want g1's, unmapped", hid, rm)
	}
	if _, has := b.usageMeter.deadlineOf(s.run); has {
		t.Fatalf("run %s of an unmapped room has a billing deadline", s.run)
	}
	now := time.Now()
	b.usageMeter.seen(s, now.Add(10*time.Second))
	b.usageMeter.mu.Lock()
	o := b.usageMeter.runs[s.run].observed
	b.usageMeter.mu.Unlock()
	b.usageMeter.seen(s, now.Add(30*time.Second))
	b.usageMeter.mu.Lock()
	grew := b.usageMeter.runs[s.run].observed - o
	b.usageMeter.mu.Unlock()
	if grew != 20*time.Second {
		t.Fatalf("an unmapped room past its listed expiry billed %v, want 20s as today", grew)
	}
	gate := make(chan struct{})
	dr.lh.set(func(lh *termHotel) {
		lh.plan = func(n int) termPlan {
			if n == 1 {
				return termPlan{hold: gate}
			}
			return termPlan{}
		}
	})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			revCall(dr.pc, "POST", "/v1/sandboxes/a."+hid+"/heartbeat", false, nil)
		}()
	}
	both := dr.lh.call(2, 5*time.Second) != nil
	close(gate)
	wg.Wait()
	if !both {
		t.Fatal("an unmapped room's second heartbeat waited for the first: it must take no turn")
	}
	if c := dr.lh.snap(1); len(c.body) != 0 || len(dr.d.records("granted")) != 0 {
		t.Fatalf("hotel got body %q, %d granted records: want the body as sent and none", c.body, len(dr.d.records("granted")))
	}
}

func TestClaimLifetimeTimeoutDefaultIs50s(t *testing.T) {
	if claimLifetimeTimeout != 50*time.Second {
		t.Fatalf("claimLifetimeTimeout = %v, want 50s", claimLifetimeTimeout)
	}
}

func TestClaimedRoomRenewTimeoutAnswers504AndConnectionFailureAnswers502(t *testing.T) {
	for _, compat := range []bool{false, true} {
		name := "native"
		if compat {
			name = "compat"
		}
		t.Run(name+"/timeout_504", func(t *testing.T) {
			setDur(t, &claimLifetimeTimeout, 200*time.Millisecond)
			dr := newDeadlineRig(t)
			dr.claim(expiry(), false)
			never := make(chan struct{})
			dr.lh.set(func(lh *termHotel) {
				lh.plan = func(int) termPlan { return termPlan{hold: never, none: true} }
			})
			r := dr.extend(1200, compat)
			if r.status != 504 || !strings.Contains(string(r.body), `"hotel_timeout"`) {
				t.Fatalf("timed-out claimed renew (%s): %d %s, want 504 hotel_timeout", name, r.status, r.body)
			}
		})
		t.Run(name+"/dropped_conn_502", func(t *testing.T) {
			dr := newDeadlineRig(t)
			dr.claim(expiry(), false)
			dr.lh.set(func(lh *termHotel) {
				lh.plan = func(int) termPlan { return termPlan{lost: true} }
			})
			r := dr.extend(1200, compat)
			if r.status != 502 || !strings.Contains(string(r.body), `"hotel_unreachable"`) {
				t.Fatalf("dropped-conn claimed renew (%s): %d %s, want 502 hotel_unreachable", name, r.status, r.body)
			}
		})
		t.Run(name+"/dial_refused_502", func(t *testing.T) {
			dr := newDeadlineRig(t)
			dr.claim(expiry(), false)
			dr.pc.b.hotelByID("a").cfg.API = "http://127.0.0.1:1"
			r := dr.extend(1200, compat)
			if r.status != 502 || !strings.Contains(string(r.body), `"hotel_unreachable"`) {
				t.Fatalf("unreachable-hotel claimed renew (%s): %d %s, want 502 hotel_unreachable", name, r.status, r.body)
			}
		})
	}
}
