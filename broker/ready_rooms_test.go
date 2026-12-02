package main

// Tests of the claim path (AB#894 phase 2 PR 6, slice A; ready_rooms.go).
// Each hotel's receipts front is a claimFront over a fakePoolHotel, modelled
// on R's claim route (room-kit/room_receipts.py: handle_claim, claim_check,
// sign_claim). A restart loads the broker again in-process over the same
// state_dir and hotels.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// claimFront is a hotel's receipts front with R's claim route. A claim and a
// delete of the same room run one at a time, as R's room token makes them.
type claimFront struct {
	f       *fakePoolHotel
	mu      sync.Mutex
	locks   map[string]*sync.Mutex
	claimed map[string]frontClaim // stored answers, for the same id claiming again
	hold    map[string]chan struct{}
	refuse  map[string]string // room: the 409 code its claim gets
	claims  []string          // every claim body's room, in order
	paths   []string          // every request, "METHOD path"
}

type frontClaim struct {
	cid     string
	answer  []byte
	receipt []byte
}

func newClaimFront(f *fakePoolHotel) *claimFront {
	return &claimFront{f: f, locks: map[string]*sync.Mutex{}, claimed: map[string]frontClaim{}, hold: map[string]chan struct{}{}, refuse: map[string]string{}}
}

func (c *claimFront) roomLock(id string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.locks[id] == nil {
		c.locks[id] = &sync.Mutex{}
	}
	return c.locks[id]
}

// restart is a front process restart: a new key and binding, an empty
// chain, and no stored claim answer.
func (c *claimFront) restart() {
	c.mu.Lock()
	c.claimed = map[string]frontClaim{}
	c.mu.Unlock()
	c.f.mu.Lock()
	for _, r := range c.f.rooms {
		r.receipts = nil
	}
	c.f.mu.Unlock()
	c.f.newBinding()
}

func (c *claimFront) seen(prefix string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, p := range c.paths {
		if strings.HasPrefix(p, prefix) {
			n++
		}
	}
	return n
}

func (c *claimFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	c.paths = append(c.paths, r.Method+" "+r.URL.Path)
	c.mu.Unlock()
	id, tail, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/sandboxes/"), "/")
	switch {
	case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/v1/sandboxes/") && tail == "claim":
		c.claim(w, r, id)
	case r.Method == "POST" && r.URL.Path == "/v1/sandboxes":
		c.f.ServeHTTP(accepted{w}, r) // the hotel answers a create 202
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/v1/sandboxes/") && tail == "":
		l := c.roomLock(id)
		l.Lock()
		defer l.Unlock()
		c.f.ServeHTTP(w, r)
	default:
		c.f.ServeHTTP(w, r)
	}
}

// claim is R's handle_claim: the exact body, claim_check, the lifetime call,
// the signed claim receipt, 200 with X-Room-Receipt.
func (c *claimFront) claim(w http.ResponseWriter, r *http.Request, room string) {
	reply := func(status int, body []byte, receipt []byte) {
		if receipt != nil {
			w.Header().Set("X-Room-Receipt", base64.URLEncoding.EncodeToString(receipt))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
	refuse := func(status int, code string) {
		reply(status, mustMarshal(map[string]any{"error": map[string]any{"code": code, "message": code}}), nil)
	}
	raw, _ := io.ReadAll(r.Body)
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	cid, _ := doc["cathedral_sandbox_id"].(string)
	life, isNum := doc["lifetime_seconds"].(float64)
	if len(doc) != 2 || cid == "" || !isNum || life != float64(int(life)) || life < 1 || life > 172800 {
		refuse(400, "claim_request_invalid")
		return
	}
	l := c.roomLock(room)
	l.Lock()
	defer l.Unlock()
	c.mu.Lock()
	c.claims = append(c.claims, room)
	held, hold, code := c.claimed[room], c.hold[room], c.refuse[room]
	c.mu.Unlock()
	if held.cid != "" {
		if held.cid == cid {
			reply(200, held.answer, held.receipt)
			return
		}
		refuse(409, "pool_room_claimed")
		return
	}
	if code != "" {
		refuse(409, code)
		return
	}
	if hold != nil {
		<-hold // the front finishes the claim whether or not the broker still waits
	}
	c.f.mu.Lock()
	rm := c.f.rooms[room]
	if rm == nil || len(rm.receipts) == 0 {
		c.f.mu.Unlock()
		refuse(409, "pool_room_stale")
		return
	}
	if len(rm.receipts) != 1 {
		c.f.mu.Unlock()
		refuse(409, "pool_room_used")
		return
	}
	var rc1 signedReceipt
	_ = json.Unmarshal(rm.receipts[0], &rc1)
	expires := time.Now().Add(time.Duration(life) * time.Second).UTC().Format(time.RFC3339)
	rm.expires = time.Now().Add(time.Duration(life) * time.Second)
	answer := mustMarshal(map[string]any{"sandbox_id": room, "cathedral_sandbox_id": cid, "lifetime_seconds": int(life),
		"pooled_from": rc1.ReceiptSHA256, "expires_at": expires, "status": "claimed"})
	req := sha256.Sum256(raw)
	res := sha256.Sum256([]byte(`{"ok":true}`))
	receipt := c.f.receipt(c.f.priv, map[string]any{"schema": sealedReceiptSchema, "binding_sha256": c.f.binding, "action": "claim",
		"target": "POST /v1/sandboxes/" + room + "/claim", "sandbox_id": room, "customer_request_sha256": hex.EncodeToString(req[:]),
		"cathedral_sandbox_id": cid, "lifetime_seconds": int(life), "pooled_from": rc1.ReceiptSHA256, "status": 200,
		"result_sha256": hex.EncodeToString(res[:]), "expires_at": expires, "room_sequence": 2, "room_previous_receipt_sha256": rc1.ReceiptSHA256})
	rm.receipts = append(rm.receipts, receipt)
	c.f.mu.Unlock()
	c.mu.Lock()
	c.claimed[room] = frontClaim{cid: cid, answer: answer, receipt: receipt}
	c.mu.Unlock()
	reply(200, answer, receipt)
}

// claimChain is a pool chain whose hotels sit behind claimFronts, with g1
// (ready_rooms on, key1) and g2 (key2), each hotel holding rooms ready rooms.
type claimChain struct {
	*poolChain
	fronts map[string]*claimFront
	rooms  int // ready rooms per hotel
}

func newClaimChain(t *testing.T, ids []string, rooms int, mutate func(c *config)) *claimChain {
	t.Helper()
	pc := newPoolChain(t, ids, func(c *config) {
		c.Guests[0].ReadyRooms = true
		c.Guests = append(c.Guests, guestConfig{ID: "g2", KeySHA256: sha("key2")})
		c.MeterKeySHA256 = sha("meter-key")
		if mutate != nil {
			mutate(c)
		}
	})
	cc := &claimChain{poolChain: pc, fronts: map[string]*claimFront{}, rooms: rooms}
	raw, err := os.ReadFile(pc.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	for i := range cfg.Hotels {
		fr := newClaimFront(pc.hotels[cfg.Hotels[i].ID])
		srv := httptest.NewServer(fr)
		t.Cleanup(srv.Close)
		cc.fronts[cfg.Hotels[i].ID] = fr
		cfg.Hotels[i].API, cfg.Hotels[i].Health = srv.URL, srv.URL
	}
	raw, _ = json.Marshal(cfg)
	if err := os.WriteFile(pc.cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cc.start()
	t.Cleanup(func() { cc.b.claimDeletes.Wait() })
	for _, id := range ids {
		pc.up(id)
	}
	if rooms > 0 {
		pc.target(rooms)
		for _, id := range ids {
			pc.fill(id, rooms)
		}
	}
	return cc
}

func (cc *claimChain) create(ctx context.Context, key, idem string, body []byte) claimReply {
	return postCreate(ctx, cc.t, cc.srv.URL, key, idem, body)
}

func (cc *claimChain) pending(guest string) int {
	cc.b.mu.Lock()
	defer cc.b.mu.Unlock()
	return cc.b.guests[guest].pending
}

// ownerOf is the guest of hotel id's room hid in the room map, "" if none.
func (cc *claimChain) ownerOf(id, hid string) string {
	cc.b.mu.Lock()
	defer cc.b.mu.Unlock()
	if rm := cc.b.hotelByID(id).rooms[hid]; rm != nil {
		return rm.guest
	}
	return ""
}

// onHotel reports whether hotel id still holds room hid.
func (cc *claimChain) onHotel(id, hid string) bool {
	f := cc.hotels[id]
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rooms[hid] != nil
}

// claimedRoom is the hotel room a 201's run was claimed from, by its won.
func (cc *claimChain) claimedRooms(id string) []string {
	fr := cc.fronts[id]
	fr.mu.Lock()
	defer fr.mu.Unlock()
	return append([]string(nil), fr.claims...)
}

func (cc *claimChain) readingsNow() []usageReading {
	mustFlush(cc.t, cc.b.usageMeter)
	return logReadings(cc.t, cc.stateDir+"/"+usageDirName)
}

// billable is every run with a billable reading.
func billable(rs []usageReading) map[string]bool {
	out := map[string]bool{}
	for _, r := range rs {
		if r.Billable == nil && r.Guest != poolGuestID {
			out[r.Run] = true
		}
	}
	return out
}

func (cc *claimChain) setAllowance(guest string, body map[string]any) {
	cc.t.Helper()
	if st, doc := cc.operator("PUT", "/v1/broker/guests/"+guest+"/allowance", body); st != 200 {
		cc.t.Fatalf("PUT allowance: %d %v", st, doc)
	}
}

// hook sets *v to f for the test.
func hook(t *testing.T, v *func(context.Context), f func(context.Context)) {
	old := *v
	*v = f
	t.Cleanup(func() { *v = old })
}

// once is f run at most once.
func once(f func(context.Context)) func(context.Context) {
	var o sync.Once
	return func(ctx context.Context) { o.Do(func() { f(ctx) }) }
}

// cancelSeen cancels the client and waits until the handler's context is
// done: the server notices a gone client a moment later.
func cancelSeen(cancel context.CancelFunc) func(context.Context) {
	return func(ctx context.Context) {
		cancel()
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

func (cc *claimChain) tombstone(context.Context) {
	cc.b.mu.Lock()
	cc.b.addTombstone("g1", []string{"job=a"}, time.Now())
	cc.b.mu.Unlock()
}

// withJournalDisk restarts the broker with the claim journal over disk.
func (cc *claimChain) withJournalDisk(disk claimJournalDisk) {
	old := poolOpenJournal
	poolOpenJournal = func(dir string) (*claimJournal, claimJournalHeads, error) {
		return openClaimJournalWith(dir, claimJournalOptions{disk: disk})
	}
	cc.t.Cleanup(func() { poolOpenJournal = old })
	cc.restartUp()
	for id := range cc.hotels {
		cc.fill(id, cc.rooms) // the restart reads the ready rooms' receipts again
	}
}

func (cc *claimChain) restartUp() {
	cc.b.claimDeletes.Wait()
	cc.start()
	for id := range cc.hotels {
		cc.up(id)
	}
}

// wonGate fails or holds the claim journal's writes of won records.
type wonGate struct {
	fail atomic.Bool
	hold chan struct{}
}

func (g *wonGate) disk() claimJournalDisk {
	return claimJournalDisk{write: func(f *os.File, p []byte) error {
		if bytes.Contains(p, []byte(`"kind":"won"`)) {
			if g.fail.Load() {
				return errors.New("injected won write failure")
			}
			if h := g.hold; h != nil {
				<-h
			}
		}
		_, err := f.Write(p)
		return err
	}}
}

// holdUsageWrites holds the usage log's appends of broker b while armed.
func holdUsageWrites(t *testing.T, b *broker) (arm func(), release func()) {
	gate := make(chan struct{})
	var armed atomic.Bool
	m := b.usageMeter
	m.ioMu.Lock()
	m.write = func(f *os.File, p []byte) error {
		if armed.Load() {
			<-gate
		}
		return appendDurable(f, p)
	}
	m.ioMu.Unlock()
	var o sync.Once
	rel := func() { o.Do(func() { close(gate) }) }
	t.Cleanup(rel)
	return func() { armed.Store(true) }, rel
}

// The answer of a claim leaves only once the claimed run's first reading is
// durable in the usage log (requirement of 21 Nov).
func TestClaimFirstReadingDurableBeforeAnswer(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	arm, release := holdUsageWrites(t, cc.b)
	arm()
	got := make(chan claimReply, 1)
	go func() { got <- cc.create(context.Background(), "key1", "K", claimCreateBody("a")) }()
	waitFor(t, "the claimed room installed", func() bool { return cc.ownerOf("a", "sbx-1") == "g1" })
	select {
	case r := <-got:
		t.Fatalf("the answer left before the first reading was durable: %d %s", r.status, r.body)
	case <-time.After(400 * time.Millisecond):
	}
	release()
	r := <-got
	run := roomIDOf(r)
	if r.status != 201 || r.hdr.Get("X-Room-Receipt") == "" || len(readingsOf(cc.readingsNow(), run)) == 0 {
		t.Fatalf("after the reading was durable: %d %s, readings of %s %v", r.status, r.body, run, readingsOf(cc.readingsNow(), run))
	}
}

// Every terminal claim exit gives the reservation back exactly once.
func TestReservationReleasedOnEveryClaimExit(t *testing.T) {
	metered := func(c *config) { c.Guests[0].Metered = true }
	cases := []struct {
		name  string
		setup func(t *testing.T, cc *claimChain, cancel context.CancelFunc)
		want  int // status
	}{
		{"claim win", func(*testing.T, *claimChain, context.CancelFunc) {}, 201},
		{"client cancel before the won", func(t *testing.T, cc *claimChain, cancel context.CancelFunc) {
			hook(t, &claimBeforeWon, once(cancelSeen(cancel)))
		}, 0},
		{"tombstone before the won", func(t *testing.T, cc *claimChain, _ context.CancelFunc) {
			hook(t, &claimBeforeWon, once(cc.tombstone))
		}, 409},
		{"retry refusal before cold dispatch", func(t *testing.T, cc *claimChain, _ context.CancelFunc) {
			cc.fronts["a"].refuse["sbx-1"] = "pool_room_used"
			hook(t, &claimBeforeHandOff, once(func(context.Context) { cc.setAllowance("g1", allowanceBody(2, 0)) }))
		}, 402},
		{"failed won write", func(t *testing.T, cc *claimChain, _ context.CancelFunc) {
			g := &wonGate{}
			g.fail.Store(true)
			cc.withJournalDisk(g.disk())
		}, 503},
		{"timed-out won write", func(t *testing.T, cc *claimChain, _ context.CancelFunc) {
			g := &wonGate{hold: make(chan struct{})}
			oldWon, oldCancel := claimWonWait, claimCancelWait
			claimWonWait, claimCancelWait = 200*time.Millisecond, 200*time.Millisecond
			t.Cleanup(func() { claimWonWait, claimCancelWait = oldWon, oldCancel })
			cc.withJournalDisk(g.disk())
			t.Cleanup(func() { close(g.hold) }) // before the journal closes: cleanups run last first
		}, 503},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cc := newClaimChain(t, []string{"a"}, 1, metered)
			cc.setAllowance("g1", allowanceBody(1, 1))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.setup(t, cc, cancel)
			before := cc.pending("g1")
			done := make(chan claimReply, 1)
			go func() { done <- cc.create(ctx, "key1", "K", claimCreateBody("a")) }()
			var r claimReply
			select {
			case r = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the create did not return within 5 s")
			}
			if c.want != 0 && r.status != c.want {
				t.Fatalf("answer %d %s, want %d", r.status, r.body, c.want)
			}
			waitFor(t, "the reservation back", func() bool { return cc.pending("g1") == before })
			if c.name == "claim win" {
				return
			}
			if c.name == "retry refusal before cold dispatch" {
				cc.setAllowance("g1", allowanceBody(3, 1))
			}
			if next := cc.create(context.Background(), "key1", "K2", claimCreateBody("a")); next.status != 201 {
				t.Fatalf("a following create at cap 1 with no customer room: %d %s", next.status, next.body)
			}
		})
	}
}

// A client cancel racing the hand-off takes exactly one of release and
// transfer, and g.pending settles at its prior value.
func TestCancelDuringHandOffReleasesOrTransfersOnce(t *testing.T) {
	for _, when := range []string{"before the decision", "after the transfer"} {
		t.Run(when, func(t *testing.T) {
			cc := newClaimChain(t, []string{"a"}, 0, nil) // no ready room: the claim path hands off at once
			var mu sync.Mutex
			var events []string
			hookEvent(t, func(e string) { mu.Lock(); events = append(events, e); mu.Unlock() })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if when == "before the decision" {
				hook(t, &claimBeforeHandOff, cancelSeen(cancel))
			} else {
				hook(t, &claimAfterHandOff, cancelSeen(cancel))
			}
			before := cc.pending("g1")
			cc.create(ctx, "key1", "K", claimCreateBody("a"))
			waitFor(t, "one reservation event and pending back", func() bool {
				mu.Lock()
				defer mu.Unlock()
				return len(events) == 1 && cc.pending("g1") == before
			})
			time.Sleep(200 * time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			want := map[string]string{"before the decision": "release", "after the transfer": "transfer"}[when]
			if len(events) != 1 || events[0] != want || cc.pending("g1") != before {
				t.Fatalf("events %v, pending %d (was %d); want exactly one %s", events, cc.pending("g1"), before, want)
			}
		})
	}
}

func hookEvent(t *testing.T, f func(string)) {
	old := claimReservationEvent
	claimReservationEvent = f
	t.Cleanup(func() { claimReservationEvent = old })
}

// The hand-off: no ready room, or two failed claims, and the request runs
// today's createMany: today's answer, labels and billing; a failed claim's
// room has no mapping and no billable reading; one room billed.
func TestHandOffRunsTodaysCreate(t *testing.T) {
	t.Run("two failed claims", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a", "b"}, 1, nil)
		cc.fronts["a"].refuse["sbx-1"] = "pool_room_used"
		cc.fronts["b"].refuse["sbx-1"] = "pool_room_used"
		r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
		run := roomIDOf(r)
		if r.status != 201 || run == "" || r.hdr.Get("X-Broker-Placement-Tier") != "" {
			t.Fatalf("hand-off: %d %v %s, want today's cold 201", r.status, r.hdr, r.body)
		}
		if n := len(cc.claimedRooms("a")) + len(cc.claimedRooms("b")); n != 2 {
			t.Fatalf("%d claim attempts, want 2", n)
		}
		cc.b.claimDeletes.Wait()
		for _, id := range []string{"a", "b"} {
			if g := cc.ownerOf(id, "sbx-1"); g == "g1" {
				t.Fatalf("hotel %s: the failed claim's room is mapped to g1", id)
			}
			if !cc.onHotel(id, "sbx-1") {
				t.Fatalf("hotel %s: a room the front refused (not this request's claim) was deleted", id)
			}
		}
		var cold *room
		cc.b.mu.Lock()
		cold = cc.b.byUUID[run]
		cc.b.mu.Unlock()
		sent := false
		for _, id := range []string{"a", "b"} {
			for _, c := range cc.hotels[id].creates() {
				var doc struct {
					Labels map[string]string `json:"labels"`
				}
				_ = json.Unmarshal(c.body, &doc)
				sent = sent || (doc.Labels["job"] == "a" && doc.Labels[batchLabel] != "" && doc.Labels[guestLabel] == "g1")
			}
		}
		if cold == nil || !sent {
			t.Fatalf("the cold room %s: %v; today's create with today's labels sent: %v", run, cold, sent)
		}
		time.Sleep(1100 * time.Millisecond)
		cc.sync("a")
		cc.sync("b")
		if got := billable(cc.readingsNow()); len(got) != 1 || !got[cold.runID()] {
			t.Fatalf("billable runs %v, want only the cold room's %s", got, cold.runID())
		}
		if j := cc.journalLen(); j != 0 {
			t.Fatalf("%d claim journal records, want none for a hand-off", j)
		}
	})
	// Today's cold path, pinned (design 12, "Inherited from today's cold
	// path"): the broker dies after the cold room is registered and before
	// its answer is saved.
	for _, capped := range []bool{false, true} {
		name := "crash before the save, spare allowance: a retry makes a second room, both bill"
		if capped {
			name = "crash before the save, cap 1: the retry gets 402 and keeps it"
		}
		t.Run(name, func(t *testing.T) {
			cc := newClaimChain(t, []string{"a"}, 0, func(c *config) { c.Guests[0].Metered = true })
			cc.setAllowance("g1", allowanceBody(1, map[bool]int{false: 5, true: 1}[capped]))
			first := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
			if first.status != 201 {
				t.Fatalf("cold create: %d %s", first.status, first.body)
			}
			cc.restartUp() // nothing saved since: client-state.json holds no answer for K
			cc.sync("a")
			again := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
			if !capped {
				if again.status != 201 || roomIDOf(again) == roomIDOf(first) {
					t.Fatalf("retry: %d %s, want today's second room", again.status, again.body)
				}
				return
			}
			if again.status != 402 {
				t.Fatalf("retry at cap 1: %d %s, want 402", again.status, again.body)
			}
			if third := cc.create(context.Background(), "key1", "K", claimCreateBody("a")); third.status != 402 || !bytes.Equal(third.body, again.body) {
				t.Fatalf("the 402 is not the key's cached answer: %d %s", third.status, third.body)
			}
		})
	}
	t.Run("a cold replay carries no X-Room-* or tier headers", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 0, nil)
		first := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
		again := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
		if first.status != 201 || first.hdr.Get("X-Room-Receipt") == "" || again.status != 201 || !bytes.Equal(again.body, first.body) {
			t.Fatalf("cold create and replay: %d %v / %d %s", first.status, first.hdr, again.status, again.body)
		}
		for k := range again.hdr {
			if strings.HasPrefix(k, "X-Room-") || k == "X-Broker-Placement-Tier" {
				t.Fatalf("the cold replay carries %s, today's replay does not", k)
			}
		}
	})
}

// journalLen is the number of claim journal records this broker wrote.
func (cc *claimChain) journalLen() int {
	n := 0
	segs, _ := globSegments(cc.stateDir)
	for _, s := range segs {
		raw, _ := os.ReadFile(s)
		n += bytes.Count(raw, []byte("\n"))
	}
	return n
}

// At cap 1 a claim fails and the request goes cold: one admission, no
// reservation beyond the request's own, no 402 from the hand-off, and the
// settled counts are right. A cap that drops to 0 between the claim and the
// hand-off refuses the cold attempt as a cold retry today.
func TestAdmissionOncePerRequest(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, func(c *config) { c.Guests[0].Metered = true })
	cc.setAllowance("g1", allowanceBody(1, 1))
	cc.fronts["a"].refuse["sbx-1"] = "pool_room_used"
	var peak atomic.Int64
	hook(t, &claimBeforeHandOff, func(context.Context) { peak.Store(int64(cc.pending("g1"))) })
	r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	if r.status != 201 {
		t.Fatalf("claim then cold at cap 1: %d %s", r.status, r.body)
	}
	if p := peak.Load(); p != 1 {
		t.Fatalf("pending %d at the hand-off, want the request's one reservation", p)
	}
	cc.sync("a")
	if p := cc.pending("g1"); p != 0 {
		t.Fatalf("pending %d after the request, want 0", p)
	}
	cc.b.mu.Lock()
	rooms := 0
	for _, rm := range cc.b.hotelByID("a").rooms {
		if rm.guest == "g1" {
			rooms++
		}
	}
	cc.b.mu.Unlock()
	if rooms != 1 {
		t.Fatalf("%d rooms of g1, want 1", rooms)
	}
	t.Run("cap drops to 0 before the hand-off", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 1, func(c *config) { c.Guests[0].Metered = true })
		cc.setAllowance("g1", allowanceBody(1, 1))
		cc.fronts["a"].refuse["sbx-1"] = "pool_room_used"
		hook(t, &claimBeforeHandOff, once(func(context.Context) { cc.setAllowance("g1", allowanceBody(2, 0)) }))
		creates := len(cc.hotels["a"].creates())
		r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
		if r.status != 402 || len(cc.hotels["a"].creates()) != creates || cc.pending("g1") != 0 {
			t.Fatalf("hand-off at cap 0: %d %s, %d creates, pending %d; want 402, none, 0", r.status, r.body, len(cc.hotels["a"].creates())-creates, cc.pending("g1"))
		}
	})
}

// A claim never bypasses the allowance: cap 0 or an expired lease refuse
// before any hotel call, and a long lifetime is clamped and sent clamped.
func TestClaimNeverBypassesTheAllowance(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, func(c *config) { c.Guests[0].Metered = true })
	cc.setAllowance("g1", allowanceBody(1, 0))
	if r := cc.create(context.Background(), "key1", "K", claimCreateBody("a")); r.status != 402 || len(cc.claimedRooms("a")) != 0 {
		t.Fatalf("cap 0: %d %s, %d claims", r.status, r.body, len(cc.claimedRooms("a")))
	}
	cc.setAllowance("g1", allowanceBody(2, 1))
	long := mustMarshal(map[string]any{"template": "node-22", "lifetime_seconds": 7200, "network": "deny_all", "sealed": true, "labels": map[string]string{"job": "a"}})
	r := cc.create(context.Background(), "key1", "K2", long)
	var doc map[string]any
	_ = json.Unmarshal(r.body, &doc)
	if r.status != 201 || len(cc.claimedRooms("a")) != 1 || doc["lifetime_seconds"] != 3600.0 {
		t.Fatalf("long lifetime: %d %s, want a claim with the clamped 3600", r.status, r.body)
	}
}

// A create that is not a ready-room create goes cold: no claim is sent.
func TestNonEligibleCreatesGoCold(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 3, nil)
	base := map[string]any{"template": "node-22", "lifetime_seconds": 600, "network": "deny_all", "sealed": true, "labels": map[string]string{"job": "a"}}
	for name, edit := range map[string]func(m map[string]any){
		"env":       func(m map[string]any) { m["env"] = map[string]string{"A": "1"} },
		"network":   func(m map[string]any) { m["network"] = "internet" },
		"allowlist": func(m map[string]any) { m["network"] = "allowlist"; m["network_allow"] = []string{"example.com"} },
		"size":      func(m map[string]any) { m["resources"] = map[string]any{"vcpu": 2, "memory_gib": 8, "disk_gib": 10} },
		"unknown":   func(m map[string]any) { m["tunables"] = map[string]any{"x": 1} },
		"count 2":   func(m map[string]any) { m["count"] = 2 },
	} {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		edit(m)
		before := len(cc.claimedRooms("a"))
		cc.create(context.Background(), "key1", "K-"+name, mustMarshal(m))
		if n := len(cc.claimedRooms("a")) - before; n != 0 {
			t.Fatalf("%s: %d claims, want the create cold", name, n)
		}
	}
	if r := cc.create(context.Background(), "key2", "K", claimCreateBody("a")); len(cc.claimedRooms("a")) != 0 {
		t.Fatalf("a guest without ready_rooms claimed: %d %s", r.status, r.body)
	}
	if r := cc.create(context.Background(), "key1", "K-ok", claimCreateBody("a")); r.status != 201 || len(cc.claimedRooms("a")) != 1 {
		t.Fatalf("the benchmark create: %d %s, %d claims", r.status, r.body, len(cc.claimedRooms("a")))
	}
}

// A tombstone catches the create before its claim won: the claimed room
// stays the pool's, and the answer and its replay are today's.
func TestCancelBeforeClaimWonEndsAsToday(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	hook(t, &claimBeforeWon, once(cc.tombstone))
	r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	if r.status != 409 || r.code() != "deleted_during_create" {
		t.Fatalf("answer %d %s, want today's 409 deleted_during_create", r.status, r.body)
	}
	if g := cc.ownerOf("a", "sbx-1"); g == "g1" {
		t.Fatal("the claimed room became g1's")
	}
	if again := cc.create(context.Background(), "key1", "K", claimCreateBody("a")); again.status != 409 || !bytes.Equal(again.body, r.body) {
		t.Fatalf("replay: %d %s, want today's cached 409", again.status, again.body)
	}
	if n := len(cc.claimedRooms("a")); n != 1 {
		t.Fatalf("%d claims, want 1", n)
	}
	cc.b.claimDeletes.Wait()
	if cc.onHotel("a", "sbx-1") {
		t.Fatal("the abandoned room was not deleted")
	}
}

// A tombstone while the won write is held: durable, the room is revoked and
// the client gets the 409 from its revoked; failed, the claim is abandoned,
// the reservation released once, and the answer is today's 503.
func TestCancelDuringJournalWait(t *testing.T) {
	for _, durable := range []bool{true, false} {
		name := map[bool]string{true: "won durable", false: "won failed"}[durable]
		t.Run(name, func(t *testing.T) {
			cc := newClaimChain(t, []string{"a"}, 1, nil)
			g := &wonGate{hold: make(chan struct{})}
			cc.withJournalDisk(g.disk())
			if !durable {
				g.fail.Store(true)
				g.hold = nil
			}
			var events atomic.Int32
			hookEvent(t, func(string) { events.Add(1) })
			done := make(chan claimReply, 1)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			hook(t, &claimBeforeWon, func(context.Context) {
				go func() {
					time.Sleep(100 * time.Millisecond)
					cc.b.mu.Lock()
					cc.b.addTombstone("g1", []string{"job=a"}, time.Now())
					cc.b.mu.Unlock()
					cancel()
					if g.hold != nil {
						close(g.hold)
					}
				}()
			})
			go func() { done <- cc.create(ctx, "key1", "K", claimCreateBody("a")) }()
			<-done // the client is gone; the handler goes on
			waitFor(t, "the reservation released once", func() bool { return events.Load() == 1 && cc.pending("g1") == 0 })
			cc.b.claimDeletes.Wait()
			again := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
			if durable {
				if again.status != 409 || again.code() != "deleted_during_create" || cc.onHotel("a", "sbx-1") || cc.ownerOf("a", "sbx-1") == "g1" {
					t.Fatalf("durable: retry %d %s, room on hotel %v; want the revoked 409 and the room gone", again.status, again.body, cc.onHotel("a", "sbx-1"))
				}
				return
			}
			if cc.ownerOf("a", "sbx-1") == "g1" {
				t.Fatal("failed: the room became g1's")
			}
			if again.status != 201 || roomIDOf(again) == "" {
				t.Fatalf("failed: a retry is a new request: %d %s", again.status, again.body)
			}
		})
	}
}

// The won wait times out, then the record turns out durable: the room is not
// installed or released again here, and after a restart the cancel keeps it
// unadopted.
func TestTimedOutWonStaysTerminal(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	g := &wonGate{hold: make(chan struct{})}
	cc.withJournalDisk(g.disk())
	old := claimWonWait
	claimWonWait = 200 * time.Millisecond
	t.Cleanup(func() { claimWonWait = old })
	var events atomic.Int32
	hookEvent(t, func(string) { events.Add(1) })
	go func() { time.Sleep(400 * time.Millisecond); close(g.hold) }() // the won lands after the wait
	r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	if r.status != 503 {
		t.Fatalf("answer %d %s, want 503", r.status, r.body)
	}
	time.Sleep(600 * time.Millisecond)
	if events.Load() != 1 || cc.ownerOf("a", "sbx-1") == "g1" || cc.pending("g1") != 0 {
		t.Fatalf("after the late won: %d releases, owner %q, pending %d", events.Load(), cc.ownerOf("a", "sbx-1"), cc.pending("g1"))
	}
	cc.hotels["a"].mu.Lock()
	cc.hotels["a"].deleteFail = true // the front delete failed: the room is still there at the restart
	cc.hotels["a"].mu.Unlock()
	cc.restartUp()
	for i := 0; i < 3; i++ {
		cc.sync("a")
		cc.step("a")
	}
	if g := cc.ownerOf("a", "sbx-1"); g == "g1" {
		t.Fatal("the restart adopted a room whose won has a cancel")
	}
}

// Attempt 1 hangs past its deadline; attempt 2 on another hotel wins; attempt
// 1's late success is deleted and never billed.
func TestSupersededAttemptsLateSuccessIsDeleted(t *testing.T) {
	cc := newClaimChain(t, []string{"a", "b"}, 1, nil)
	old := claimAttemptDeadline
	claimAttemptDeadline = 300 * time.Millisecond
	t.Cleanup(func() { claimAttemptDeadline = old })
	hold := make(chan struct{})
	cc.fronts["a"].hold["sbx-1"] = hold
	cc.fronts["b"].hold["sbx-1"] = hold
	var first string
	go func() {
		// Whichever hotel got the first attempt: release its claim late.
		pollUntil(func() bool { return len(cc.claimedRooms("a"))+len(cc.claimedRooms("b")) == 1 })
		if len(cc.claimedRooms("a")) == 1 {
			first = "a"
			cc.fronts["b"].mu.Lock()
			delete(cc.fronts["b"].hold, "sbx-1")
			cc.fronts["b"].mu.Unlock()
		} else {
			first = "b"
			cc.fronts["a"].mu.Lock()
			delete(cc.fronts["a"].hold, "sbx-1")
			cc.fronts["a"].mu.Unlock()
		}
		pollUntil(func() bool { return len(cc.claimedRooms("a"))+len(cc.claimedRooms("b")) == 2 })
		time.Sleep(500 * time.Millisecond)
		close(hold) // the first attempt's late success
	}()
	r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	if r.status != 201 {
		t.Fatalf("answer %d %s", r.status, r.body)
	}
	waitFor(t, "the late success's room deleted", func() bool { cc.b.claimDeletes.Wait(); return first != "" && !cc.onHotel(first, "sbx-1") })
	if g := cc.ownerOf(first, "sbx-1"); g == "g1" {
		t.Fatal("the superseded room is g1's")
	}
	for run := range billable(cc.readingsNow()) {
		if run != roomIDOf(r) {
			t.Fatalf("run %s billable; only the winner %s may be", run, roomIDOf(r))
		}
	}
}

// After a restart only the winner of a request with a superseded attempt is
// mapped; the loser is deleted on the won's evidence.
func TestRecoveryAdoptsOnlyTheWinner(t *testing.T) {
	cc := newClaimChain(t, []string{"a", "b"}, 1, nil)
	old := claimAttemptDeadline
	claimAttemptDeadline = 300 * time.Millisecond
	t.Cleanup(func() { claimAttemptDeadline = old })
	hold := make(chan struct{})
	var once sync.Once
	for _, id := range []string{"a", "b"} {
		cc.fronts[id].hold["sbx-1"] = hold
	}
	go pollUntil(func() bool {
		if len(cc.claimedRooms("a"))+len(cc.claimedRooms("b")) >= 1 {
			once.Do(func() {
				for _, id := range []string{"a", "b"} {
					if len(cc.claimedRooms(id)) == 0 {
						cc.fronts[id].mu.Lock()
						delete(cc.fronts[id].hold, "sbx-1")
						cc.fronts[id].mu.Unlock()
					}
				}
			})
			return true
		}
		return false
	})
	r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	close(hold) // the superseded attempt's claim finishes late at its front
	if r.status != 201 {
		t.Fatalf("answer %d %s", r.status, r.body)
	}
	winner := "a"
	if len(cc.claimedRooms("a")) == 1 && len(cc.claimedRooms("b")) == 1 {
		cc.b.mu.Lock()
		if rm := cc.b.byUUID[roomIDOf(r)]; rm != nil {
			winner = rm.h.cfg.ID
		}
		cc.b.mu.Unlock()
	}
	loser := map[string]string{"a": "b", "b": "a"}[winner]
	cc.hotels[loser].mu.Lock()
	cc.hotels[loser].deleteFail = true // the loser is still there at the restart
	cc.hotels[loser].mu.Unlock()
	cc.restartUp()
	cc.hotels[loser].mu.Lock()
	cc.hotels[loser].deleteFail = false
	cc.hotels[loser].mu.Unlock()
	for i := 0; i < 3; i++ {
		for _, id := range []string{"a", "b"} {
			cc.sync(id)
			cc.step(id)
		}
	}
	if g := cc.ownerOf(winner, "sbx-1"); g != "g1" {
		t.Fatalf("the winner on %s: owner %q, want g1", winner, g)
	}
	if g := cc.ownerOf(loser, "sbx-1"); g == "g1" {
		t.Fatal("the loser was adopted")
	}
	if cc.onHotel(loser, "sbx-1") {
		t.Fatal("the loser was not deleted on the won's evidence")
	}
}

// A front that restarted answers pool_room_stale: the attempt is abandoned,
// its room deleted, that hotel's ready rooms stale, the create served from
// another hotel; nothing bills the first room and no marker route is read.
func TestFrontRestartDuringClaimAbandons(t *testing.T) {
	cc := newClaimChain(t, []string{"a", "b"}, 2, nil)
	cc.fronts["a"].restart()
	cc.fronts["b"].mu.Lock()
	cc.fronts["b"].mu.Unlock()
	// Make hotel a the first choice: it holds more ready rooms.
	cc.b.mu.Lock()
	for _, pr := range cc.b.pool.hotel("b").rooms {
		if pr.hid == "sbx-2" {
			pr.state = poolQuarantined
		}
	}
	cc.b.mu.Unlock()
	r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	cc.b.mu.Lock()
	rm := cc.b.byUUID[roomIDOf(r)]
	on := ""
	if rm != nil {
		on = rm.h.cfg.ID
	}
	stale := 0
	for _, pr := range cc.b.pool.hotel("a").rooms {
		if pr.state == poolStale {
			stale++
		}
	}
	cc.b.mu.Unlock()
	if r.status != 201 || on != "b" {
		t.Fatalf("answer %d %s on %q, want a claim on hotel b", r.status, r.body, on)
	}
	cc.b.claimDeletes.Wait()
	first := cc.claimedRooms("a")
	if len(first) != 1 || cc.onHotel("a", first[0]) || stale == 0 {
		t.Fatalf("hotel a: claims %v, room still there %v, %d stale; want one, deleted, the rest stale", first, len(first) == 1 && cc.onHotel("a", first[0]), stale)
	}
	for _, rd := range cc.readingsNow() {
		if strings.HasPrefix(rd.Run, "a."+first[0]) && rd.Billable == nil {
			t.Fatalf("a billable reading of the abandoned room: %+v", rd)
		}
	}
	if n := cc.fronts["a"].seen("GET /v1/sandboxes/" + first[0] + "/claim"); n != 0 {
		t.Fatalf("%d reads of a claim marker", n)
	}
}

// Power-loss model: the front signed the claim and the won never reached the
// disk. After the restart the room shows a claim receipt, is set aside and is
// never billed; at most one billable run.
func TestClaimCrashBeforeWonBillsNothing(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	g := &wonGate{}
	g.fail.Store(true)
	cc.withJournalDisk(g.disk())
	cc.hotels["a"].mu.Lock()
	cc.hotels["a"].deleteFail = true // the process died: nothing deletes the room
	cc.hotels["a"].mu.Unlock()
	cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	g.fail.Store(false)
	cc.restartUp()
	for i := 0; i < 3; i++ {
		cc.sync("a")
		cc.step("a")
	}
	cc.b.mu.Lock()
	pr := cc.b.pool.hotel("a").rooms["sbx-1"]
	st := poolRoomState("")
	if pr != nil {
		st = pr.state
	}
	cc.b.mu.Unlock()
	if st != poolQuarantined || cc.ownerOf("a", "sbx-1") == "g1" || !cc.onHotel("a", "sbx-1") {
		t.Fatalf("the claimed room after the restart: %q, owner %q; want set aside, never adopted or deleted", st, cc.ownerOf("a", "sbx-1"))
	}
	time.Sleep(1100 * time.Millisecond)
	cc.sync("a")
	if got := billable(cc.readingsNow()); len(got) > 1 {
		t.Fatalf("billable runs %v, want at most one", got)
	}
	for run := range billable(cc.readingsNow()) {
		if strings.HasPrefix(run, "a.sbx-1") {
			t.Fatalf("the claimed room billed: %s", run)
		}
	}
}

// globSegments is every claim journal segment under stateDir.
func globSegments(stateDir string) ([]string, error) {
	return filepath.Glob(filepath.Join(stateDir, claimJournalDirName, "gen-*", "*.jsonl"))
}

// pollUntil waits up to 10 s for cond, from any goroutine.
func pollUntil(cond func() bool) {
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && !cond(); {
		time.Sleep(10 * time.Millisecond)
	}
}
