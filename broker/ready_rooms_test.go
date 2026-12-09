package main

// Tests of the claim path (AB#894 phase 2 PR 6; ready_rooms.go).
// Each hotel's receipts front is a claimFront over a fakePoolHotel, modelled
// on R's claim route (room-kit/room_receipts.py: handle_claim, claim_check,
// sign_claim). A restart loads the broker again in-process over the same
// state_dir and hotels.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

// claimFront is a hotel's receipts front with R's claim route. A claim or a
// delete of a room whose token another request holds is refused at once with
// 409 room_busy, never waited on, as R's Ledger.enter refuses it.
type claimFront struct {
	f       *fakePoolHotel
	mu      sync.Mutex
	locks   map[string]*sync.Mutex
	claimed map[string]frontClaim // stored answers, for the same id claiming again
	hold    map[string]chan struct{}
	refuse  map[string]string // room: the 409 code its claim gets
	drop    map[string]bool   // room: its next claim's connection breaks unanswered and the claim goes on
	delay   time.Duration     // every claim takes this long at the front
	claims  []string          // every claim body's room, in order
	paths   []string          // every request, "METHOD path"
	busy    []string          // every 409 room_busy, "METHOD path"
	// poolHeader: a claim answer also carries this X-Room-Pool-Receipt, as
	// a hotel that sends its own would ("": none).
	poolHeader string
	// signAs: a claim is answered and signed naming this sandbox id, not
	// the one the claim sent, as a front that mixed up its claims would
	// ("": the one sent).
	signAs string
}

type frontClaim struct {
	cid     string
	answer  []byte
	receipt []byte
}

func newClaimFront(f *fakePoolHotel) *claimFront {
	return &claimFront{f: f, locks: map[string]*sync.Mutex{}, claimed: map[string]frontClaim{}, hold: map[string]chan struct{}{}, refuse: map[string]string{}, drop: map[string]bool{}}
}

// roomBusy is R's refusal of a request for a room whose token another
// request holds (room_receipts.py Ledger.enter).
func (c *claimFront) roomBusy(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	c.busy = append(c.busy, r.Method+" "+r.URL.Path)
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(409)
	_, _ = w.Write(mustMarshal(map[string]any{"error": map[string]any{"code": "room_busy", "message": "this room is running another request"}}))
}

// busySeen counts the room_busy refusals of requests starting with prefix.
func (c *claimFront) busySeen(prefix string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, p := range c.busy {
		if strings.HasPrefix(p, prefix) {
			n++
		}
	}
	return n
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
	case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/v1/sandboxes/") && tail == "exec":
		c.f.mu.Lock()
		there := c.f.rooms[id] != nil
		c.f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !there {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":{"code":"sandbox_not_found"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"exit_code":0,"stdout":"ok\n","stderr":"","timed_out":false}`))
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/v1/sandboxes/") && tail == "":
		l := c.roomLock(id)
		if !l.TryLock() {
			c.roomBusy(w, r)
			return
		}
		defer l.Unlock()
		c.f.ServeHTTP(w, r)
	default:
		c.f.ServeHTTP(w, r)
	}
}

// claim is R's handle_claim: the exact body, claim_check, the lifetime call,
// the signed claim receipt, 200 with X-Room-Receipt.
func (c *claimFront) claim(w http.ResponseWriter, r *http.Request, room string) {
	gone := false // the connection broke: the claim goes on, its answer goes nowhere
	reply := func(status int, body []byte, receipt []byte) {
		if gone {
			return
		}
		if receipt != nil {
			w.Header().Set("X-Room-Receipt", base64.URLEncoding.EncodeToString(receipt))
		}
		c.mu.Lock()
		if c.poolHeader != "" {
			w.Header().Set("X-Room-Pool-Receipt", c.poolHeader)
		}
		c.mu.Unlock()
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
	if !l.TryLock() {
		c.roomBusy(w, r)
		return
	}
	defer l.Unlock()
	c.mu.Lock()
	c.claims = append(c.claims, room)
	held, hold, code, delay, drop := c.claimed[room], c.hold[room], c.refuse[room], c.delay, c.drop[room]
	delete(c.drop, room)
	signAs := c.signAs
	c.mu.Unlock()
	if drop {
		// R's handler runs on after its client is gone and keeps the room's
		// token until the claim ends.
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
		gone = true
	}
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
	time.Sleep(delay)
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
	if signAs != "" {
		cid = signAs
	}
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
			name = "crash before the save, cap 1: the retry gets 402 and keeps it; the first room is owned, usable and billable"
		}
		t.Run(name, func(t *testing.T) {
			cc := newClaimChain(t, []string{"a"}, 0, func(c *config) { c.Guests[0].Metered = true; c.UsageMeterEverySeconds = 1 })
			cc.setAllowance("g1", allowanceBody(1, map[bool]int{false: 5, true: 1}[capped]))
			first := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
			if first.status != 201 {
				t.Fatalf("cold create: %d %s", first.status, first.body)
			}
			firstRun := cc.runOf(roomIDOf(first)) // a cold room's run is its broker id
			cc.restartUp()                        // nothing saved since: client-state.json holds no answer for K
			cc.sync("a")
			again := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
			if !capped {
				if again.status != 201 || roomIDOf(again) == roomIDOf(first) {
					t.Fatalf("retry: %d %s, want today's second room", again.status, again.body)
				}
				secondRun := cc.runOf(roomIDOf(again))
				time.Sleep(1100 * time.Millisecond)
				cc.sync("a")
				rs := cc.readingsNow()
				if secondRun == firstRun || billedSeconds(rs, firstRun) < 1 || billedSeconds(rs, secondRun) < 1 {
					t.Fatalf("billed seconds %s %d, %s %d; want both rooms billed", firstRun, billedSeconds(rs, firstRun), secondRun, billedSeconds(rs, secondRun))
				}
				return
			}
			if again.status != 402 {
				t.Fatalf("retry at cap 1: %d %s, want 402", again.status, again.body)
			}
			if third := cc.create(context.Background(), "key1", "K", claimCreateBody("a")); third.status != 402 || !bytes.Equal(third.body, again.body) {
				t.Fatalf("the 402 is not the key's cached answer: %d %s", third.status, third.body)
			}
			if g := cc.ownerOf("a", strings.TrimPrefix(firstRun, "a.")); g != "g1" {
				t.Fatalf("the recovered room %s: owner %q, want g1", firstRun, g)
			}
			if st, doc := cc.as("key1", "POST", "/v1/sandboxes/"+firstRun+"/exec", false); st != 200 {
				t.Fatalf("an exec in the recovered room %s: %d %v, want 200", firstRun, st, doc)
			}
			time.Sleep(1100 * time.Millisecond)
			cc.sync("a")
			if n := billedSeconds(cc.readingsNow(), firstRun); n < 1 {
				t.Fatalf("the recovered room %s billed %d s, want it billed", firstRun, n)
			}
		})
	}
	// Today's cold path, pinned: the hotel lists the room at once and holds
	// the create's answer past hotelCreateTimeout. Syncs in between meter the
	// room as the guest's and write billable seconds; then the attempt fails,
	// and the request fails (one hotel) or succeeds on the other hotel. The
	// billable readings already written stay in the log as they were; from
	// the reap on, the run's readings say billable false (usage_meter.go).
	for _, elsewhere := range []bool{false, true} {
		name := "a cold answer held past the create timeout: its room bills first, then the request fails"
		if elsewhere {
			name = "a cold answer held past the create timeout: its room bills first, and the success on the other hotel keeps those charges"
		}
		t.Run(name, func(t *testing.T) {
			ids := []string{"a"}
			if elsewhere {
				ids = []string{"a", "b"}
			}
			cc := newClaimChain(t, ids, 0, func(c *config) { c.UsageMeterEverySeconds = 1 })
			old := hotelCreateTimeout
			hotelCreateTimeout = 3 * time.Second
			t.Cleanup(func() { hotelCreateTimeout = old })
			gate := make(chan struct{})
			var o sync.Once
			open := func() { o.Do(func() { close(gate) }) }
			t.Cleanup(open)
			for _, id := range ids {
				cc.hotels[id].mu.Lock()
				cc.hotels[id].createGate = gate
				cc.hotels[id].mu.Unlock()
			}
			done := make(chan claimReply, 1)
			go func() { done <- cc.create(context.Background(), "key1", "K", claimCreateBody("a")) }()
			first := ""
			waitFor(t, "the first cold create listed", func() bool {
				for _, id := range ids {
					if len(cc.hotels[id].creates()) > 0 {
						first = id
						return true
					}
				}
				return false
			})
			for _, id := range ids {
				if id != first {
					cc.hotels[id].mu.Lock()
					cc.hotels[id].createGate = nil
					cc.hotels[id].mu.Unlock()
				}
			}
			run := first + ".sbx-1"
			cc.sync(first) // the room is listed while its create waits: first sight
			time.Sleep(1100 * time.Millisecond)
			cc.sync(first)
			early := readingsOf(cc.readingsNow(), run)
			if billedSeconds(early, run) < 1 {
				t.Fatalf("readings of %s before the attempt failed: %+v, want billable seconds", run, early)
			}
			r := <-done
			open()
			cc.b.claimDeletes.Wait()
			for _, id := range ids {
				cc.sync(id)
			}
			after := readingsOf(cc.readingsNow(), run)
			for i, rd := range after {
				if i < len(early) && rd != early[i] {
					t.Fatalf("reading %d of %s changed: %+v, was %+v", i, run, rd, early[i])
				}
				if i >= len(early) && (rd.Billable == nil || *rd.Billable) {
					t.Fatalf("a reading of %s after the failed attempt: %+v, want today's billable false", run, rd)
				}
			}
			if len(after) <= len(early) || cc.ownerOf(first, "sbx-1") == "g1" {
				t.Fatalf("readings of %s after the failure %+v; owner %q; want the reap's not billable readings", run, after[len(early):], cc.ownerOf(first, "sbx-1"))
			}
			if !elsewhere {
				if r.status != 502 || r.code() != "hotel_unreachable" {
					t.Fatalf("one hotel: answer %d %s, want today's 502 hotel_unreachable", r.status, r.body)
				}
				return
			}
			other := map[string]string{"a": "b", "b": "a"}[first]
			if r.status != 201 || !strings.HasPrefix(cc.runOf(roomIDOf(r)), other+".") {
				t.Fatalf("answer %d %s, want 201 on hotel %s", r.status, r.body, other)
			}
		})
	}
	t.Run("a save holds the 201 without its UUID mapping: the room gets a new UUID and is found by listing", func(t *testing.T) {
		cc := newClaimChain(t, []string{"a"}, 0, nil)
		first := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
		uuid := roomIDOf(first)
		bid := cc.runOf(uuid)
		if first.status != 201 || bid == "" {
			t.Fatalf("cold create: %d %s", first.status, first.body)
		}
		if err := cc.b.saveCompat(); err != nil {
			t.Fatal(err)
		}
		dropSavedUUID(t, cc.stateDir, uuid)
		cc.restartUp()
		cc.sync("a")
		again := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
		if again.status != 201 || !bytes.Equal(again.body, first.body) {
			t.Fatalf("replay: %d %s, want the saved 201", again.status, again.body)
		}
		if st, doc := cc.as("key1", "GET", "/v1/sandboxes/"+uuid, true); st != 404 {
			t.Fatalf("GET of the saved UUID %s: %d %v, want 404", uuid, st, doc)
		}
		_, doc := cc.as("key1", "GET", "/v1/sandboxes", true)
		found := ""
		for id, s := range listIDs(doc) {
			if labelsOf(s)["job"] == "a" {
				found = id
			}
		}
		cc.b.mu.Lock()
		rm := cc.b.byUUID[found]
		cc.b.mu.Unlock()
		if found == "" || found == uuid || rm == nil || rm.id != bid {
			t.Fatalf("listing: %v; want room %s under a new UUID", listIDs(doc), bid)
		}
		if n := len(cc.hotels["a"].creates()); n != 1 {
			t.Fatalf("%d hotel creates, want 1", n)
		}
	})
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

// billedSeconds is the most seconds a billable reading of run carries, -1
// if none.
func billedSeconds(rs []usageReading, run string) int64 {
	n := int64(-1)
	for _, r := range rs {
		if r.Run == run && r.Billable == nil && r.Seconds > n {
			n = r.Seconds
		}
	}
	return n
}

// runOf is the run id of the room with compat id uuid, "" if none.
func (cc *claimChain) runOf(uuid string) string {
	cc.b.mu.Lock()
	defer cc.b.mu.Unlock()
	if rm := cc.b.byUUID[uuid]; rm != nil {
		return rm.runID()
	}
	return ""
}

// dropSavedUUID removes compat id uuid from the saved client state, as a
// save that holds the answer and not yet the mapping.
func dropSavedUUID(t *testing.T, stateDir, uuid string) {
	t.Helper()
	path := filepath.Join(stateDir, stateFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	uuids, _ := doc["uuids"].(map[string]any)
	if _, ok := uuids[uuid]; !ok {
		t.Fatalf("the save holds no mapping of %s: %v", uuid, uuids)
	}
	delete(uuids, uuid)
	raw, _ = json.Marshal(doc)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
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
				// The revoke's cleanup lets the room go at the hotel GET's 404 (PR 7).
				waitFor(t, "the revoked room let go", func() bool { return cc.ownerOf("a", "sbx-1") != "g1" })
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
	<-hold // the first attempt's claim ends at its front
	cc.b.claimDeletes.Wait()
	if first == "" || !cc.deleteStaleNow(first, "sbx-1") {
		t.Fatalf("the late success's room on hotel %q is still there", first)
	}
	if g := cc.ownerOf(first, "sbx-1"); g == "g1" {
		t.Fatal("the superseded room is g1's")
	}
	for run := range billable(cc.readingsNow()) {
		if run != roomIDOf(r) {
			t.Fatalf("run %s billable; only the winner %s may be", run, roomIDOf(r))
		}
	}
}

// deleteStaleNow runs hotel id's pool steps, each with the next delete of
// its stale rooms due at once, until room hid is gone from the hotel or 5 s
// pass, and reports whether it is gone.
func (cc *claimChain) deleteStaleNow(id, hid string) bool {
	for end := time.Now().Add(5 * time.Second); cc.onHotel(id, hid) && time.Now().Before(end); {
		cc.b.mu.Lock()
		for _, pr := range cc.b.pool.hotel(id).rooms {
			if pr.state == poolStale {
				pr.retryAt = time.Time{}
			}
		}
		cc.b.mu.Unlock()
		cc.step(id)
		time.Sleep(20 * time.Millisecond)
	}
	return !cc.onHotel(id, hid)
}

// closeOnCleanup closes ch at the end of the test unless it is closed: a
// held claim never keeps the front's server from closing.
func closeOnCleanup(t *testing.T, ch chan struct{}) func() {
	var o sync.Once
	f := func() { o.Do(func() { close(ch) }) }
	t.Cleanup(f)
	return f
}

// The attempt gives up while its claim still runs at the front, and the
// front refuses the room's delete with 409 room_busy, as R does while the
// claim holds the room's token. The room is not forgotten: it is held as
// stale for the pool manager, which deletes it once the claim has ended.
func TestLostClaimRoomBusyIsDeletedLater(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	old := claimAttemptDeadline
	claimAttemptDeadline = 300 * time.Millisecond
	t.Cleanup(func() { claimAttemptDeadline = old })
	fr := cc.fronts["a"]
	hold := make(chan struct{})
	release := closeOnCleanup(t, hold)
	fr.hold["sbx-1"] = hold
	r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	if r.status != 201 || cc.ownerOf("a", "sbx-1") == "g1" {
		t.Fatalf("answer %d %s, owner of the claimed room %q; want a cold 201", r.status, r.body, cc.ownerOf("a", "sbx-1"))
	}
	cc.b.claimDeletes.Wait()
	if n := fr.busySeen("DELETE /v1/sandboxes/sbx-1"); n == 0 {
		t.Fatal("the lost room's delete was never refused room_busy: the case did not run")
	}
	cc.b.mu.Lock()
	pr := cc.b.pool.hotel("a").rooms["sbx-1"]
	state, next := poolRoomState("gone from the pool"), time.Duration(0)
	if pr != nil {
		state, next = pr.state, time.Until(pr.retryAt)
	}
	cc.b.mu.Unlock()
	if state != poolStale || next > poolRetryFirst {
		t.Fatalf("after room_busy the lost room is %q, next delete in %s; want stale, tried again within %s", state, next, poolRetryFirst)
	}
	release() // the claim ends at the front, for the lost attempt
	if !cc.deleteStaleNow("a", "sbx-1") {
		t.Fatal("the lost claim room is still on the hotel after the pool manager's retries")
	}
	if cc.ownerOf("a", "sbx-1") == "g1" {
		t.Fatal("the lost claim room became g1's")
	}
}

// The claim's connection breaks after the front took the claim; the resend
// finds the room's token held by that same claim and gets 409 room_busy. The
// claim still ends at the front for this attempt, so the room is deleted,
// never only set aside.
func TestClaimResendRoomBusyDeletesTheRoom(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	fr := cc.fronts["a"]
	hold := make(chan struct{})
	release := closeOnCleanup(t, hold)
	fr.drop["sbx-1"], fr.hold["sbx-1"] = true, hold
	r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	if r.status != 201 || cc.ownerOf("a", "sbx-1") == "g1" {
		t.Fatalf("answer %d %s, owner of the claimed room %q; want a cold 201", r.status, r.body, cc.ownerOf("a", "sbx-1"))
	}
	if n := fr.busySeen("POST /v1/sandboxes/sbx-1/claim"); n == 0 {
		t.Fatal("the resend was never refused room_busy: the case did not run")
	}
	cc.b.claimDeletes.Wait()
	release() // the first send's claim ends at the front, for this attempt
	if !cc.deleteStaleNow("a", "sbx-1") {
		t.Fatal("the room claimed for the lost attempt is still on the hotel")
	}
}

// The claimed run's first reading is not durable in time: the client gets
// 503 and the run is billed nothing, also with usage_meter_min_second on,
// which rounds a billable ended reading up to 1 s.
func TestFirstReadingNotDurableBillsNothing(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, func(c *config) { c.UsageMeterMinSecond = true })
	old := claimWonWait
	claimWonWait = time.Second
	t.Cleanup(func() { claimWonWait = old })
	arm, release := holdUsageWrites(t, cc.b)
	arm()
	r := cc.create(context.Background(), "key1", "K", claimCreateBody("a"))
	release()
	if r.status != 503 {
		t.Fatalf("answer %d %s, want 503", r.status, r.body)
	}
	fr := cc.fronts["a"]
	fr.mu.Lock()
	run := fr.claimed["sbx-1"].cid
	fr.mu.Unlock()
	rs := cc.readingsNow()
	if run == "" || len(readingsOf(rs, run)) == 0 {
		t.Fatalf("no reading of the claimed run %q: the case did not run", run)
	}
	if n := billedSeconds(rs, run); n > 0 {
		t.Fatalf("the 503's run %s is billed %d s; want 0: %+v", run, n, readingsOf(rs, run))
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
	cc := newClaimChain(t, []string{"a", "b"}, 3, nil)
	cc.fronts["a"].restart()
	// Make hotel a the first choice: it holds more ready rooms. Hotel b keeps
	// two, above the reserve (25% of 6) once a's are stale.
	cc.b.mu.Lock()
	for _, pr := range cc.b.pool.hotel("b").rooms {
		if pr.hid == "sbx-3" {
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

// setAside sets hotel id's pool rooms hids aside: placement sees fewer ready
// rooms there.
func (cc *claimChain) setAside(id string, hids ...string) {
	cc.b.mu.Lock()
	defer cc.b.mu.Unlock()
	for _, hid := range hids {
		if pr := cc.b.pool.hotel(id).rooms[hid]; pr != nil {
			pr.state = poolQuarantined
		}
	}
}

func (cc *claimChain) claimsOn(id string) int { return len(cc.claimedRooms(id)) }

// hotelOf is the hotel of the room a 201 answered, "" if none.
func (cc *claimChain) hotelOf(r claimReply) string {
	cc.b.mu.Lock()
	defer cc.b.mu.Unlock()
	if rm := cc.b.byUUID[roomIDOf(r)]; rm != nil {
		return rm.h.cfg.ID
	}
	return ""
}

// hotelCreates is the number of creates the hotels ids received.
func (cc *claimChain) hotelCreates(ids ...string) int {
	n := 0
	for _, id := range ids {
		n += len(cc.hotels[id].creates())
	}
	return n
}

// call sends one request as a guest key; compat: as the ComputeSDK provider.
func (cc *claimChain) call(key, method, path string, compat bool, body any) claimReply {
	cc.t.Helper()
	var rd io.Reader = http.NoBody
	if body != nil {
		rd = bytes.NewReader(mustMarshal(body))
	}
	req, _ := http.NewRequest(method, cc.srv.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	if compat {
		req.Header.Set("User-Agent", "computesdk-cathedral/1.0")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cc.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return claimReply{resp.StatusCode, resp.Header, raw}
}

// Placement (design 6.6): a claim goes only to a hotel the create could use
// cold, one the guest may use and admissible now, even when another hotel
// holds more ready rooms; with none left there, the create goes cold.
func TestClaimRespectsTheGuestsHotels(t *testing.T) {
	cc := newClaimChain(t, []string{"a", "b", "c"}, 2, func(c *config) { c.Guests[0].Hotels = []string{"a", "b"} })
	cc.setAside("b", "sbx-2") // ready rooms: a 2, b 1, c 2
	h := cc.b.hotelByID("a")
	h.cfgMu.Lock()
	h.cfg.Drain = true // a: the guest's, not admissible
	h.cfgMu.Unlock()
	creates := cc.hotelCreates("a", "b", "c")
	r := cc.create(context.Background(), "key1", "K1", claimCreateBody("a"))
	if r.status != 201 || cc.hotelOf(r) != "b" || cc.claimsOn("b") != 1 || cc.claimsOn("a")+cc.claimsOn("c") != 0 {
		t.Fatalf("answer %d %s on %q; claims a %d, b %d, c %d; want one claim on b", r.status, r.body, cc.hotelOf(r), cc.claimsOn("a"), cc.claimsOn("b"), cc.claimsOn("c"))
	}
	r = cc.create(context.Background(), "key1", "K2", claimCreateBody("a"))
	if r.status != 201 || cc.hotelOf(r) != "b" || cc.claimsOn("a")+cc.claimsOn("b")+cc.claimsOn("c") != 1 || cc.hotelCreates("a", "b", "c") != creates+1 {
		t.Fatalf("no ready room on b: answer %d %s on %q, %d claims, %d cold creates; want cold on b", r.status, r.body, cc.hotelOf(r),
			cc.claimsOn("a")+cc.claimsOn("b")+cc.claimsOn("c"), cc.hotelCreates("a", "b", "c")-creates)
	}
}

// 100 creates at once over 2 hotels with 100 ready rooms each and claims
// that take 300 ms: at most 40 claims in flight per hotel, the rest wait in
// the hotel's FIFO queue, and every create is a claim.
func TestClaimsQueuePastFortyInFlight(t *testing.T) {
	cc := newClaimChain(t, []string{"a", "b"}, 100, nil)
	for _, id := range []string{"a", "b"} {
		cc.fronts[id].delay = 300 * time.Millisecond
	}
	creates := cc.hotelCreates("a", "b")
	var peak, queued atomic.Int64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
			cc.b.mu.Lock()
			for _, id := range []string{"a", "b"} {
				ph := cc.b.pool.hotel(id)
				if n := int64(ph.claims); n > peak.Load() {
					peak.Store(n)
				}
				if n := int64(len(ph.claimQueue)); n > queued.Load() {
					queued.Store(n)
				}
			}
			cc.b.mu.Unlock()
		}
	}()
	replies := make([]claimReply, 100)
	var wg sync.WaitGroup
	for i := range replies {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			replies[i] = cc.create(context.Background(), "key1", fmt.Sprintf("K%d", i), claimCreateBody("a"))
		}(i)
	}
	wg.Wait()
	close(stop)
	<-sampled
	ok := 0
	for _, r := range replies {
		if r.status == 201 {
			ok++
		}
	}
	claimed, cold := cc.claimsOn("a")+cc.claimsOn("b"), cc.hotelCreates("a", "b")-creates
	if ok != 100 || claimed != 100 || cold != 0 || peak.Load() > int64(claimInFlightMax) || queued.Load() == 0 {
		t.Fatalf("%d of 100 answered 201, %d claimed, %d cold; peak %d claims in flight on a hotel, longest queue %d; want 100, 100, 0, at most %d, some queued",
			ok, claimed, cold, peak.Load(), queued.Load(), claimInFlightMax)
	}
}

// The share (design 6.2): at or below the reserve (25% of the target) a
// guest whose own recent claims reach 25% of the target goes cold, never
// refused, and another guest still claims the reserve.
func TestShareKeepsTheReserve(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 4, func(c *config) { c.Guests[1].ReadyRooms = true })
	for i := 1; i <= 3; i++ { // 4, 3 and 2 ready: above the reserve of 1
		if r := cc.create(context.Background(), "key1", fmt.Sprintf("K%d", i), claimCreateBody("a")); r.status != 201 || cc.claimsOn("a") != i {
			t.Fatalf("claim %d of g1: %d %s, %d claims", i, r.status, r.body, cc.claimsOn("a"))
		}
	}
	creates := cc.hotelCreates("a")
	r := cc.create(context.Background(), "key1", "K4", claimCreateBody("a"))
	if r.status != 201 || cc.claimsOn("a") != 3 || cc.hotelCreates("a") != creates+1 || cc.counts("a").ready != 1 {
		t.Fatalf("g1 at the reserve: %d %s, %d claims, %d cold creates, %d ready; want a cold 201 and the reserve kept",
			r.status, r.body, cc.claimsOn("a"), cc.hotelCreates("a")-creates, cc.counts("a").ready)
	}
	r = cc.create(context.Background(), "key2", "K5", claimCreateBody("a"))
	if r.status != 201 || cc.claimsOn("a") != 4 || cc.hotelCreates("a") != creates+1 || cc.ownerOf("a", cc.claimedRooms("a")[3]) != "g2" {
		t.Fatalf("g2 at the reserve: %d %s, %d claims, %d cold creates; want g2 to claim the reserve room", r.status, r.body, cc.claimsOn("a"), cc.hotelCreates("a")-creates)
	}
}

// A claimed room keeps deny_all (design 5): a network change or an expose
// answers 409 ready_room_network_fixed, on the compat and the native routes,
// and never reaches the hotel. A cold room's network change goes on as today.
// Spec 2a (Fred, 3 Dec: egress off only on the customer's request): a claimed
// room's network changes like any room's, on both doors; expose stays
// refused with 409 ready_room_network_fixed (Toby).
func TestClaimedRoomTakesNetworkChangesAndRefusesExpose(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	claimed := cc.create(context.Background(), "key1", "K1", claimCreateBody("a"))
	if claimed.status != 201 || cc.claimsOn("a") != 1 {
		t.Fatalf("claim: %d %s", claimed.status, claimed.body)
	}
	hid := cc.claimedRooms("a")[0]
	bid := "a." + hid
	allow := map[string]any{"mode": "allowlist", "allow": []string{"pypi.org"}}
	for _, c := range []struct {
		method, path string
		compat       bool
		body         any
	}{
		{"PUT", "/v1/sandboxes/" + roomIDOf(claimed) + "/network", true, allow},
		{"PUT", "/v1/sandboxes/" + bid + "/network", false, allow},
		{"POST", "/v1/sandboxes/" + bid + "/network", false, allow},
		{"PATCH", "/v1/sandboxes/" + bid + "/network", false, allow},
	} {
		if r := cc.call("key1", c.method, c.path, c.compat, c.body); r.status != 200 {
			t.Fatalf("%s %s: %d %s, want the change passed to the hotel", c.method, c.path, r.status, r.body)
		}
	}
	n := 0
	for _, p := range []string{"PUT", "POST", "PATCH"} {
		n += cc.fronts["a"].seen(p + " /v1/sandboxes/" + hid + "/network")
	}
	if n != 4 {
		t.Fatalf("%d network calls reached the hotel for the claimed room, want 4", n)
	}
	if r := cc.call("key1", "POST", "/v1/sandboxes/"+bid+"/expose", false, map[string]any{"port": 8080}); r.status != 409 || r.code() != "ready_room_network_fixed" {
		t.Fatalf("expose: %d %s, want 409 ready_room_network_fixed", r.status, r.body)
	}
	if n := cc.fronts["a"].seen("POST /v1/sandboxes/" + hid + "/expose"); n != 0 {
		t.Fatalf("%d expose calls reached the hotel for the claimed room", n)
	}
	if r := cc.call("key1", "GET", "/v1/sandboxes/"+bid+"/network", false, nil); r.code() == "ready_room_network_fixed" {
		t.Fatalf("a GET of the claimed room's network was refused: %d %s", r.status, r.body)
	}
	cold := cc.create(context.Background(), "key1", "K2", claimCreateBody("a")) // no ready room left
	coldBid := cc.runOf(roomIDOf(cold))
	if cold.status != 201 || cc.claimsOn("a") != 1 || coldBid == "" {
		t.Fatalf("cold create: %d %s", cold.status, cold.body)
	}
	coldHid := strings.TrimPrefix(coldBid, "a.")
	if r := cc.call("key1", "PUT", "/v1/sandboxes/"+coldBid+"/network", false, allow); r.code() == "ready_room_network_fixed" || cc.fronts["a"].seen("PUT /v1/sandboxes/"+coldHid+"/network") != 1 {
		t.Fatalf("the cold room's network change: %d %s, %d hotel calls; want it passed to the hotel as today", r.status, r.body, cc.fronts["a"].seen("PUT /v1/sandboxes/"+coldHid+"/network"))
	}
}

// A front with a bulk delete waiting refuses a new claim with
// pool_bulk_delete_busy: the room is ready again, never deleted, the claim
// goes to another hotel, and the busy hotel is skipped for 1 s.
func TestClaimSkipsABulkDeleteBusyFront(t *testing.T) {
	cc := newClaimChain(t, []string{"a", "b"}, 3, nil)
	cc.setAside("b", "sbx-3") // ready rooms: a 3, b 2: a is first
	for _, hid := range []string{"sbx-1", "sbx-2", "sbx-3"} {
		cc.fronts["a"].refuse[hid] = "pool_bulk_delete_busy"
	}
	r := cc.create(context.Background(), "key1", "K1", claimCreateBody("a"))
	busyAt := time.Now()
	cc.b.claimDeletes.Wait()
	if r.status != 201 || cc.hotelOf(r) != "b" || cc.claimsOn("a") != 1 || cc.counts("a").ready != 3 || len(cc.hotels["a"].roomDeletes()) != 0 {
		t.Fatalf("answer %d %s on %q; a: %d claims, %d ready, %d deletes; want the claim on b and a's room ready again",
			r.status, r.body, cc.hotelOf(r), cc.claimsOn("a"), cc.counts("a").ready, len(cc.hotels["a"].roomDeletes()))
	}
	r = cc.create(context.Background(), "key1", "K2", claimCreateBody("a"))
	if time.Since(busyAt) >= claimBusySkip {
		t.Skip("the second create came after the skip ended; the box is too slow for this timing")
	}
	if r.status != 201 || cc.hotelOf(r) != "b" || cc.claimsOn("a") != 1 {
		t.Fatalf("inside the skip: %d %s on %q, %d claims on a; want b and no claim on a", r.status, r.body, cc.hotelOf(r), cc.claimsOn("a"))
	}
	cc.fronts["a"].mu.Lock()
	cc.fronts["a"].refuse = map[string]string{}
	cc.fronts["a"].mu.Unlock()
	time.Sleep(claimBusySkip - time.Since(busyAt) + 100*time.Millisecond)
	r = cc.create(context.Background(), "key1", "K3", claimCreateBody("a"))
	if r.status != 201 || cc.hotelOf(r) != "a" || cc.claimsOn("a") != 2 {
		t.Fatalf("after the skip: %d %s on %q, %d claims on a; want a claim on a", r.status, r.body, cc.hotelOf(r), cc.claimsOn("a"))
	}
}

// A queued claim never waits for a slot past its create's deadline
// (create_timeout_seconds; Reviewbot on #898, Codex P2 at ready_rooms.go:462):
// with every slot taken, a deadline 150 ms away ends the wait at it, not at
// claimQueueWait, and a deadline already passed ends it at once. Either way
// the claim leaves the queue. A free slot still wins over a passed deadline,
// as in waitSlot.
func TestClaimSlotWaitEndsAtTheCreateDeadline(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, nil)
	b, h := cc.b, cc.b.hotelByID("a")
	b.mu.Lock()
	ph := b.pool.hotel("a")
	ph.claims = claimInFlightMax
	b.mu.Unlock()
	for _, c := range []struct {
		name   string
		in     time.Duration
		within time.Duration
	}{{"150 ms away", 150 * time.Millisecond, 2 * time.Second}, {"passed", -time.Second, 100 * time.Millisecond}} {
		start := time.Now()
		got := b.claimSlot(context.Background(), h, start.Add(c.in))
		took := time.Since(start)
		b.mu.Lock()
		queued := len(ph.claimQueue)
		b.mu.Unlock()
		if got || took > c.within || queued != 0 {
			t.Fatalf("deadline %s: slot %v after %s, %d still queued; want no slot within %s, none queued", c.name, got, took, queued, c.within)
		}
	}
	b.mu.Lock()
	ph.claims = 0
	b.mu.Unlock()
	if !b.claimSlot(context.Background(), h, time.Now().Add(-time.Second)) {
		t.Fatal("a free slot lost to a passed deadline")
	}
	b.poolClaimEnd(h)
}

// benchClaimBroker builds an in-memory broker with a mixed 6-hotel fleet:
// 2 eligible hotels (each holding readyPerEligible ready rooms of a start key)
// and 4 ineligible hotels (2 const/reserved, 1 without pool_start, 1 disk-stopped).
func benchClaimBroker(readyPerEligible int) (*broker, *guestState, *poolKey) {
	now := time.Now()
	img := nodeImage()
	k := &poolKey{name: "bench-desk", image: img, start: "image"}
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	binding := strings.Repeat("b", 64)
	meas := strings.Repeat("ab", 48)
	amd := map[string]any{"product": "Genoa"}
	highDisk := 85.0

	makeHotel := func(id, reserved string, poolStart int32, diskPct *float64, ready int) (*hotel, *poolHotel) {
		h := &hotel{
			cfg:    hotelConfig{ID: id, Name: id, Sealed: true, ReservedFor: reserved},
			ok:     true,
			listOK: true,
			slots:  100,
			rooms:  map[string]*room{},
			warm:   map[string]bool{img: true},
			adm: admission{
				attestedAt:  now,
				checkedAt:   now,
				measurement: meas,
				bindingSHA:  binding,
				amd:         amd,
				amdBinding:  binding,
				receiptKey:  pub,
			},
			roomDataPct: diskPct,
		}
		h.poolStart.Store(poolStart)
		ph := &poolHotel{
			rooms:    map[string]*poolRoom{},
			creating: map[string]int{},
			started:  map[*room]time.Time{},
			listed:   true,
			diskStop: diskPct != nil && *diskPct >= poolDiskFullPct,
		}
		for i := 0; i < ready; i++ {
			hid := fmt.Sprintf("sbx-%d", i+1)
			h.rooms[hid] = &room{h: h, hid: hid, id: id + "." + hid, guest: poolGuestID, state: stRunning, listedState: "running"}
			ph.rooms[hid] = &poolRoom{hid: hid, key: k.name, state: poolReady, proven: true, since: now.Add(-time.Duration(ready-i) * time.Second)}
		}
		return h, ph
	}

	b := &broker{
		cfg: config{SealedMeasurements: []string{meas}},
		pool: &readyRooms{
			keys:         []poolKey{*k},
			journalState: "complete",
			recentClaims: map[string][]time.Time{},
			settings: readyRoomsSettings{
				PerHotel:     map[string]int{k.name: 8},
				ReserveShare: 0.25,
			},
			hotels: map[string]*poolHotel{},
		},
	}
	specs := []struct {
		id       string
		reserved string
		pstart   int32
		diskPct  *float64
		ready    int
	}{
		{"sea-1", "", 1, nil, readyPerEligible},
		{"sea-2", "", 1, nil, readyPerEligible},
		{"nc-sealed", "const", 1, nil, 0},
		{"chi-sealed", "const", 1, nil, 0},
		{"old-1", "", 0, nil, 0},
		{"full-1", "", 1, &highDisk, 0},
	}
	hs := &hotelSet{list: make([]*hotel, 0, len(specs)), byID: make(map[string]*hotel, len(specs))}
	for _, s := range specs {
		h, ph := makeHotel(s.id, s.reserved, s.pstart, s.diskPct, s.ready)
		hs.list = append(hs.list, h)
		hs.byID[s.id] = h
		b.pool.hotels[s.id] = ph
	}
	b.hset.Store(hs)
	g := &guestState{cfg: guestConfig{ID: "g1"}, limits: guestLimits{ReadyRooms: true}}
	return b, g, k
}

func BenchmarkClaimShareAllowsLocked(b *testing.B) {
	b.Run("above_reserve", func(b *testing.B) {
		br, g, k := benchClaimBroker(8)
		now := time.Now()
		br.mu.Lock()
		defer br.mu.Unlock()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if !br.claimShareAllowsLocked(g, k, now) {
				b.Fatal("expected claim share to allow")
			}
		}
	})
	b.Run("at_reserve", func(b *testing.B) {
		br, g, k := benchClaimBroker(2) // 4 ready total across 2 eligible hotels (target 16, reserve 4)
		now := time.Now()
		br.mu.Lock()
		defer br.mu.Unlock()
		br.pool.recentClaims[g.cfg.ID+"|"+k.name] = []time.Time{now.Add(-time.Second)}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if !br.claimShareAllowsLocked(g, k, now) {
				b.Fatal("expected claim share to allow")
			}
		}
	})
}

func BenchmarkTakeReadyRoom(b *testing.B) {
	br, g, k := benchClaimBroker(8)
	gk := g.cfg.ID + "|" + k.name
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		take := br.takeReadyRoom(g, k, placement{}, nil, false)
		if take == nil {
			b.Fatal("expected ready room")
		}
		br.mu.Lock()
		if ph := br.pool.hotels[take.h.cfg.ID]; ph != nil {
			if pr := ph.rooms[take.hid]; pr != nil {
				pr.state, pr.why = poolReady, ""
			}
		}
		br.pool.recentClaims[gk] = br.pool.recentClaims[gk][:0]
		br.mu.Unlock()
	}
}

// newShareTestBroker builds an in-memory broker with hotels configured by specs
// for claimShareAllowsLocked and takeReadyRoom tests.
type shareTestHotelSpec struct {
	id         string
	reserved   string
	miner      string
	drain      bool
	poolStart  int32
	warm       bool
	listed     bool
	full       bool
	diskPct    *float64
	stopPct    *float64
	diskStop   bool
	capZero    bool
	usedSlots  int
	readyRooms int
}

func newShareTestBroker(k *poolKey, perHotel int, specs []shareTestHotelSpec) (*broker, *guestState, *guestState) {
	now := time.Now()
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	binding := strings.Repeat("b", 64)
	meas := strings.Repeat("ab", 48)
	amd := map[string]any{"product": "Genoa"}

	b := &broker{
		cfg: config{SealedMeasurements: []string{meas}},
		pool: &readyRooms{
			keys:         []poolKey{*k},
			journalState: "complete",
			recentClaims: map[string][]time.Time{},
			settings: readyRoomsSettings{
				PerHotel:     map[string]int{k.name: perHotel},
				ReserveShare: 0.25,
			},
			hotels: map[string]*poolHotel{},
		},
	}
	hs := &hotelSet{list: make([]*hotel, 0, len(specs)), byID: make(map[string]*hotel, len(specs))}
	for _, s := range specs {
		hc := hotelConfig{
			ID:              s.id,
			Name:            s.id,
			Sealed:          true,
			ReservedFor:     s.reserved,
			MinerHotkey:     s.miner,
			Drain:           s.drain,
			PoolStopUsedPct: s.stopPct,
		}
		if s.capZero {
			hc.ReadyRoomsCap = map[string]int{k.name: 0}
		}
		h := &hotel{
			cfg:         hc,
			ok:          true,
			listOK:      true,
			slots:       100,
			rooms:       map[string]*room{},
			warm:        map[string]bool{k.image: s.warm},
			roomDataPct: s.diskPct,
			adm: admission{
				attestedAt:  now,
				checkedAt:   now,
				measurement: meas,
				bindingSHA:  binding,
				amd:         amd,
				amdBinding:  binding,
				receiptKey:  pub,
			},
		}
		h.poolStart.Store(s.poolStart)
		ph := &poolHotel{
			rooms:    map[string]*poolRoom{},
			creating: map[string]int{},
			started:  map[*room]time.Time{},
			listed:   s.listed,
			full:     s.full,
			diskStop: s.diskStop,
		}
		for i := 0; i < s.usedSlots; i++ {
			cid := fmt.Sprintf("cust-%d", i+1)
			h.rooms[cid] = &room{h: h, hid: cid, id: s.id + "." + cid, guest: "other", state: stRunning, listedState: "running"}
		}
		for i := 0; i < s.readyRooms; i++ {
			hid := fmt.Sprintf("sbx-%d", i+1)
			h.rooms[hid] = &room{h: h, hid: hid, id: s.id + "." + hid, guest: poolGuestID, state: stRunning, listedState: "running"}
			ph.rooms[hid] = &poolRoom{hid: hid, key: k.name, state: poolReady, proven: true, since: now.Add(-time.Duration(s.readyRooms-i) * time.Second)}
		}
		hs.list = append(hs.list, h)
		hs.byID[s.id] = h
		b.pool.hotels[s.id] = ph
	}
	b.hset.Store(hs)
	g1 := &guestState{cfg: guestConfig{ID: "g1"}, limits: guestLimits{ReadyRooms: true}}
	g2 := &guestState{cfg: guestConfig{ID: "g2"}, limits: guestLimits{ReadyRooms: true}}
	return b, g1, g2
}

// Ineligible hotels (const/reserved, no pool_start, cold image, disk-stopped,
// guest-disallowed, cap=0, drained, miner, unlisted, <10% free slots, or
// quarantine-full) must never inflate target in claimShareAllowsLocked.
func TestClaimShareExcludesIneligibleHotels(t *testing.T) {
	img := nodeImage()
	startKey := &poolKey{name: "desk", image: img, start: "image"}
	highDisk := 85.0
	hystPct := 72.0
	stopLine := 75.0

	eligibleA := func(ready int) shareTestHotelSpec {
		return shareTestHotelSpec{id: "a", poolStart: 1, warm: true, listed: true, readyRooms: ready}
	}
	makeIneligible := func(edit func(s *shareTestHotelSpec)) []shareTestHotelSpec {
		out := make([]shareTestHotelSpec, 0, 5)
		out = append(out, eligibleA(2)) // 2 of target 4 = 50%, above 25% reserve (1)
		for i := 1; i <= 4; i++ {
			s := shareTestHotelSpec{id: fmt.Sprintf("b%d", i), poolStart: 1, warm: true, listed: true}
			edit(&s)
			out = append(out, s)
		}
		return out
	}

	cases := []struct {
		name         string
		specs        []shareTestHotelSpec
		editGuest    func(g *guestState)
		checkBlocked bool // also check g1 is blocked once a drops to 1 ready
	}{
		{
			name:         "const or reserved for another guest",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.reserved = "const" }),
			checkBlocked: true,
		},
		{
			name:         "reserved for the claiming guest itself",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.reserved = "g1" }),
			checkBlocked: true,
		},
		{
			name:         "no pool_start for start key",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.poolStart = 0 }),
			checkBlocked: true,
		},
		{
			name:         "cold image",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.warm = false }),
			checkBlocked: true,
		},
		{
			name:         "disk stop above default 80 pct",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.diskPct = &highDisk }),
			checkBlocked: true,
		},
		{
			name: "disk stop hysteresis band",
			specs: makeIneligible(func(s *shareTestHotelSpec) {
				s.stopPct = &stopLine
				s.diskPct = &hystPct
				s.diskStop = true
			}),
			checkBlocked: true,
		},
		{
			name:         "guest hotel allowlist disallows b1..b4",
			specs:        makeIneligible(func(s *shareTestHotelSpec) {}),
			editGuest:    func(g *guestState) { g.limits.Hotels = []string{"a"} },
			checkBlocked: true,
		},
		{
			name:         "ready_rooms_cap zero",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.capZero = true }),
			checkBlocked: true,
		},
		{
			name:         "drained hotel",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.drain = true }),
			checkBlocked: true,
		},
		{
			name:         "miner hotel",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.miner = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY" }),
			checkBlocked: true,
		},
		{
			name:         "unlisted hotel",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.listed = false }),
			checkBlocked: true,
		},
		{
			name:         "under 10 pct free slots",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.usedSlots = 92 }),
			checkBlocked: true,
		},
		{
			name:         "quarantine full",
			specs:        makeIneligible(func(s *shareTestHotelSpec) { s.full = true }),
			checkBlocked: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, g1, g2 := newShareTestBroker(startKey, 4, tc.specs)
			if tc.editGuest != nil {
				tc.editGuest(g1)
				tc.editGuest(g2)
			}
			now := time.Now()
			gk := g1.cfg.ID + "|" + startKey.name
			// 5 recent claims: would exceed 25% of inflated target 20 (5.0),
			// and exceeds 25% of true target 4 (1.0).
			b.mu.Lock()
			for i := 0; i < 5; i++ {
				b.pool.recentClaims[gk] = append(b.pool.recentClaims[gk], now.Add(-time.Second))
			}
			allowedAbove := b.claimShareAllowsLocked(g1, startKey, now)
			b.mu.Unlock()
			if !allowedAbove {
				t.Fatalf("with 2 ready on eligible hotel a (target 4, reserve 1) and 4 ineligible hotels: claimShareAllowsLocked=false, want true")
			}

			// Taking a ready room succeeds and drops a from 2 to 1 ready (at the reserve).
			take := b.takeReadyRoom(g1, startKey, placement{}, nil, false)
			if take == nil || take.h.cfg.ID != "a" {
				t.Fatalf("takeReadyRoom above reserve = %+v, want room on hotel a", take)
			}

			if tc.checkBlocked {
				// Now a holds 1 ready room (== 25% of target 4): g1 (recent>=1) must go cold, g2 (recent=0) claims.
				b.mu.Lock()
				allowedG1 := b.claimShareAllowsLocked(g1, startKey, now)
				allowedG2 := b.claimShareAllowsLocked(g2, startKey, now)
				b.mu.Unlock()
				if allowedG1 {
					t.Fatalf("at reserve (1 of 4) with >=5 recent claims: g1 allowed, want false")
				}
				if !allowedG2 {
					t.Fatalf("at reserve (1 of 4) with 0 recent claims: g2 denied, want true")
				}
				if got := b.takeReadyRoom(g1, startKey, placement{}, nil, false); got != nil {
					t.Fatalf("takeReadyRoom for g1 at reserve = %+v, want nil (cold)", got)
				}
				if got := b.takeReadyRoom(g2, startKey, placement{}, nil, false); got == nil || got.h.cfg.ID != "a" {
					t.Fatalf("takeReadyRoom for g2 at reserve = %+v, want reserve room on a", got)
				}
			}
		})
	}

	// Disallowed hotel holding ready rooms must NOT let g1 bypass the reserve on its allowed hotel.
	t.Run("disallowed hotel ready rooms do not bypass allowed hotel reserve", func(t *testing.T) {
		specs := []shareTestHotelSpec{
			{id: "a", poolStart: 1, warm: true, listed: true, readyRooms: 1}, // at reserve (1 of 4)
			{id: "b", poolStart: 1, warm: true, listed: true, readyRooms: 4}, // disallowed for g1
		}
		b, g1, _ := newShareTestBroker(startKey, 4, specs)
		g1.limits.Hotels = []string{"a"}
		now := time.Now()
		b.mu.Lock()
		b.pool.recentClaims[g1.cfg.ID+"|"+startKey.name] = []time.Time{now.Add(-time.Second)}
		allowed := b.claimShareAllowsLocked(g1, startKey, now)
		b.mu.Unlock()
		if allowed {
			t.Fatal("g1 allowed at reserve on hotel a because disallowed hotel b held ready rooms")
		}
	})
}

// Multi-hotel sharing with multiple eligible hotels still enforces the 25%
// reserve over the eligible fleet while ignoring const/reserved hotels.
func TestClaimShareMultiHotelEnforcesReserve(t *testing.T) {
	k := &poolKey{name: "desk", image: nodeImage(), start: "image"}
	specs := []shareTestHotelSpec{
		{id: "sea-1", poolStart: 1, warm: true, listed: true, readyRooms: 4},
		{id: "sea-2", poolStart: 1, warm: true, listed: true, readyRooms: 4},
		{id: "nc-sealed", reserved: "const", poolStart: 1, warm: true, listed: true},
		{id: "chi-sealed", reserved: "const", poolStart: 1, warm: true, listed: true},
	}
	// Eligible target = 4 + 4 = 8; reserve = 25% of 8 = 2.
	b, g1, g2 := newShareTestBroker(k, 4, specs)

	// g1 claims 6 rooms (ready: 8 -> 2), leaving the 2-room reserve.
	for i := 1; i <= 6; i++ {
		if take := b.takeReadyRoom(g1, k, placement{}, nil, false); take == nil {
			t.Fatalf("g1 claim %d of 6 returned nil, want a ready room", i)
		}
	}
	// At ready == 2 (== reserve of 2), g1 has 6 recent claims -> goes cold.
	if take := b.takeReadyRoom(g1, k, placement{}, nil, false); take != nil {
		t.Fatalf("g1 claim 7 at reserve took %+v, want nil (reserve kept)", take)
	}
	// g2 has 0 recent claims -> can claim up to reserve (2 rooms).
	for i := 1; i <= 2; i++ {
		if take := b.takeReadyRoom(g2, k, placement{}, nil, false); take == nil {
			t.Fatalf("g2 reserve claim %d of 2 returned nil, want reserve room", i)
		}
	}
	// Pool is now empty.
	if take := b.takeReadyRoom(g2, k, placement{}, nil, false); take != nil {
		t.Fatalf("g2 claim after pool empty took %+v, want nil", take)
	}
}

// Edge cases: 0 eligible hotels / target == 0.
func TestClaimShareEdgeCases(t *testing.T) {
	k := &poolKey{name: "desk", image: nodeImage(), start: "image"}
	highDisk := 85.0

	t.Run("zero eligible hotels and zero ready rooms", func(t *testing.T) {
		specs := []shareTestHotelSpec{
			{id: "nc-sealed", reserved: "const", poolStart: 1, warm: true, listed: true},
			{id: "old-1", poolStart: 0, warm: true, listed: true},
		}
		b, g1, _ := newShareTestBroker(k, 4, specs)
		b.mu.Lock()
		allowed := b.claimShareAllowsLocked(g1, k, time.Now())
		b.mu.Unlock()
		if allowed {
			t.Fatal("target=0, ready=0: claimShareAllowsLocked=true, want false")
		}
		if take := b.takeReadyRoom(g1, k, placement{}, nil, false); take != nil {
			t.Fatalf("takeReadyRoom=%+v, want nil", take)
		}
	})

	t.Run("zero eligible hotels with per_hotel zero", func(t *testing.T) {
		specs := []shareTestHotelSpec{
			{id: "a", poolStart: 1, warm: true, listed: true},
		}
		b, g1, _ := newShareTestBroker(k, 0, specs)
		b.mu.Lock()
		allowed := b.claimShareAllowsLocked(g1, k, time.Now())
		b.mu.Unlock()
		if allowed {
			t.Fatal("per_hotel=0, ready=0: claimShareAllowsLocked=true, want false")
		}
	})

	t.Run("disk-stopped hotel still drains existing ready rooms", func(t *testing.T) {
		// Hotel a crossed pool_stop_used_pct (target=0) while still holding 2
		// live ready rooms and still admitting rooms (admissibleFree > 0).
		specs := []shareTestHotelSpec{
			{id: "a", poolStart: 1, warm: true, listed: true, diskPct: &highDisk, diskStop: true, readyRooms: 2},
		}
		b, g1, _ := newShareTestBroker(k, 4, specs)
		for i := 1; i <= 2; i++ {
			if take := b.takeReadyRoom(g1, k, placement{}, nil, false); take == nil || take.h.cfg.ID != "a" {
				t.Fatalf("drain ready room %d of 2 on disk-stopped hotel: got %+v, want room on a", i, take)
			}
		}
		b.mu.Lock()
		allowed := b.claimShareAllowsLocked(g1, k, time.Now())
		b.mu.Unlock()
		if allowed {
			t.Fatal("after draining all ready rooms with target=0: claimShareAllowsLocked=true, want false")
		}
	})
}

// End-to-end HTTP claim test: const/reserved hotels in the fleet do not inflate
// the reserve target on the live claim path.
func TestShareWithReservedHotelsDoesNotInflateReserve(t *testing.T) {
	cc := newClaimChain(t, []string{"a", "nc-sealed", "chi-sealed", "res-3", "res-4"}, 0, func(c *config) {
		c.Guests[1].ReadyRooms = true
		c.Guests = append(c.Guests, guestConfig{ID: "const", KeySHA256: sha("const-key")})
		for i := range c.Hotels {
			if c.Hotels[i].ID != "a" {
				c.Hotels[i].ReservedFor = "const"
			}
		}
	})
	cc.target(4)
	cc.fill("a", 4)
	// Step the reserved hotels so they sit in b.pool.hotels as in production.
	for _, id := range []string{"nc-sealed", "chi-sealed", "res-3", "res-4"} {
		cc.step(id)
	}
	// Seed 5 recent claims for g1: with the old bug, target=20 (reserve=5),
	// so even the very first create with 4/4 ready rooms on hotel a went cold.
	cc.b.mu.Lock()
	now := time.Now()
	for i := 0; i < 5; i++ {
		cc.b.pool.recentClaims["g1|node-22"] = append(cc.b.pool.recentClaims["g1|node-22"], now.Add(-time.Second))
	}
	cc.b.mu.Unlock()

	for i := 1; i <= 3; i++ {
		if r := cc.create(context.Background(), "key1", fmt.Sprintf("K%d", i), claimCreateBody("a")); r.status != 201 || cc.claimsOn("a") != i {
			t.Fatalf("claim %d of g1: %d %s, %d claims on a", i, r.status, r.body, cc.claimsOn("a"))
		}
	}
	// 1 ready room left (25% of eligible target 4): g1 goes cold, g2 claims reserve.
	creates := cc.hotelCreates("a")
	r := cc.create(context.Background(), "key1", "K4", claimCreateBody("a"))
	if r.status != 201 || cc.claimsOn("a") != 3 || cc.hotelCreates("a") != creates+1 || cc.counts("a").ready != 1 {
		t.Fatalf("g1 at reserve: %d %s, %d claims, %d cold creates, %d ready; want cold 201 and 1 reserve kept",
			r.status, r.body, cc.claimsOn("a"), cc.hotelCreates("a")-creates, cc.counts("a").ready)
	}
	r = cc.create(context.Background(), "key2", "K5", claimCreateBody("a"))
	if r.status != 201 || cc.claimsOn("a") != 4 || cc.hotelCreates("a") != creates+1 {
		t.Fatalf("g2 at reserve: %d %s, %d claims, %d cold creates; want g2 to claim the reserve room",
			r.status, r.body, cc.claimsOn("a"), cc.hotelCreates("a")-creates)
	}
}
