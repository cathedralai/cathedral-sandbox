package main

// Tests of the claim request record and the claim-path outcome rule (AB#894
// phase 2 PR 5, items 1 to 3; claim_record.go).
//
// Injection seam: PR 6's claim orchestration does not exist yet, so the
// tests set b.readyClaim, the one call compatCreate makes where PR 6 will
// hand PR 5 a verified claim win (after admitCreate and the S2 clamps, before
// createMany). Everything after that call is the code under test: the won,
// its bounded wait and cancel path, the claim answer, its publication and
// the replay cache. Nothing reaches a real front's claim route.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// claimRig is a metered chain (allowance_test.go) with the broker's
// ready_rooms config, guest g1's ready_rooms on (g2 keeps it off), g1's
// allowance at 5 rooms, and a fake claim path in b.readyClaim.
type claimRig struct {
	tc    *testChain
	mu    sync.Mutex
	calls int
	wins  []*claimWin
	// decide is the claim path's result for call n (from 1); nil: every
	// call wins (win).
	decide func(n int, req map[string]any) claimResult
}

func newClaimRig(t *testing.T) *claimRig {
	t.Helper()
	tc, _ := meteredChain(t, func(c *config) {
		c.ReadyRooms = &readyRoomsConfig{Guest: poolGuestID, Keys: []readyRoomKeyEntry{{Template: "node-22"}}}
		c.Guests[0].ReadyRooms = true
	})
	t.Cleanup(func() {
		tc.b.claimDeletes.Wait()
		tc.b.pool.close()
	})
	tc.b.mu.Lock()
	state := tc.b.pool.journalState
	tc.b.mu.Unlock()
	if state != "complete" {
		t.Fatalf("claim journal %s, want complete", state)
	}
	tc.putAllowance(t, "g1", allowanceBody(1, 5))
	cr := &claimRig{tc: tc}
	tc.b.readyClaim = cr.claim
	return cr
}

func (cr *claimRig) claim(_ context.Context, _ *guestState, req, _ map[string]any, _ placement) claimResult {
	cr.mu.Lock()
	cr.calls++
	n, decide := cr.calls, cr.decide
	cr.mu.Unlock()
	if decide != nil {
		return decide(n, req)
	}
	return claimResult{win: cr.win(n, req)}
}

func (cr *claimRig) claimCalls() int {
	cr.mu.Lock()
	defer cr.mu.Unlock()
	return cr.calls
}

// win is a verified claim of pool room pool-<n> on hotel a, as PR 6 will
// hand it over: the claim answer's room document and headers, receipts 1
// and 2, the customer's labels and the lifetime the claim sent.
func (cr *claimRig) win(n int, req map[string]any) *claimWin {
	run := newUUID()
	hid := fmt.Sprintf("pool-%d", n)
	labels := map[string]string{}
	if l, ok := req["labels"].(map[string]any); ok {
		for k, v := range l {
			labels[k], _ = v.(string)
		}
	}
	ttl := 3600
	if v, ok := req["lifetime_seconds"].(float64); ok {
		ttl = int(v)
	}
	w := &claimWin{h: cr.tc.b.hotelByID("a"), hid: hid, attemptID: run,
		attempts: []claimAttempt{{AttemptID: run, Hotel: "a", Room: hid, Outcome: "won"}},
		doc: map[string]any{"id": hid, "state": "running", "image": nodeImage(), "labels": req["labels"], "ttl_seconds": ttl,
			"resources": map[string]any{"vcpu": 1, "memory_gib": 4, "disk_gib": 10}, "expires_at": time.Now().Add(time.Duration(ttl) * time.Second).UTC().Format(time.RFC3339)},
		hdr:  http.Header{"X-Room-Receipt": {"signed-claim-" + run}, "X-Room-Sequence": {"2"}, "Content-Type": {"application/json"}},
		tier: "prefer", labels: labels, vcpu: 1, memGiB: 4, lifetime: ttl,
		receipt1: []byte(`{"receipt":"pool create"}`), receipt2: []byte(`{"receipt":"claim ` + run + `"}`)}
	// The claimed room is a pool room of hotel a in the room map, as a ready
	// room is: the win installs it (PR 6).
	b := cr.tc.b
	b.mu.Lock()
	now := time.Now()
	rm := &room{h: w.h, guest: poolGuestID, state: stRunning, since: now, born: now, hid: hid, id: "a." + hid,
		labels: map[string]string{poolLabel: "1", guestLabel: poolGuestID}}
	w.h.rooms[hid] = rm
	b.register(rm)
	b.mu.Unlock()
	cr.mu.Lock()
	cr.wins = append(cr.wins, w)
	cr.mu.Unlock()
	return w
}

func (cr *claimRig) lastWin() *claimWin {
	cr.mu.Lock()
	defer cr.mu.Unlock()
	return cr.wins[len(cr.wins)-1]
}

// claimReply is one HTTP answer, byte for byte.
type claimReply struct {
	status int
	hdr    http.Header
	body   []byte
}

func (r claimReply) code() string {
	var doc map[string]any
	_ = json.Unmarshal(r.body, &doc)
	return anyCode(doc)
}

// create sends a compat create as the ComputeSDK provider does, with guest
// key and Idempotency-Key idem ("": none). Safe from any goroutine.
func (cr *claimRig) create(t *testing.T, key, idem string, body []byte) claimReply {
	req, _ := http.NewRequest("POST", cr.tc.srv.URL+"/v1/sandboxes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("User-Agent", "computesdk-cathedral/1.0")
	req.Header.Set("Content-Type", "application/json")
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("create: %v", err)
		return claimReply{}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return claimReply{resp.StatusCode, resp.Header, raw}
}

// claimCreateBody is the benchmark's create (design 1) with label job.
func claimCreateBody(job string) []byte {
	return mustMarshal(map[string]any{"template": "node-22", "lifetime_seconds": 600, "network": "deny_all", "sealed": true,
		"labels": map[string]string{"job": job}})
}

func replayKey(guest, idem string) string { return guest + "|/v1/sandboxes|" + idem }

// savedIdem is the idempotency section of client-state.json as it is on disk.
func (cr *claimRig) savedIdem(t *testing.T) map[string]savedIdem {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(cr.tc.b.cfg.StateDir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	var st savedState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	return st.Idem
}

// saveNow runs one save of client-state.json, as the one-second loop does.
func (cr *claimRig) saveNow(t *testing.T) map[string]savedIdem {
	t.Helper()
	if err := cr.tc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	return cr.savedIdem(t)
}

// journalRecords closes the broker's claim journal and reads back what it
// holds on disk. Call it last: the broker writes no record after it.
func (cr *claimRig) journalRecords(t *testing.T) []claimRecord {
	t.Helper()
	cr.tc.b.claimDeletes.Wait()
	cr.tc.b.pool.close()
	j, _, err := openClaimJournal(cr.tc.b.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	var out []claimRecord
	if err := j.replay(func(r claimRecord) error { out = append(out, r); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func recordKinds(rs []claimRecord) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Kind)
	}
	return out
}

func (cr *claimRig) pending(guest string) int {
	cr.tc.b.mu.Lock()
	defer cr.tc.b.mu.Unlock()
	return cr.tc.b.guests[guest].pending
}

func (cr *claimRig) hotelCreates() int {
	n := 0
	for _, f := range cr.tc.hotels {
		f.mu.Lock()
		n += len(f.creates)
		f.mu.Unlock()
	}
	return n
}

// sameRoomHeaders reports whether b carries every X-Room-* header and the
// placement tier of a, with the same values, and no other X-Room-* header.
func sameRoomHeaders(a, b http.Header) bool {
	n := 0
	for k, v := range a {
		if strings.HasPrefix(k, "X-Room-") || k == "X-Broker-Placement-Tier" {
			n++
			if strings.Join(b.Values(k), "\n") != strings.Join(v, "\n") {
				return false
			}
		}
	}
	for k := range b {
		if strings.HasPrefix(k, "X-Room-") || k == "X-Broker-Placement-Tier" {
			n--
		}
	}
	return n == 0
}

func within(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// The claim's 201 is answered with its receipt headers; after the next save
// client-state.json has no entry for its key, while a cold create's 201 and
// a 402 refusal of the same guest in the same run are saved as today.
func TestClaimAnswerIsNeverInTheCacheFile(t *testing.T) {
	cr := newClaimRig(t)
	cr.decide = func(n int, req map[string]any) claimResult {
		if n == 1 {
			return claimResult{win: cr.win(n, req)}
		}
		return claimResult{} // the hand-off: today's createMany
	}
	claimed := cr.create(t, "key1", "K1", claimCreateBody("a"))
	if claimed.status != 201 || claimed.hdr.Get("X-Room-Receipt") == "" || claimed.hdr.Get("X-Broker-Placement-Tier") != "prefer" {
		t.Fatalf("claim: %d %v %s", claimed.status, claimed.hdr, claimed.body)
	}
	cold := cr.create(t, "key1", "K2", claimCreateBody("b"))
	if cold.status != 201 || cold.hdr.Get("X-Room-Receipt") != "signed-create" {
		t.Fatalf("cold create: %d %v %s", cold.status, cold.hdr, cold.body)
	}
	cr.tc.putAllowance(t, "g1", allowanceBody(2, 0))
	refused := cr.create(t, "key1", "K3", claimCreateBody("c"))
	if refused.status != 402 || refused.code() != "allowance_exhausted" {
		t.Fatalf("create at cap 0: %d %s", refused.status, refused.body)
	}
	saved := cr.saveNow(t)
	if e, ok := saved[replayKey("g1", "K1")]; ok {
		t.Fatalf("client-state.json holds the claim answer for K1: %d %s", e.Status, e.Body)
	}
	if e := saved[replayKey("g1", "K2")]; e.Status != 201 || !bytes.Equal(e.Body, cold.body) {
		t.Fatalf("cold 201 saved as %d %s, want 201 %s", e.Status, e.Body, cold.body)
	}
	if e := saved[replayKey("g1", "K3")]; e.Status != 402 || !bytes.Equal(e.Body, refused.body) {
		t.Fatalf("402 saved as %d %s, want 402 %s", e.Status, e.Body, refused.body)
	}
	// The claim's retries are the claim map's, headers included.
	again := cr.create(t, "key1", "K1", claimCreateBody("a"))
	if again.status != 201 || !bytes.Equal(again.body, claimed.body) || !sameRoomHeaders(claimed.hdr, again.hdr) {
		t.Fatalf("claim replay: %d %v %s, want %v %s", again.status, again.hdr, again.body, claimed.hdr, claimed.body)
	}
	if n := cr.claimCalls(); n != 2 {
		t.Fatalf("claim path called %d times, want 2 (K1 and K2; K3 was refused before it)", n)
	}
}

// A save forced at exactly the boundary of the publish step, once with the
// entry filled and not yet removed and once after its removal with done not
// yet closed, never writes the claim answer.
func TestSaveAtTheRemovalBoundary(t *testing.T) {
	for _, stage := range []string{"filled", "removed"} {
		t.Run(stage, func(t *testing.T) {
			cr := newClaimRig(t)
			saved := make(chan error, 1)
			var forced atomic.Bool
			old := claimPublishStep
			claimPublishStep = func(s string) {
				if s != stage || !forced.CompareAndSwap(false, true) {
					return
				}
				go func() { saved <- cr.tc.b.saveCompat() }()
				// Let the save run to its end unless something holds it back.
				select {
				case err := <-saved:
					saved <- err
				case <-time.After(300 * time.Millisecond):
				}
			}
			defer func() { claimPublishStep = old }()
			got := cr.create(t, "key1", "K", claimCreateBody("a"))
			if got.status != 201 {
				t.Fatalf("claim: %d %s", got.status, got.body)
			}
			if !forced.Load() {
				t.Fatalf("no save was forced at %q", stage)
			}
			if err := <-saved; err != nil {
				t.Fatal(err)
			}
			if e, ok := cr.savedIdem(t)[replayKey("g1", "K")]; ok {
				t.Fatalf("the save forced at %q wrote the claim answer: %d %s", stage, e.Status, e.Body)
			}
		})
	}
}

// A duplicate request already blocked on the key when the claim completes
// gets the whole answer: status, body, every X-Room-* header and the
// placement tier.
func TestBlockedWaiterGetsTheReceiptHeaders(t *testing.T) {
	cr := newClaimRig(t)
	entered, hold := make(chan struct{}), make(chan struct{})
	cr.decide = func(n int, req map[string]any) claimResult {
		if n == 1 {
			close(entered)
			<-hold
		}
		return claimResult{win: cr.win(n, req)}
	}
	waiting := make(chan struct{})
	var once sync.Once
	old := beforeIdemWait
	beforeIdemWait = func() { once.Do(func() { close(waiting) }) }
	defer func() { beforeIdemWait = old }()
	body := claimCreateBody("a")
	var first, second claimReply
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); first = cr.create(t, "key1", "K", body) }()
	within(t, "the first create in the claim path", entered)
	go func() { defer wg.Done(); second = cr.create(t, "key1", "K", body) }()
	within(t, "the duplicate to block on the key", waiting)
	close(hold)
	wg.Wait()
	if first.status != 201 || first.hdr.Get("X-Room-Receipt") == "" || first.hdr.Get("X-Room-Sequence") != "2" || first.hdr.Get("X-Broker-Placement-Tier") != "prefer" {
		t.Fatalf("claim: %d %v %s", first.status, first.hdr, first.body)
	}
	if second.status != first.status || !bytes.Equal(second.body, first.body) {
		t.Fatalf("blocked duplicate: %d %s, want %d %s", second.status, second.body, first.status, first.body)
	}
	if !sameRoomHeaders(first.hdr, second.hdr) {
		t.Fatalf("blocked duplicate headers %v, want the receipt headers and tier of %v", second.hdr, first.hdr)
	}
	if ct := second.hdr.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("blocked duplicate Content-Type %q", ct)
	}
	if n := cr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1", n)
	}
}

// A tombstone that ends the request before the claim wins gives today's 409
// deleted_during_create, which is not a claim outcome: the next save writes
// it and a retry gets it from today's replay cache.
func TestPreWin409IsStillSaved(t *testing.T) {
	cr := newClaimRig(t)
	cr.decide = func(int, map[string]any) claimResult {
		return claimResult{end: &apiErr{409, "deleted_during_create", "a delete matched this create's labels before it was answered"}}
	}
	got := cr.create(t, "key1", "K", claimCreateBody("a"))
	if got.status != 409 || got.code() != "deleted_during_create" {
		t.Fatalf("pre-win tombstone: %d %s", got.status, got.body)
	}
	if e := cr.saveNow(t)[replayKey("g1", "K")]; e.Status != 409 || !bytes.Equal(e.Body, got.body) {
		t.Fatalf("pre-win 409 saved as %d %s, want 409 %s", e.Status, e.Body, got.body)
	}
	if a := cr.tc.b.pool.claimOutcome(replayKey("g1", "K")); a != nil {
		t.Fatalf("a pre-win 409 is in the claim map: %d %s", a.status, a.body)
	}
	again := cr.create(t, "key1", "K", claimCreateBody("a"))
	if again.status != 409 || !bytes.Equal(again.body, got.body) {
		t.Fatalf("retry: %d %s, want the cached 409", again.status, again.body)
	}
	if n := cr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1", n)
	}
	if p := cr.pending("g1"); p != 0 {
		t.Fatalf("g1 pending %d after a pre-win end, want 0", p)
	}
	if rs := cr.journalRecords(t); len(rs) != 0 {
		t.Fatalf("a pre-win end wrote %v to the claim journal", recordKinds(rs))
	}
}

// A retry that missed the claim map just before the claim was published
// looks again before it becomes the key's owner, finds the published answer
// and replays it: one claim, one room.
func TestRetryRechecksBeforeBecomingAnOwner(t *testing.T) {
	cr := newClaimRig(t)
	entered, hold := make(chan struct{}), make(chan struct{})
	cr.decide = func(n int, req map[string]any) claimResult {
		if n == 1 {
			close(entered)
			<-hold
		}
		return claimResult{win: cr.win(n, req)}
	}
	body := claimCreateBody("a")
	var first, second claimReply
	done1, done2 := make(chan struct{}), make(chan struct{})
	go func() { first = cr.create(t, "key1", "K", body); close(done1) }()
	within(t, "the first create in the claim path", entered)
	looked, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	old := afterClaimLook
	afterClaimLook = func() { once.Do(func() { close(looked); <-resume }) }
	defer func() { afterClaimLook = old }()
	go func() { second = cr.create(t, "key1", "K", body); close(done2) }()
	within(t, "the retry to miss the claim map", looked)
	close(hold) // the claim wins: published, entry removed, done closed
	within(t, "the first create's answer", done1)
	close(resume)
	within(t, "the retry's answer", done2)
	if first.status != 201 {
		t.Fatalf("claim: %d %s", first.status, first.body)
	}
	if second.status != 201 || !bytes.Equal(second.body, first.body) || !sameRoomHeaders(first.hdr, second.hdr) {
		t.Fatalf("retry: %d %v %s, want the published %v %s", second.status, second.hdr, second.body, first.hdr, first.body)
	}
	if n := cr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1: the retry claimed again", n)
	}
}

// The won's wait is bounded: a disk that hangs, or a head file fsync that
// fails (an indeterminate append), answers 503 sold_out with Retry-After: 1,
// enqueues a cancel for the run, deletes the claimed room through the front
// and bills nothing; the request never goes on to a cold create.
func TestHungJournalAnswers503AndCancels(t *testing.T) {
	for _, mode := range []string{"hung disk", "head fsync fails"} {
		t.Run(mode, func(t *testing.T) {
			var holding, failHead atomic.Bool
			release := make(chan struct{})
			var releaseOnce sync.Once
			free := func() { releaseOnce.Do(func() { close(release) }) }
			defer free()
			oldOpen, oldWon, oldCancel := poolOpenJournal, claimWonWait, claimCancelWait
			poolOpenJournal = func(dir string) (*claimJournal, claimJournalHeads, error) {
				return openClaimJournalWith(dir, claimJournalOptions{disk: claimJournalDisk{
					sync: func(f *os.File) error {
						if holding.Load() {
							<-release
						}
						return f.Sync()
					},
					syncHead: func(f *os.File) error {
						if failHead.CompareAndSwap(true, false) {
							return errors.New("head file fsync failed")
						}
						return f.Sync()
					},
				}})
			}
			claimWonWait, claimCancelWait = 300*time.Millisecond, 300*time.Millisecond
			defer func() { poolOpenJournal, claimWonWait, claimCancelWait = oldOpen, oldWon, oldCancel }()
			cr := newClaimRig(t)
			creates0 := cr.hotelCreates()
			if mode == "hung disk" {
				holding.Store(true)
			} else {
				failHead.Store(true)
			}
			got := cr.create(t, "key1", "K", claimCreateBody("a"))
			var doc map[string]any
			_ = json.Unmarshal(got.body, &doc)
			detail, _ := doc["detail"].(map[string]any)
			if got.status != 503 || detail["error"] != "sold_out" || got.hdr.Get("Retry-After") != "1" || detail["retry_after_s"] != 1.0 {
				t.Fatalf("won not acknowledged: %d %v %s, want 503 sold_out with Retry-After: 1", got.status, got.hdr, got.body)
			}
			w := cr.lastWin()
			f := cr.tc.hotels["a"]
			waitFor(t, "the claimed room's delete at the front", func() bool {
				f.mu.Lock()
				defer f.mu.Unlock()
				return slicesContains(f.roomDeletes, w.hid)
			})
			if n := cr.hotelCreates(); n != creates0 {
				t.Fatalf("the request went on to %d cold creates", n-creates0)
			}
			if p := cr.pending("g1"); p != 0 {
				t.Fatalf("g1 pending %d after the cancel, want 0", p)
			}
			cr.tc.b.mu.Lock()
			mapped := cr.tc.b.byUUID[w.attemptID] != nil
			cr.tc.b.mu.Unlock()
			if mapped || cr.tc.b.usageMeter.runOpen(w.attemptID) {
				t.Fatalf("the cancelled claim has a customer run (mapped %v)", mapped)
			}
			if a := cr.tc.b.pool.claimOutcome(replayKey("g1", "K")); a != nil {
				t.Fatalf("the 503 is in the claim map")
			}
			if _, ok := cr.saveNow(t)[replayKey("g1", "K")]; ok {
				t.Fatalf("the 503 was saved for replay")
			}
			free() // the disk recovers
			rs := cr.journalRecords(t)
			want := []string{"won", "cancel"}
			if mode == "head fsync fails" {
				want = []string{"cancel"} // the failed batch's seqs were withdrawn by the next one
			}
			if got := recordKinds(rs); strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("journal holds %v, want %v", got, want)
			}
			var cancel struct {
				RunID string `json:"run_id"`
			}
			if err := json.Unmarshal(rs[len(rs)-1].Body, &cancel); err != nil || cancel.RunID != w.attemptID {
				t.Fatalf("cancel %s, want run_id %s", rs[len(rs)-1].Body, w.attemptID)
			}
		})
	}
}

// Another body under a key with a claim outcome is 422
// idempotency_key_reused and nothing runs, for a later retry and for a
// request blocked on the key while the claim was in flight.
func TestSameKeyOtherBodyIs422(t *testing.T) {
	cr := newClaimRig(t)
	entered, hold := make(chan struct{}), make(chan struct{})
	cr.decide = func(n int, req map[string]any) claimResult {
		if n == 2 {
			close(entered)
			<-hold
		}
		return claimResult{win: cr.win(n, req)}
	}
	if got := cr.create(t, "key1", "K", claimCreateBody("a")); got.status != 201 {
		t.Fatalf("claim: %d %s", got.status, got.body)
	}
	creates0 := cr.hotelCreates()
	other := cr.create(t, "key1", "K", claimCreateBody("b"))
	if other.status != 422 || other.code() != "idempotency_key_reused" {
		t.Fatalf("other body, same key: %d %s", other.status, other.body)
	}
	// Blocked on the key while its claim runs.
	waiting := make(chan struct{})
	var once sync.Once
	old := beforeIdemWait
	beforeIdemWait = func() { once.Do(func() { close(waiting) }) }
	defer func() { beforeIdemWait = old }()
	var first, blocked claimReply
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); first = cr.create(t, "key1", "K2", claimCreateBody("a")) }()
	within(t, "the second claim in the claim path", entered)
	go func() { defer wg.Done(); blocked = cr.create(t, "key1", "K2", claimCreateBody("b")) }()
	within(t, "the other body to block on the key", waiting)
	close(hold)
	wg.Wait()
	if first.status != 201 || blocked.status != 422 || blocked.code() != "idempotency_key_reused" {
		t.Fatalf("claim %d %s; blocked other body %d %s, want 201 and 422", first.status, first.body, blocked.status, blocked.body)
	}
	if n := cr.claimCalls(); n != 2 {
		t.Fatalf("claim path called %d times, want 2", n)
	}
	if n := cr.hotelCreates(); n != creates0 {
		t.Fatalf("a 422 reached a hotel: %d creates", n-creates0)
	}
}

// A 422 for another body replaces nothing: the key's claim outcome is still
// replayed byte for byte, headers included; the 422 is in no cache file and
// no journal record.
func Test422DoesNotReplaceTheOutcome(t *testing.T) {
	cr := newClaimRig(t)
	first := cr.create(t, "key1", "K", claimCreateBody("a"))
	if first.status != 201 {
		t.Fatalf("claim: %d %s", first.status, first.body)
	}
	if got := cr.create(t, "key1", "K", claimCreateBody("b")); got.status != 422 {
		t.Fatalf("other body: %d %s", got.status, got.body)
	}
	again := cr.create(t, "key1", "K", claimCreateBody("a"))
	if again.status != 201 || !bytes.Equal(again.body, first.body) || !sameRoomHeaders(first.hdr, again.hdr) {
		t.Fatalf("replay after a 422: %d %v %s, want %v %s", again.status, again.hdr, again.body, first.hdr, first.body)
	}
	if _, ok := cr.saveNow(t)[replayKey("g1", "K")]; ok {
		t.Fatalf("client-state.json holds an answer for K")
	}
	if n := cr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1", n)
	}
	if rs := cr.journalRecords(t); strings.Join(recordKinds(rs), ",") != "won" {
		t.Fatalf("journal holds %v, want the one won", recordKinds(rs))
	}
}

// A body with another count under a key whose create won a claim is off the
// phase 2 path (no request record), yet it is still another body under a
// claim key: 422 idempotency_key_reused and nothing runs, never a cold
// createMany that would give the one key more rooms. That holds for a later
// retry, for a request blocked on the key while the claim runs, and for one
// that missed the claim map just before the claim was published.
func TestClaimKeyWithAnotherCountIs422(t *testing.T) {
	batch := mustMarshal(map[string]any{"template": "node-22", "lifetime_seconds": 600, "network": "deny_all", "sealed": true,
		"labels": map[string]string{"job": "a"}, "count": 2})
	want422 := func(t *testing.T, cr *claimRig, what string, got claimReply, creates0 int) {
		t.Helper()
		if got.status != 422 || got.code() != "idempotency_key_reused" {
			t.Fatalf("%s: %d %s, want 422 idempotency_key_reused", what, got.status, got.body)
		}
		if n := cr.hotelCreates() - creates0; n != 0 {
			t.Fatalf("%s reached a hotel: %d creates", what, n)
		}
	}
	t.Run("later", func(t *testing.T) {
		cr := newClaimRig(t)
		first := cr.create(t, "key1", "K", claimCreateBody("a"))
		if first.status != 201 {
			t.Fatalf("claim: %d %s", first.status, first.body)
		}
		creates0 := cr.hotelCreates()
		want422(t, cr, "count 2 under the claim key", cr.create(t, "key1", "K", batch), creates0)
		// The outcome is unchanged; another key with the same batch body is
		// a batch as today (the positive control: the body does make rooms).
		if again := cr.create(t, "key1", "K", claimCreateBody("a")); again.status != 201 || !bytes.Equal(again.body, first.body) {
			t.Fatalf("replay after the 422: %d %s, want %s", again.status, again.body, first.body)
		}
		if got := cr.create(t, "key1", "KB", batch); got.status != 201 || cr.hotelCreates()-creates0 != 2 {
			t.Fatalf("count 2 under a new key: %d %s, %d hotel creates, want 201 and 2", got.status, got.body, cr.hotelCreates()-creates0)
		}
		if n := cr.claimCalls(); n != 1 {
			t.Fatalf("claim path called %d times, want 1", n)
		}
	})
	t.Run("blocked", func(t *testing.T) {
		cr := newClaimRig(t)
		entered, hold := make(chan struct{}), make(chan struct{})
		cr.decide = func(n int, req map[string]any) claimResult {
			close(entered)
			<-hold
			return claimResult{win: cr.win(n, req)}
		}
		waiting := make(chan struct{})
		var once sync.Once
		old := beforeIdemWait
		beforeIdemWait = func() { once.Do(func() { close(waiting) }) }
		defer func() { beforeIdemWait = old }()
		creates0 := cr.hotelCreates()
		var first, blocked claimReply
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); first = cr.create(t, "key1", "K", claimCreateBody("a")) }()
		within(t, "the claim in the claim path", entered)
		go func() { defer wg.Done(); blocked = cr.create(t, "key1", "K", batch) }()
		within(t, "the count 2 body to block on the key", waiting)
		close(hold)
		wg.Wait()
		if first.status != 201 {
			t.Fatalf("claim: %d %s", first.status, first.body)
		}
		want422(t, cr, "count 2 blocked on the claim", blocked, creates0)
	})
	t.Run("raced", func(t *testing.T) {
		cr := newClaimRig(t)
		entered, hold := make(chan struct{}), make(chan struct{})
		looked, resume := make(chan struct{}), make(chan struct{})
		var holdOnce, resumeOnce sync.Once
		release := func() { holdOnce.Do(func() { close(hold) }) }
		goOn := func() { resumeOnce.Do(func() { close(resume) }) }
		// A failure below must not leave a request blocked, or the test
		// server's close would wait for it.
		defer goOn()
		defer release()
		cr.decide = func(n int, req map[string]any) claimResult {
			close(entered)
			<-hold
			return claimResult{win: cr.win(n, req)}
		}
		creates0 := cr.hotelCreates()
		var first, raced claimReply
		done1, done2 := make(chan struct{}), make(chan struct{})
		go func() { first = cr.create(t, "key1", "K", claimCreateBody("a")); close(done1) }()
		within(t, "the claim in the claim path", entered)
		var once sync.Once
		old := afterClaimLook
		afterClaimLook = func() { once.Do(func() { close(looked); <-resume }) }
		defer func() { afterClaimLook = old }()
		go func() { raced = cr.create(t, "key1", "K", batch); close(done2) }()
		within(t, "the count 2 body to miss the claim map", looked)
		release() // the claim wins: published, entry removed, done closed
		within(t, "the claim's answer", done1)
		goOn()
		within(t, "the count 2 body's answer", done2)
		if first.status != 201 {
			t.Fatalf("claim: %d %s", first.status, first.body)
		}
		want422(t, cr, "count 2 that missed the first look", raced, creates0)
	})
}

// Native creates and compat creates with count above 1 stay off the phase 2
// path even for a guest with ready_rooms on: no claim, no request record,
// today's answers. A compat create of count 1 is the positive control.
func TestNativeAndBatchCreatesStayOffThePath(t *testing.T) {
	cr := newClaimRig(t)
	status, hdr, doc := cr.tc.rawCall(t, "key1", "POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"})
	if status != 202 || hdr.Get("X-Room-Receipt") != "signed-create" {
		t.Fatalf("native create: %d %v %v", status, hdr, doc)
	}
	batch := cr.create(t, "key1", "KB", mustMarshal(map[string]any{"template": "room-1x4", "count": 2}))
	var bdoc map[string]any
	_ = json.Unmarshal(batch.body, &bdoc)
	if batch.status != 201 || bdoc["count"] != 2.0 {
		t.Fatalf("batch create: %d %s", batch.status, batch.body)
	}
	if n := cr.claimCalls(); n != 0 {
		t.Fatalf("claim path called %d times for a native create and a batch", n)
	}
	if e := cr.saveNow(t)[replayKey("g1", "KB")]; e.Status != 201 || !bytes.Equal(e.Body, batch.body) {
		t.Fatalf("batch answer saved as %d %s, want today's", e.Status, e.Body)
	}
	if got := cr.create(t, "key1", "KC", claimCreateBody("a")); got.status != 201 || cr.claimCalls() != 1 {
		t.Fatalf("count 1 (positive control): %d %s, claim path called %d times", got.status, got.body, cr.claimCalls())
	}
	if rs := cr.journalRecords(t); strings.Join(recordKinds(rs), ",") != "won" {
		t.Fatalf("journal holds %v, want the positive control's won alone", recordKinds(rs))
	}
}

// Today's replay cache, byte for byte, for every key with no claim outcome:
// a guest without ready_rooms, and a guest with it whose create went cold
// (the hand-off). The first answer carries the hotel's receipt header; a
// replay has the same status and body bytes and, as today, no X-Room-*
// header (design 12, inherited case 5); another body under the key gets the
// first answer (case 7); the save writes the answer's exact bytes; and
// nothing reaches the claim journal.
func TestNoClaimOutcomeKeepsTodaysReplayCache(t *testing.T) {
	cr := newClaimRig(t)
	cr.decide = func(int, map[string]any) claimResult { return claimResult{} }
	for _, c := range []struct{ guest, key string }{{"g2", "key2"}, {"g1", "key1"}} {
		first := cr.create(t, c.key, "K", claimCreateBody("a"))
		if first.status != 201 || first.hdr.Get("X-Room-Receipt") != "signed-create" || first.hdr.Get("Content-Type") != "application/json" {
			t.Fatalf("%s cold create: %d %v %s", c.guest, first.status, first.hdr, first.body)
		}
		for _, body := range [][]byte{claimCreateBody("a"), claimCreateBody("b")} {
			again := cr.create(t, c.key, "K", body)
			if again.status != 201 || !bytes.Equal(again.body, first.body) || again.hdr.Get("Content-Type") != "application/json" {
				t.Fatalf("%s replay: %d %v %s, want %s", c.guest, again.status, again.hdr, again.body, first.body)
			}
			for k := range again.hdr {
				if strings.HasPrefix(k, "X-Room-") || k == "X-Broker-Placement-Tier" {
					t.Fatalf("%s replay carries %s: today's cache keeps status and body only", c.guest, k)
				}
			}
		}
		if e := cr.saveNow(t)[replayKey(c.guest, "K")]; e.Status != 201 || !bytes.Equal(e.Body, first.body) {
			t.Fatalf("%s saved %d %s, want 201 %s", c.guest, e.Status, e.Body, first.body)
		}
		if a := cr.tc.b.pool.claimOutcome(replayKey(c.guest, "K")); a != nil {
			t.Fatalf("%s: a cold answer is in the claim map", c.guest)
		}
	}
	if n := cr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1 (g1's first create; never for g2)", n)
	}
	if rs := cr.journalRecords(t); len(rs) != 0 {
		t.Fatalf("cold creates wrote %v to the claim journal", recordKinds(rs))
	}
}

// The won holds the whole request record and answer (design 2.1): request
// key, body fingerprint, attempts, run with the initial grant and the claim
// answer's expires_at, receipts 1 and 2, and the 201 with its receipt
// headers; and it is the record PR 4's replay maps the room from.
func TestWonIsWholeAndMapsAtReplay(t *testing.T) {
	cr := newClaimRig(t)
	body := claimCreateBody("a")
	got := cr.create(t, "key1", "K", body)
	if got.status != 201 {
		t.Fatalf("claim: %d %s", got.status, got.body)
	}
	w := cr.lastWin()
	rs := cr.journalRecords(t)
	if len(rs) != 1 || rs[0].Kind != "won" {
		t.Fatalf("journal holds %v, want one won", recordKinds(rs))
	}
	var rec claimWonRecord
	if err := json.Unmarshal(rs[0].Body, &rec); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if rec.RequestKey != "K" || rec.Fingerprint != hex.EncodeToString(sum[:]) || rec.Guest != "g1" {
		t.Fatalf("request record: key %q fingerprint %q guest %q", rec.RequestKey, rec.Fingerprint, rec.Guest)
	}
	if len(rec.Attempts) != 1 || rec.Attempts[0].AttemptID != w.attemptID || rec.Attempts[0].Outcome != "won" ||
		rec.Winner.AttemptID != w.attemptID || rec.Winner.Room != "a."+w.hid || rec.Run.RunID != w.attemptID {
		t.Fatalf("attempts %+v winner %+v run %+v", rec.Attempts, rec.Winner, rec.Run)
	}
	if rec.Run.LifetimeSeconds != 600 || rec.Run.ExpiresAt != w.doc["expires_at"] || rec.Run.VCPU != 1 || rec.Run.MemoryGiB != 4 || rec.Run.StartedAt <= 0 {
		t.Fatalf("run %+v", rec.Run)
	}
	if !bytes.Equal(rec.Receipts.Receipt1, w.receipt1) || !bytes.Equal(rec.Receipts.Receipt2, w.receipt2) {
		t.Fatalf("receipts %s %s", rec.Receipts.Receipt1, rec.Receipts.Receipt2)
	}
	if rec.Answer.Status != 201 || !bytes.Equal(rec.Answer.Body, got.body) || !sameRoomHeaders(got.hdr, http.Header(rec.Answer.Headers)) {
		t.Fatalf("answer %d %v %s, want 201 %v %s", rec.Answer.Status, rec.Answer.Headers, rec.Answer.Body, got.hdr, got.body)
	}
	j, _, err := openClaimJournal(cr.tc.b.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	p := &readyRooms{journal: j, journalState: "complete"}
	p.replayClaims()
	_ = j.close()
	cm, ok := p.mappings["a."+w.hid]
	if !ok || cm.guest != "g1" || cm.m.run != w.attemptID || cm.m.customerLabels["job"] != "a" {
		t.Fatalf("PR 4's replay of the won: %+v %v", cm, ok)
	}
}

// The guest flag: off unless set, refused without the broker's ready_rooms
// config (at load and by PATCH), and switched at runtime by PATCH with no
// restart. The operator view names it only while it is on.
func TestReadyRoomsGuestFlag(t *testing.T) {
	plain := newChain(t)
	if status, doc := plain.call(t, "operator-key", "PATCH", "/v1/broker/guests/g1", map[string]any{"ready_rooms": true}); status != 409 || errCode(doc) != "ready_rooms_off" {
		t.Fatalf("PATCH ready_rooms on a broker without the pool: %d %v", status, doc)
	}
	status, doc := plain.call(t, "operator-key", "PATCH", "/v1/broker/guests/g1", map[string]any{"ready_rooms": false})
	if _, shown := doc["ready_rooms"]; status != 200 || shown {
		t.Fatalf("PATCH ready_rooms false: %d %v", status, doc)
	}
	raw, err := os.ReadFile(plain.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Guests[0].ReadyRooms = true
	if err := os.WriteFile(plain.cfgPath, mustMarshal(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBroker(plain.cfgPath); err == nil || !strings.Contains(err.Error(), `guest "g1" sets ready_rooms`) {
		t.Fatalf("load of a guest with ready_rooms and no pool: %v", err)
	}

	cr := newClaimRig(t)
	cr.decide = func(n int, req map[string]any) claimResult { return claimResult{win: cr.win(n, req)} }
	status, doc = cr.tc.call(t, "operator-key", "PATCH", "/v1/broker/guests/g1", map[string]any{"ready_rooms": false})
	if _, shown := doc["ready_rooms"]; status != 200 || shown {
		t.Fatalf("PATCH ready_rooms false: %d %v", status, doc)
	}
	if got := cr.create(t, "key1", "K1", claimCreateBody("a")); got.status != 201 || got.hdr.Get("X-Room-Receipt") != "signed-create" || cr.claimCalls() != 0 {
		t.Fatalf("create with the flag off: %d %v, claim path called %d times", got.status, got.hdr, cr.claimCalls())
	}
	status, doc = cr.tc.call(t, "operator-key", "PATCH", "/v1/broker/guests/g1", map[string]any{"ready_rooms": true})
	if status != 200 || doc["ready_rooms"] != true {
		t.Fatalf("PATCH ready_rooms true: %d %v", status, doc)
	}
	if got := cr.create(t, "key1", "K2", claimCreateBody("a")); got.status != 201 || cr.claimCalls() != 1 {
		t.Fatalf("create with the flag on again: %d %s, claim path called %d times", got.status, got.body, cr.claimCalls())
	}
}

// A client Idempotency-Key that starts with the broker's own auto: prefix is
// refused on the phase 2 path (Reviewbot on #897, Codex P2 at
// claim_recovery.go:268): recovery keeps no outcome for such a key, so after
// a restart a retry under it could claim a second room. Nothing is claimed
// or created. The same key without the prefix claims as before, and off the
// path (g2, ready_rooms off) the prefixed key takes today's steps.
func TestClientAutoKeyIsRefusedOnTheClaimPath(t *testing.T) {
	cr := newClaimRig(t)
	creates0 := cr.hotelCreates()
	got := cr.create(t, "key1", claimAutoKeyPrefix+"mine", claimCreateBody("a"))
	if got.status != 400 || got.code() != "invalid_idempotency_key" {
		t.Fatalf("client auto: key on the path: %d %s, want 400 invalid_idempotency_key", got.status, got.body)
	}
	if n, c := cr.claimCalls(), cr.hotelCreates(); n != 0 || c != creates0 {
		t.Fatalf("a refused key reached the claim path %d times and made %d cold creates", n, c-creates0)
	}
	if got := cr.create(t, "key1", "mine", claimCreateBody("a")); got.status != 201 || cr.claimCalls() != 1 {
		t.Fatalf("plain key: %d %s, %d claims; want a claimed 201", got.status, got.body, cr.claimCalls())
	}
	if got := cr.create(t, "key2", claimAutoKeyPrefix+"mine", claimCreateBody("a")); got.status != 201 || cr.claimCalls() != 1 {
		t.Fatalf("off the path: %d %s, %d claims; want today's cold 201", got.status, got.body, cr.claimCalls())
	}
}
