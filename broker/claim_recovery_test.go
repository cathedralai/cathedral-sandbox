package main

// Tests of recovery for claims (AB#894 phase 2 PR 5, items 4 to 6;
// claim_recovery.go, claims_replace.go).
//
// Injection seam, as in claim_record_test.go: PR 6's claim orchestration does
// not exist yet, so the rig sets b.readyClaim to a claim of a ready pool room
// of hotel a as PR 6 will make it (the fake front signs the claim receipt and
// the room leaves the ready set). install does what PR 6 does at a win once
// its won is durable and before the answer leaves: the room becomes the
// customer's and the run's first reading is on disk. A restart loads the
// broker again in-process over the same state_dir and hotels, as after a
// process kill: nothing is saved on the way down, so client-state.json is as
// its last one-second save left it.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// recoveryRig is a mapped chain over hotel a (claims_state_test.go) with
// g1's ready_rooms on (g2 keeps it off) and the claim seam in b.readyClaim.
type recoveryRig struct {
	t     *testing.T
	pc    *poolChain
	mh    *mappedHotel
	mu    sync.Mutex
	calls int
	// decide is the claim path's result for call n (from 1); nil: claim the
	// oldest ready room, or hand off when there is none.
	decide func(n int, req map[string]any) claimResult
}

func newRecoveryRig(t *testing.T, rooms int) *recoveryRig {
	t.Helper()
	pc, mh := newMappedChainWith(t, rooms, func(c *config) { c.Guests[0].ReadyRooms = true })
	rr := &recoveryRig{t: t, pc: pc, mh: mh}
	rr.wire()
	return rr
}

// wire puts the claim seam on the current broker.
func (rr *recoveryRig) wire() {
	b := rr.pc.b
	b.readyClaim = rr.claim
	rr.t.Cleanup(b.claimDeletes.Wait)
}

func (rr *recoveryRig) claim(_ context.Context, _ *guestState, req, _ map[string]any, _ placement) claimResult {
	rr.mu.Lock()
	rr.calls++
	n, decide := rr.calls, rr.decide
	rr.mu.Unlock()
	if decide != nil {
		return decide(n, req)
	}
	hid := rr.takeReady()
	if hid == "" {
		return claimResult{} // no ready room: today's create
	}
	return claimResult{win: rr.win(req, hid)}
}

func (rr *recoveryRig) claimCalls() int {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	return rr.calls
}

// takeReady takes hotel a's oldest ready room out of the ready set, as a
// claim moves it to claiming.
func (rr *recoveryRig) takeReady() string {
	b := rr.pc.b
	b.mu.Lock()
	defer b.mu.Unlock()
	ph := b.pool.hotel("a")
	for _, pr := range sortedPoolRooms(ph) {
		if pr.state == poolReady {
			delete(ph.rooms, pr.hid)
			return pr.hid
		}
	}
	return ""
}

// signClaim has hotel a's front sign a claim of room hid by attempt run. It
// returns the room's receipt 1 and the claim's receipt.
func (rr *recoveryRig) signClaim(hid, run string) (receipt1, receipt2 []byte) {
	f := rr.pc.hotels["a"]
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.rooms[hid]
	if r == nil || len(r.receipts) == 0 {
		rr.t.Errorf("no pool room %s with its receipt 1 on the fake hotel", hid)
		return nil, nil
	}
	prev := sha256.Sum256(r.receipts[len(r.receipts)-1])
	rc := f.receipt(f.priv, map[string]any{"schema": sealedReceiptSchema, "binding_sha256": f.binding,
		"action": "claim", "sandbox_id": hid, "status": 200, "room_sequence": len(r.receipts) + 1,
		"room_previous_receipt_sha256": hex.EncodeToString(prev[:]), "cathedral_sandbox_id": run})
	r.receipts = append(r.receipts, rc)
	return r.receipts[0], rc
}

// win is a verified claim win of room hid, as PR 6 will hand it over; each
// of losers is another claim attempt of the same request, superseded after
// its front signed it too.
func (rr *recoveryRig) win(req map[string]any, hid string, losers ...string) *claimWin {
	var attempts []claimAttempt
	for _, l := range losers {
		lr := newUUID()
		rr.signClaim(l, lr)
		attempts = append(attempts, claimAttempt{AttemptID: lr, Hotel: "a", Room: l, Outcome: "superseded"})
	}
	run := newUUID()
	r1, r2 := rr.signClaim(hid, run)
	attempts = append(attempts, claimAttempt{AttemptID: run, Hotel: "a", Room: hid, Outcome: "won"})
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
	return &claimWin{h: rr.pc.b.hotelByID("a"), hid: hid, attemptID: run, attempts: attempts,
		doc: map[string]any{"id": hid, "state": "running", "image": nodeImage(), "labels": req["labels"], "ttl_seconds": ttl,
			"resources": map[string]any{"vcpu": 1, "memory_gib": 4, "disk_gib": 10}, "expires_at": time.Now().Add(time.Duration(ttl) * time.Second).UTC().Format(time.RFC3339)},
		hdr:  http.Header{"X-Room-Receipt": {base64.URLEncoding.EncodeToString(r2)}, "X-Room-Sequence": {"2"}},
		tier: "prefer", labels: labels, vcpu: 1, memGiB: 4, lifetime: ttl, receipt1: r1, receipt2: r2}
}

// install does what PR 6 does at a win once its won is durable: room hid of
// hotel a becomes g1's under run, and the run's first reading is on disk.
func (rr *recoveryRig) install(hid, run string) {
	rr.t.Helper()
	b := rr.pc.b
	h := b.hotelByID("a")
	b.mu.Lock()
	rm := h.rooms[hid]
	if rm == nil {
		b.mu.Unlock()
		rr.t.Fatalf("room %s not in the room map", hid)
	}
	b.mapRoomLocked(h, rm, "g1", roomMapping{run: run, customerLabels: jobA, wonAt: time.Now(), vcpu: 1, memGiB: 4})
	b.mu.Unlock()
	rr.pc.sync("a")
	mustFlush(rr.t, b.usageMeter)
}

func (rr *recoveryRig) create(idem string, body []byte) claimReply {
	return postCreate(context.Background(), rr.t, rr.pc.srv.URL, "key1", idem, body)
}

// claimed creates under idem with job a's body and wants a claim's 201. It
// returns the answer and the run, the room id the client got.
func (rr *recoveryRig) claimed(idem string) (claimReply, string) {
	rr.t.Helper()
	got := rr.create(idem, claimCreateBody("a"))
	if got.status != 201 || got.hdr.Get("X-Room-Receipt") == "" || got.hdr.Get("X-Broker-Placement-Tier") != "prefer" {
		rr.t.Fatalf("claim under %s: %d %v %s", idem, got.status, got.hdr, got.body)
	}
	return got, roomIDOf(got)
}

// postCreate sends a compat create as the ComputeSDK provider does, with
// guest key and Idempotency-Key idem ("": none).
func postCreate(ctx context.Context, t *testing.T, base, key, idem string, body []byte) claimReply {
	req, _ := http.NewRequestWithContext(ctx, "POST", base+"/v1/sandboxes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("User-Agent", "computesdk-cathedral/1.0")
	req.Header.Set("Content-Type", "application/json")
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			t.Errorf("create: %v", err)
		}
		return claimReply{}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return claimReply{resp.StatusCode, resp.Header, raw}
}

func roomIDOf(r claimReply) string {
	var doc map[string]any
	_ = json.Unmarshal(r.body, &doc)
	id, _ := doc["id"].(string)
	return id
}

func bodyFingerprint(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// restart loads the broker again over the same state_dir and hotels.
func (rr *recoveryRig) restart() {
	rr.t.Helper()
	rr.pc.b.claimDeletes.Wait()
	rr.pc.start()
	rr.wire()
}

// settle lets hotel a list and the pool step until recovery has acted.
func (rr *recoveryRig) settle() {
	rr.t.Helper()
	rr.pc.up("a")
	for i := 0; i < 3; i++ {
		rr.pc.sync("a")
		rr.pc.step("a")
	}
}

func (rr *recoveryRig) journalState() string {
	rr.pc.b.mu.Lock()
	defer rr.pc.b.mu.Unlock()
	return rr.pc.b.pool.journalState
}

// guestOf is the guest of room hid of hotel a in the room map, "" when the
// room map does not hold it.
func (rr *recoveryRig) guestOf(hid string) string {
	b := rr.pc.b
	b.mu.Lock()
	defer b.mu.Unlock()
	if rm := b.hotelByID("a").rooms[hid]; rm != nil {
		return rm.guest
	}
	return ""
}

func (rr *recoveryRig) poolStateOf(hid string) (poolRoomState, string) {
	b := rr.pc.b
	b.mu.Lock()
	defer b.mu.Unlock()
	if pr := b.pool.hotel("a").rooms[hid]; pr != nil {
		return pr.state, pr.why
	}
	return "", ""
}

// hotelCalls is the requests hotel a got with method on exactly path.
func (rr *recoveryRig) hotelCalls(method, path string) int {
	f := rr.pc.hotels["a"]
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c.method == method && c.path == path {
			n++
		}
	}
	return n
}

func (rr *recoveryRig) deletes(hid string) int { return rr.hotelCalls("DELETE", "/v1/sandboxes/"+hid) }

// poolCreates is the pool creates hotel a got (customer creates carry no pool
// label).
func (rr *recoveryRig) poolCreates() int {
	n := 0
	for _, c := range rr.pc.hotels["a"].creates() {
		if bytes.Contains(c.body, []byte(`"`+poolLabel+`"`)) {
			n++
		}
	}
	return n
}

// readings is every usage reading on disk.
func (rr *recoveryRig) readings() []usageReading {
	mustFlush(rr.t, rr.pc.b.usageMeter)
	return logReadings(rr.t, filepath.Join(rr.pc.stateDir, usageDirName))
}

func lastSeq(rs []usageReading) int64 {
	var n int64
	for _, r := range rs {
		n = max(n, r.Seq)
	}
	return n
}

// billingRuns is the runs with a billable reading after seq that is not an
// ended one: the runs billing goes on for.
func billingRuns(rs []usageReading, after int64) map[string]bool {
	out := map[string]bool{}
	for _, r := range rs {
		if r.Seq > after && r.Billable == nil && r.State != "ended" {
			out[r.Run] = true
		}
	}
	return out
}

// meterASecondOn lets a second pass, syncs hotel a and has the meter write
// a reading for every run whose seconds grew, so a run that goes on shows
// in the readings whatever usage_meter_every_seconds is.
func (rr *recoveryRig) meterASecondOn() {
	rr.t.Helper()
	time.Sleep(1100 * time.Millisecond)
	rr.pc.sync("a")
	rr.pc.b.usageMeter.checkpoint(time.Now())
}

// segments is the claim journal's segment files, oldest first.
func (rr *recoveryRig) segments() []string {
	segs, _ := filepath.Glob(filepath.Join(rr.pc.stateDir, claimJournalDirName, "gen-*", "*.jsonl"))
	sort.Strings(segs)
	return segs
}

// cutLastLines takes the last n lines off file path, as a power loss of
// acknowledged records would.
func cutLastLines(t *testing.T, path string, n int) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) < n {
		t.Fatalf("%s holds %d lines, want at least %d", path, len(lines), n)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines[:len(lines)-n], "")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeRevoked appends what PR 7 writes when a bulk delete catches the
// claimed create of key (body) after its won, before the 409 leaves: a
// revoked of run carrying the request's new outcome. It returns the 409's
// body.
func (rr *recoveryRig) writeRevoked(run, key string, body []byte) []byte {
	c := &capture{hdr: http.Header{}, status: 200}
	compatErr(c, 409, "deleted_during_create", "a delete matched this create's labels after it was created; the room is deleted", 0)
	now := time.Now().UnixMilli()
	rr.pc.writeRecord("revoked", map[string]any{"run_id": run, "revoked_at": now, "end_at": now,
		"outcome": map[string]any{"guest": "g1", "request_key": key, "fingerprint": bodyFingerprint(body), "at": now,
			"answer": map[string]any{"status": 409, "body": c.buf.Bytes(), "headers": map[string][]string{}}}})
	return c.buf.Bytes()
}

// setConfig changes the config file the next restart loads.
func (rr *recoveryRig) setConfig(mutate func(c *config)) {
	rr.t.Helper()
	raw, err := os.ReadFile(rr.pc.cfgPath)
	if err != nil {
		rr.t.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		rr.t.Fatal(err)
	}
	mutate(&cfg)
	raw, _ = json.Marshal(cfg)
	if err := os.WriteFile(rr.pc.cfgPath, raw, 0o600); err != nil {
		rr.t.Fatal(err)
	}
}

// savedIdemIn is the idempotency section of client-state.json in stateDir.
func savedIdemIn(t *testing.T, stateDir string) map[string]savedIdem {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	var st savedState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	return st.Idem
}

// copyTree copies the files under src to dst.
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), raw, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// treeDigest is the sha256 of every file under dir, by relative path.
func treeDigest(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		out[rel] = claimSHA256(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameDigest(a, b map[string]string) bool {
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

// wantUnknown checks a 409 request_outcome_unknown with no Retry-After.
func wantUnknown(t *testing.T, what string, r claimReply) {
	t.Helper()
	if r.status != 409 || r.code() != "request_outcome_unknown" || r.hdr.Get("Retry-After") != "" {
		t.Fatalf("%s: %d %v %s, want 409 request_outcome_unknown without Retry-After", what, r.status, r.hdr, r.body)
	}
}

// wantSetAside checks that room hid of hotel a is the pool's and set aside
// (quarantined), and that nothing deleted it.
func (rr *recoveryRig) wantSetAside(what, hid string) {
	rr.t.Helper()
	if g := rr.guestOf(hid); g != poolGuestID {
		rr.t.Fatalf("%s (%s): guest %q, want the pool's (never adopted)", what, hid, g)
	}
	if st, why := rr.poolStateOf(hid); st != poolQuarantined {
		rr.t.Fatalf("%s (%s) is %q (%s), want set aside (quarantined)", what, hid, st, why)
	}
	if n := rr.deletes(hid); n != 0 {
		rr.t.Fatalf("%s (%s): %d deletes, want none", what, hid, n)
	}
}

// Round 4 finding 1(f): a trusted won names B; A, another claim attempt of
// the same request, is still listed: B is mapped and A deleted, after its
// hotel has listed once.
func TestRequestLevelWonWinsOverAttempts(t *testing.T) {
	rr := newRecoveryRig(t, 3)
	rr.decide = func(n int, req map[string]any) claimResult {
		a := rr.takeReady() // sbx-1, superseded
		b := rr.takeReady() // sbx-2, the winner
		return claimResult{win: rr.win(req, b, a)}
	}
	got, run := rr.claimed("K")
	rr.install("sbx-2", run)
	rr.restart()
	rr.pc.step("a") // the hotel has not listed since the restart: nothing acts
	if n := rr.deletes("sbx-1"); n != 0 {
		t.Fatalf("%d deletes of A before its hotel listed, want none", n)
	}
	rr.settle()
	if g := rr.guestOf("sbx-2"); g != "g1" {
		t.Fatalf("B's guest %q after the restart, want g1 (mapped from the trusted won)", g)
	}
	if n := rr.deletes("sbx-1"); n != 1 {
		t.Fatalf("%d deletes of A, the superseded attempt, want 1", n)
	}
	if n := rr.deletes("sbx-2"); n != 0 {
		t.Fatalf("%d deletes of B, the winner, want none", n)
	}
	if again := rr.create("K", claimCreateBody("a")); again.status != 201 || !bytes.Equal(again.body, got.body) {
		t.Fatalf("same-key retry: %d %s, want the 201 %s", again.status, again.body, got.body)
	}
	if n := rr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1", n)
	}
}

// Round 4 finding 1: a claim's won; a bulk delete revokes A and the 409
// leaves; the claims folder is then restored to a copy from before the won.
// A (pool label, claim receipt) is never adopted and never deleted by
// recovery, and nothing bills it.
func TestRollbackNeverAdoptsOrDeletes(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		name := "deleting at its hotel"
		if !accepted {
			name = "the hotel never accepted the delete"
		}
		t.Run(name, func(t *testing.T) {
			rr := newRecoveryRig(t, 2)
			snap := t.TempDir()
			claims, idFile := filepath.Join(rr.pc.stateDir, claimJournalDirName), filepath.Join(rr.pc.stateDir, claimJournalIDName)
			copyTree(t, claims, filepath.Join(snap, claimJournalDirName)) // the folder before the won
			idRaw, err := os.ReadFile(idFile)
			if err != nil {
				t.Fatal(err)
			}
			body := claimCreateBody("a")
			_, run := rr.claimed("K")
			rr.install("sbx-1", run)
			if accepted {
				// The hotel accepted the delete: the room is deleting there,
				// hidden from its lists.
				rr.mh.mu.Lock()
				rr.mh.hidden["sbx-1"] = true
				rr.mh.mu.Unlock()
			}
			rr.writeRevoked(run, "K", body)
			rs := rr.readings()
			var lastSecs int64
			for _, r := range readingsOf(rs, run) {
				lastSecs = max(lastSecs, r.Seconds)
			}
			before := lastSeq(rs)
			rr.pc.b.pool.close()
			if err := os.RemoveAll(claims); err != nil {
				t.Fatal(err)
			}
			copyTree(t, filepath.Join(snap, claimJournalDirName), claims)
			if err := os.WriteFile(idFile, idRaw, 0o600); err != nil {
				t.Fatal(err)
			}
			rr.restart()
			if s := rr.journalState(); s != "complete" {
				t.Fatalf("journal %s after the restore, want complete (a consistent copy)", s)
			}
			rr.settle()
			if accepted {
				if g := rr.guestOf("sbx-1"); g != "" {
					t.Fatalf("A, deleting at its hotel, is in the room map as %q", g)
				}
				if n := rr.deletes("sbx-1"); n != 0 {
					t.Fatalf("recovery deleted A: %d deletes", n)
				}
			} else {
				rr.wantSetAside("A", "sbx-1")
			}
			for _, r := range rr.readings() {
				if r.Seq <= before {
					continue
				}
				if r.Run == run && r.Seconds > lastSecs {
					t.Fatalf("A's run billed on after the restore: %+v (had %d s)", r, lastSecs)
				}
				if r.Run != run && strings.HasPrefix(r.Run, "a.sbx-1") && (r.Guest != poolGuestID || !notBillable(r)) {
					t.Fatalf("a reading of A after the restore is not the pool's, not billable: %+v", r)
				}
			}
		})
	}
}

// Round 3 finding 1: A's won is readable, and the segment holding its later
// revoked, cancel or granted is lost: the retry gets 409
// request_outcome_unknown, never a 201, and A is set aside.
func TestLostLaterHistoryAnswers409(t *testing.T) {
	for _, later := range []string{"revoked", "cancel", "granted"} {
		t.Run(later, func(t *testing.T) {
			rr := newRecoveryRig(t, 2)
			body := claimCreateBody("a")
			_, run := rr.claimed("K")
			rr.install("sbx-1", run)
			rr.restart() // the won's segment closes; later records go to a new one
			rr.settle()
			kept := len(rr.segments())
			switch later {
			case "revoked":
				rr.writeRevoked(run, "K", body)
			case "cancel":
				rr.pc.writeRecord("cancel", map[string]any{"run_id": run})
			case "granted":
				rr.pc.writeRecord("granted", map[string]any{"run_id": run, "op_id": newUUID(), "lifetime_seconds": 1200})
			}
			rr.pc.b.pool.close()
			segs := rr.segments()
			if len(segs) != kept+1 {
				t.Fatalf("%d segments, want %d", len(segs), kept+1)
			}
			if err := os.Remove(segs[len(segs)-1]); err != nil {
				t.Fatal(err)
			}
			rr.restart()
			if s := rr.journalState(); s != "incomplete" {
				t.Fatalf("journal %s, want incomplete", s)
			}
			again := rr.create("K", body)
			wantUnknown(t, "same-key retry", again)
			if again2 := rr.create("K", body); again2.status != 409 || !bytes.Equal(again2.body, again.body) {
				t.Fatalf("second retry: %d %s, want the same 409 %s", again2.status, again2.body, again.body)
			}
			if other := rr.create("K", claimCreateBody("b")); other.status != 422 || other.code() != "idempotency_key_reused" {
				t.Fatalf("retry with another body: %d %s, want 422", other.status, other.body)
			}
			if n := rr.claimCalls(); n != 1 {
				t.Fatalf("claim path called %d times, want 1", n)
			}
			rr.settle()
			rr.wantSetAside("A", "sbx-1")
			if _, why := rr.poolStateOf("sbx-1"); !strings.Contains(why, "untrusted") {
				t.Fatalf("A set aside for %q, want its untrusted record", why)
			}
			if err := rr.pc.b.saveCompat(); err != nil {
				t.Fatal(err)
			}
			if e, ok := savedIdemIn(t, rr.pc.stateDir)[replayKey("g1", "K")]; ok {
				t.Fatalf("client-state.json holds the 409 for K: %d %s", e.Status, e.Body)
			}
		})
	}
}

// Round 7 finding B1: a claim answers 201; the segment holding its whole won
// is lost while client-state.json survives. After the restart the journal is
// incomplete, A is set aside, the retry is a fresh request with a fresh
// admission (claims stay off, so it goes cold), and exactly one billable run
// goes on.
func TestWholeWonLostCacheSurvives(t *testing.T) {
	rr := newRecoveryRig(t, 2)
	body := claimCreateBody("a")
	_, run := rr.claimed("K")
	rr.install("sbx-1", run)
	if err := rr.pc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	if _, ok := savedIdemIn(t, rr.pc.stateDir)[replayKey("g1", "K")]; ok {
		t.Fatal("client-state.json holds the claim answer")
	}
	before := lastSeq(rr.readings())
	rr.pc.b.pool.close()
	for _, s := range rr.segments() {
		if err := os.Remove(s); err != nil {
			t.Fatal(err)
		}
	}
	rr.restart()
	if s := rr.journalState(); s != "incomplete" {
		t.Fatalf("journal %s, want incomplete", s)
	}
	rr.pc.up("a")
	again := rr.create("K", body)
	newID := roomIDOf(again)
	if again.status != 201 || newID == "" || newID == run {
		t.Fatalf("same-key retry: %d %s, want a fresh 201 for a new room", again.status, again.body)
	}
	if n := rr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1 (claims stay off on an incomplete journal)", n)
	}
	rr.settle()
	rr.wantSetAside("A", "sbx-1")
	b := rr.pc.b
	b.mu.Lock()
	var coldRun string
	if rm := b.byUUID[newID]; rm != nil {
		coldRun = rm.runID()
	}
	b.mu.Unlock()
	if coldRun == "" {
		t.Fatalf("the retry's room %s is not in the room map", newID)
	}
	rr.meterASecondOn()
	if got := billingRuns(rr.readings(), before); len(got) != 1 || !got[coldRun] {
		t.Fatalf("billing runs after the restart %v, want only the retry's room %s", got, coldRun)
	}
}

// A won then a cancel: the retry is not replayed as a 201. A won then a
// revoked with a 409: the retry gets that 409.
func TestEffectiveOutcomeHonoursLaterRecords(t *testing.T) {
	t.Run("cancel", func(t *testing.T) {
		rr := newRecoveryRig(t, 2)
		body := claimCreateBody("a")
		got, run := rr.claimed("K")
		rr.pc.writeRecord("cancel", map[string]any{"run_id": run}) // the cancel path of a won not acknowledged in time
		rr.restart()
		rr.settle()
		again := rr.create("K", body)
		if bytes.Equal(again.body, got.body) || roomIDOf(again) == run {
			t.Fatalf("retry after won and cancel: %d %s, the cancelled 201 replayed", again.status, again.body)
		}
		if again.status != 201 || rr.claimCalls() != 2 {
			t.Fatalf("retry after won and cancel: %d %s, %d claim calls; want a fresh request that claims again", again.status, again.body, rr.claimCalls())
		}
	})
	t.Run("revoked", func(t *testing.T) {
		rr := newRecoveryRig(t, 2)
		body := claimCreateBody("a")
		_, run := rr.claimed("K")
		rr.install("sbx-1", run)
		want := rr.writeRevoked(run, "K", body)
		rr.restart()
		if again := rr.create("K", body); again.status != 409 || !bytes.Equal(again.body, want) {
			t.Fatalf("retry after won and revoked: %d %s, want the revoked's 409 %s", again.status, again.body, want)
		}
	})
}

// Round 5 finding 1: K gets a claim 201, then the whole state_dir is lost. A
// is set aside with no further billing; a retry of K passes a fresh
// admission and may get a new room.
func TestLostKeyIsANewRequest(t *testing.T) {
	rr := newRecoveryRig(t, 2)
	body := claimCreateBody("a")
	_, run := rr.claimed("K")
	rr.install("sbx-1", run)
	rr.pc.b.pool.close()
	if err := os.RemoveAll(rr.pc.stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rr.pc.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rr.restart()
	if s := rr.journalState(); s != "complete" {
		t.Fatalf("journal %s, want a new, complete one", s)
	}
	rr.settle()
	rr.wantSetAside("A", "sbx-1")
	rr.meterASecondOn()
	for _, r := range rr.readings() {
		if r.Run == run || (strings.HasPrefix(r.Run, "a.sbx-1") && !notBillable(r)) {
			t.Fatalf("A billed after the loss: %+v", r)
		}
	}
	again := rr.create("K", body)
	if again.status != 201 || roomIDOf(again) == run {
		t.Fatalf("retry of K: %d %s, want a fresh 201", again.status, again.body)
	}
	if n := rr.claimCalls(); n != 2 {
		t.Fatalf("claim path called %d times, want 2 (the retry passed a fresh admission)", n)
	}
}

// A request that went cold, a crash, the same key: today's replay cache
// answers exactly as today, for a guest with ready_rooms as for one without.
func TestNoClaimWonFallsToTodaysCache(t *testing.T) {
	rr := newRecoveryRig(t, 1)
	rr.decide = func(int, map[string]any) claimResult { return claimResult{} } // no ready room fits: today's create
	body := claimCreateBody("a")
	first := rr.create("K", body)
	plain := postCreate(context.Background(), t, rr.pc.srv.URL, "key2", "K", body)
	if first.status != 201 || plain.status != 201 || roomIDOf(first) == "" || roomIDOf(plain) == "" {
		t.Fatalf("cold creates: g1 %d %s, g2 %d %s", first.status, first.body, plain.status, plain.body)
	}
	if err := rr.pc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	rr.restart()
	for _, c := range []struct {
		name, key string
		want      claimReply
		body      []byte
	}{{"g1", "key1", first, body}, {"g1, another body", "key1", first, claimCreateBody("b")}, {"g2", "key2", plain, body}} {
		got := postCreate(context.Background(), t, rr.pc.srv.URL, c.key, "K", c.body)
		if got.status != c.want.status || !bytes.Equal(got.body, c.want.body) || got.hdr.Get("Content-Type") != "application/json" {
			t.Fatalf("%s replay: %d %s, want %d %s", c.name, got.status, got.body, c.want.status, c.want.body)
		}
		for k := range got.hdr {
			if strings.HasPrefix(k, "X-Room-") || k == "X-Broker-Placement-Tier" {
				t.Fatalf("%s replay carries %s: today's cache replays status, body and content type only", c.name, k)
			}
		}
	}
	if n := rr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1", n)
	}
}

// Journal replacement: the operator names the old journal id; at the next
// start it moves aside unread and a new journal starts. The old journal's
// claimed room is set aside (its receipts show a claim), its never-claimed
// room is ready again, and its key is a new request.
func TestNewJournalIdSetsAsideTheOldHistory(t *testing.T) {
	rr := newRecoveryRig(t, 2)
	body := claimCreateBody("a")
	_, run := rr.claimed("K")
	rr.install("sbx-1", run)
	idFile := filepath.Join(rr.pc.stateDir, claimJournalIDName)
	oldID, err := readClaimText(idFile)
	if err != nil {
		t.Fatal(err)
	}
	rr.pc.b.pool.close()
	old := treeDigest(t, filepath.Join(rr.pc.stateDir, claimJournalDirName))
	rr.setConfig(func(c *config) { c.ReadyRooms.ReplaceClaimsJournal = oldID })
	rr.restart()
	newID, err := readClaimText(idFile)
	if err != nil || newID == oldID {
		t.Fatalf("claims.id %q (%v) after the replacement, want a new id", newID, err)
	}
	aside := filepath.Join(rr.pc.stateDir, "claims-aside-"+oldID)
	if id, err := readClaimText(filepath.Join(aside, claimJournalIDName)); err != nil || id != oldID {
		t.Fatalf("the old claims.id aside: %q %v", id, err)
	}
	if got := treeDigest(t, filepath.Join(aside, claimJournalDirName)); !sameDigest(got, old) {
		t.Fatalf("the old journal changed when it moved aside: %v, want %v", got, old)
	}
	if s := rr.journalState(); s != "complete" {
		t.Fatalf("new journal %s, want complete", s)
	}
	rr.settle()
	rr.wantSetAside("A", "sbx-1")
	if st, why := rr.poolStateOf("sbx-2"); st != poolReady {
		t.Fatalf("the never-claimed room is %q (%s), want ready again", st, why)
	}
	if again := rr.create("K", body); again.status != 201 || roomIDOf(again) == run || rr.claimCalls() != 2 {
		t.Fatalf("retry of K: %d %s, %d claim calls; want a new request", again.status, again.body, rr.claimCalls())
	}
	rr.restart() // the setting stays: nothing moves again
	if id, _ := readClaimText(idFile); id != newID {
		t.Fatalf("claims.id %q after a second start, want %q", id, newID)
	}
	if got := treeDigest(t, filepath.Join(aside, claimJournalDirName)); !sameDigest(got, old) {
		t.Fatal("the old journal changed at a second start")
	}
	if s := rr.journalState(); s != "complete" {
		t.Fatalf("journal %s after a second start, want complete", s)
	}
}

// Blocker 2: the active segment loses its tail, which held A's acknowledged
// won (and X's later revoked). The journal is incomplete; A is set aside,
// not deleted; no reaper runs. X, whose won is still readable, is set aside
// too, never mapped back from it, and its key answers 409
// request_outcome_unknown.
func TestActiveTailLossSetsAsideTheClaimedRoom(t *testing.T) {
	rr := newRecoveryRig(t, 3)
	body := claimCreateBody("a")
	_, runX := rr.claimed("K0")
	rr.install("sbx-1", runX)
	// A bulk delete revokes X; the hotel has not accepted its delete yet, so
	// X is still listed.
	rr.writeRevoked(runX, "K0", body)
	_, runA := rr.claimed("K1")
	rr.install("sbx-2", runA)
	rr.pc.b.pool.close()
	segs := rr.segments()
	cutLastLines(t, segs[len(segs)-1], 2) // the revoked and A's won, both acknowledged
	creates, deletes := rr.poolCreates(), len(rr.pc.hotels["a"].roomDeletes())
	rr.restart()
	if s := rr.journalState(); s != "incomplete" {
		t.Fatalf("journal %s, want incomplete", s)
	}
	rr.settle()
	rr.wantSetAside("A", "sbx-2")
	rr.wantSetAside("X", "sbx-1")
	if n, m := rr.poolCreates()-creates, len(rr.pc.hotels["a"].roomDeletes())-deletes; n != 0 || m != 0 {
		t.Fatalf("%d pool creates and %d deletes after the restart, want none (no reaper on an incomplete journal)", n, m)
	}
	wantUnknown(t, "X's key", rr.create("K0", body))
	again := rr.create("K1", body)
	if again.status != 201 || roomIDOf(again) == runA || rr.claimCalls() != 2 {
		t.Fatalf("A's key: %d %s, %d claim calls; want a fresh request that goes cold", again.status, again.body, rr.claimCalls())
	}
}

// Blocker 2: the whole segment holding A's won is gone. The journal is
// incomplete; A is set aside, not deleted; no reaper runs.
func TestWinnerSegmentGone(t *testing.T) {
	rr := newRecoveryRig(t, 3)
	body := claimCreateBody("a")
	_, runA := rr.claimed("K")
	rr.install("sbx-1", runA)
	rr.restart() // A's won's segment closes
	rr.settle()
	_, runB := rr.claimed("K2")
	rr.install("sbx-2", runB)
	rr.pc.b.pool.close()
	segs := rr.segments()
	if len(segs) != 2 {
		t.Fatalf("%d segments, want 2", len(segs))
	}
	if err := os.Remove(segs[0]); err != nil {
		t.Fatal(err)
	}
	creates, deletes := rr.poolCreates(), len(rr.pc.hotels["a"].roomDeletes())
	rr.restart()
	if s := rr.journalState(); s != "incomplete" {
		t.Fatalf("journal %s, want incomplete", s)
	}
	rr.settle()
	rr.wantSetAside("A", "sbx-1")
	rr.wantSetAside("B, whose won is past the loss", "sbx-2")
	if n, m := rr.poolCreates()-creates, len(rr.pc.hotels["a"].roomDeletes())-deletes; n != 0 || m != 0 {
		t.Fatalf("%d pool creates and %d deletes after the restart, want none (no reaper on an incomplete journal)", n, m)
	}
	if again := rr.create("K", body); again.status != 201 || roomIDOf(again) == runA || rr.claimCalls() != 2 {
		t.Fatalf("A's key: %d %s, %d claim calls; want a fresh request that goes cold", again.status, again.body, rr.claimCalls())
	}
}

// Round 2 finding 8: a claim's won, a matching tombstone revokes A, the 409
// is sent; restart; the same key gets that 409, another body 422, and no
// cache file holds either.
func TestBulkDelete409ReplaysAs409AfterRestart(t *testing.T) {
	rr := newRecoveryRig(t, 2)
	body := claimCreateBody("a")
	_, run := rr.claimed("K")
	rr.install("sbx-1", run)
	want := rr.writeRevoked(run, "K", body)
	rr.restart()
	again := rr.create("K", body)
	if again.status != 409 || !bytes.Equal(again.body, want) || again.code() != "deleted_during_create" || again.hdr.Get("Retry-After") != "" {
		t.Fatalf("same key after the restart: %d %v %s, want the revoked's 409 %s", again.status, again.hdr, again.body, want)
	}
	if other := rr.create("K", claimCreateBody("b")); other.status != 422 {
		t.Fatalf("another body: %d %s, want 422", other.status, other.body)
	}
	if n := rr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1", n)
	}
	if err := rr.pc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	if e, ok := savedIdemIn(t, rr.pc.stateDir)[replayKey("g1", "K")]; ok {
		t.Fatalf("client-state.json holds K: %d %s", e.Status, e.Body)
	}
}

// Design 2.7: a won written but not synced, then a process kill. The kill is
// modelled in the files: the won's bytes stay (a killed process keeps its
// page cache) and the head files are as they were before the won's batch.
// The record survives and is trusted: a keyed retry replays it, no second
// claim runs, and at most one run bills. PR 6 installs a room only once its
// won is acknowledged, so nothing is installed here.
func TestClaimWonSurvivesProcessKill(t *testing.T) {
	rr := newRecoveryRig(t, 2)
	heads, _ := filepath.Glob(filepath.Join(rr.pc.stateDir, claimJournalDirName, "gen-*", "ack-head-*"))
	if len(heads) != 2 {
		t.Fatalf("%d head files, want 2", len(heads))
	}
	saved := map[string][]byte{}
	for _, p := range heads {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		saved[p] = raw
	}
	body := claimCreateBody("a")
	got, run := rr.claimed("K")
	before := lastSeq(rr.readings())
	rr.pc.b.pool.close()
	for p, raw := range saved {
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rr.restart()
	if s := rr.journalState(); s != "complete" {
		t.Fatalf("journal %s, want complete (a record past the head is not loss)", s)
	}
	again := rr.create("K", body)
	if again.status != 201 || !bytes.Equal(again.body, got.body) || !sameRoomHeaders(got.hdr, again.hdr) {
		t.Fatalf("retry after the kill: %d %v %s, want the 201 %v %s", again.status, again.hdr, again.body, got.hdr, got.body)
	}
	if n := rr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1", n)
	}
	rr.settle()
	rr.meterASecondOn()
	for r := range billingRuns(rr.readings(), before) {
		if r != run {
			t.Fatalf("run %s bills after the kill; the only run the key may bill is %s", r, run)
		}
	}
}

// Blocker 1 (with PR 6): the broker dies after the claim's won is durable and
// before the 201 reaches the client. The same-key retry gets the same body
// and X-Room-Receipt, and the room's one run goes on. PR 6's install is done
// by the rig between the won and the restart, where PR 6 does it before the
// answer leaves.
func TestClaimCrashAfterWonReplaysTheSameRoom(t *testing.T) {
	rr := newRecoveryRig(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wins := make(chan *claimWin, 1)
	rr.decide = func(n int, req map[string]any) claimResult {
		w := rr.win(req, rr.takeReady())
		wins <- w
		cancel() // the client hears nothing from here on
		return claimResult{win: w}
	}
	body := claimCreateBody("a")
	if got := postCreate(ctx, t, rr.pc.srv.URL, "key1", "K", body); got.status != 0 {
		t.Fatalf("the client got %d %s, want no answer", got.status, got.body)
	}
	w := <-wins
	waitFor(t, "the claim's won", func() bool { return rr.pc.b.pool.claimOutcome(replayKey("g1", "K")) != nil })
	rr.install(w.hid, w.attemptID)
	rr.meterASecondOn()
	first := readingsOf(rr.readings(), w.attemptID)
	rr.restart()
	rr.decide = nil
	again := rr.create("K", body)
	if again.status != 201 || roomIDOf(again) != w.attemptID || again.hdr.Get("X-Room-Receipt") != base64.URLEncoding.EncodeToString(w.receipt2) {
		t.Fatalf("retry: %d %v %s, want the 201 of %s with its receipt", again.status, again.hdr, again.body, w.attemptID)
	}
	if n := rr.claimCalls(); n != 1 {
		t.Fatalf("claim path called %d times, want 1", n)
	}
	rr.settle()
	rr.meterASecondOn()
	if g := rr.guestOf(w.hid); g != "g1" {
		t.Fatalf("the claimed room's guest %q after the restart, want g1", g)
	}
	rs := readingsOf(rr.readings(), w.attemptID)
	if len(first) == 0 || len(rs) <= len(first) || endedCount(rs) != 0 || rs[len(rs)-1].StartedAt != first[0].StartedAt {
		t.Fatalf("readings of %s: %+v, want the one run going on from %+v", w.attemptID, rs, first)
	}
}

// After a restart the replay of a claim's 201 carries every X-Room-* header
// and the placement tier, with the body byte for byte.
func TestReplayCarriesTheReceiptHeaders(t *testing.T) {
	rr := newRecoveryRig(t, 1)
	got, run := rr.claimed("K")
	rr.install("sbx-1", run)
	rr.restart()
	again := rr.create("K", claimCreateBody("a"))
	if again.status != 201 || !bytes.Equal(again.body, got.body) || !sameRoomHeaders(got.hdr, again.hdr) ||
		again.hdr.Get("X-Room-Receipt") == "" || again.hdr.Get("X-Broker-Placement-Tier") != "prefer" {
		t.Fatalf("replay: %d %v %s, want %v %s", again.status, again.hdr, again.body, got.hdr, got.body)
	}
}

// Recovery is done when the broker has loaded, before any sync: the claim
// map, the mappings and the cleanups are there and nothing has listed the
// hotel. The first sync maps the winner at once.
func TestRecoveryRunsBeforeTheFirstSync(t *testing.T) {
	rr := newRecoveryRig(t, 3)
	rr.decide = func(n int, req map[string]any) claimResult {
		a := rr.takeReady()
		b := rr.takeReady()
		return claimResult{win: rr.win(req, b, a)}
	}
	got, run := rr.claimed("K")
	rr.install("sbx-2", run)
	lists := rr.hotelCalls("GET", "/v1/sandboxes")
	rr.restart()
	if n := rr.hotelCalls("GET", "/v1/sandboxes"); n != lists {
		t.Fatalf("%d hotel lists during the load, want none", n-lists)
	}
	b := rr.pc.b
	b.mu.Lock()
	cm, mapped := b.pool.mappings["a.sbx-2"]
	_, clean := b.pool.cleanups["a.sbx-1"]
	replayed := b.pool.replayed
	b.mu.Unlock()
	if !replayed || !mapped || cm.m.run != run || !clean {
		t.Fatalf("after the load: replayed %v, mapping %+v %v, cleanup of A %v", replayed, cm, mapped, clean)
	}
	if again := rr.create("K", claimCreateBody("a")); again.status != 201 || !bytes.Equal(again.body, got.body) {
		t.Fatalf("replay before any sync: %d %s", again.status, again.body)
	}
	rr.pc.sync("a")
	if n := rr.hotelCalls("GET", "/v1/sandboxes"); n == lists {
		t.Fatal("a sync made no list call: the count above proves nothing")
	}
	if g := rr.guestOf("sbx-2"); g != "g1" {
		t.Fatalf("after the first sync the winner's guest is %q, want g1", g)
	}
}

// A hotel read at recovery gives up after its bound (10 s; shorter here):
// the room it was for stays set aside, unverified, is read again later and
// is never deleted.
func TestRecoveryHotelReadTimesOut(t *testing.T) {
	if poolReadTimeout != 10*time.Second {
		t.Fatalf("recovery read bound %s, want 10s (design 2.6 step 7)", poolReadTimeout)
	}
	rr := newRecoveryRig(t, 1)
	old := poolReadTimeout
	poolReadTimeout = 300 * time.Millisecond
	t.Cleanup(func() { poolReadTimeout = old })
	gate := make(chan struct{})
	t.Cleanup(func() { close(gate) })
	rr.mh.mu.Lock()
	rr.mh.receiptsGate = gate // the hotel does not answer receipts reads
	rr.mh.mu.Unlock()
	rr.restart()
	rr.pc.up("a")
	start := time.Now()
	rr.pc.step("a")
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the step took %s with a hung receipts read", took)
	}
	st, why := rr.poolStateOf("sbx-1")
	if st != poolUnverified || !strings.Contains(why, "receipts not read") {
		t.Fatalf("room after a timed-out read: %q (%s), want unverified, read again later", st, why)
	}
	// The hotel side sees the read end once the broker's side has hung up.
	waitFor(t, "the given-up receipts read at the hotel", func() bool {
		return rr.hotelCalls("GET", "/v1/sandboxes/sbx-1/receipts") == 1
	})
	if n := rr.deletes("sbx-1"); n != 0 {
		t.Fatalf("%d deletes of the unread room, want none", n)
	}
}

// While the claim journal cannot be read (its open failed and is retried), a
// keyed request on the phase 2 path cannot know its key's claim outcome: it
// gets 503 sold_out with Retry-After and nothing runs. Once the late open
// reads the journal, the key replays.
func TestKeyedRetryWaitsForTheClaimRecords(t *testing.T) {
	rr := newRecoveryRig(t, 2)
	body := claimCreateBody("a")
	got, run := rr.claimed("K")
	rr.install("sbx-1", run)
	old := poolOpenJournal
	poolOpenJournal = func(string) (*claimJournal, claimJournalHeads, error) {
		return nil, claimJournalHeads{}, errors.New("claim journal: a head file cannot be read: input/output error")
	}
	t.Cleanup(func() { poolOpenJournal = old })
	rr.restart()
	if s := rr.journalState(); s != "unavailable" {
		t.Fatalf("journal %s, want unavailable", s)
	}
	creates := len(rr.pc.hotels["a"].creates())
	wait := rr.create("K", body)
	if wait.status != 503 || wait.code() != "sold_out" || wait.hdr.Get("Retry-After") != "1" {
		t.Fatalf("keyed retry before the journal is read: %d %v %s, want 503 sold_out with Retry-After: 1", wait.status, wait.hdr, wait.body)
	}
	if n := len(rr.pc.hotels["a"].creates()) - creates; n != 0 || rr.claimCalls() != 1 {
		t.Fatalf("%d hotel creates and %d claim calls, want nothing run", n, rr.claimCalls())
	}
	poolOpenJournal = old
	j, _, err := openClaimJournal(rr.pc.stateDir)
	rr.pc.b.noteJournalOpen(j, err) // the retry's late open
	if again := rr.create("K", body); again.status != 201 || !bytes.Equal(again.body, got.body) {
		t.Fatalf("retry once the journal is read: %d %s, want the 201", again.status, again.body)
	}
}

// The rollback is the guest flag set to false. A key whose create won a claim
// stays that claim's key with the flag off, by PATCH (no restart) or in the
// config at a restart: the same body replays the claim's 201 with its
// receipt headers, another body gets 422, and neither makes a room. A new key
// is a cold create, as today (the positive control: the flag is off).
func TestClaimKeyAfterTheFlagIsOff(t *testing.T) {
	for _, how := range []string{"patch", "restart"} {
		t.Run(how, func(t *testing.T) {
			rr := newRecoveryRig(t, 1)
			body := claimCreateBody("a")
			got, run := rr.claimed("K")
			rr.install("sbx-1", run)
			if how == "patch" {
				if status, doc := rr.pc.operator("PATCH", "/v1/broker/guests/g1", map[string]any{"ready_rooms": false}); status != 200 {
					t.Fatalf("PATCH ready_rooms false: %d %v", status, doc)
				}
			} else {
				rr.setConfig(func(c *config) { c.Guests[0].ReadyRooms = false })
				rr.restart()
				rr.pc.up("a") // a cold create could reach the hotel
			}
			creates0 := len(rr.pc.hotels["a"].creates())
			again := rr.create("K", body)
			if again.status != 201 || !bytes.Equal(again.body, got.body) || !sameRoomHeaders(got.hdr, again.hdr) {
				t.Fatalf("same-key retry with the flag off: %d %v %s, want the claim's %v %s", again.status, again.hdr, again.body, got.hdr, got.body)
			}
			other := rr.create("K", claimCreateBody("b"))
			if other.status != 422 || other.code() != "idempotency_key_reused" {
				t.Fatalf("another body with the flag off: %d %s, want 422 idempotency_key_reused", other.status, other.body)
			}
			if n := len(rr.pc.hotels["a"].creates()) - creates0; n != 0 {
				t.Fatalf("the claim key made %d hotel creates with the flag off, want none", n)
			}
			if cold := rr.create("K2", body); cold.status != 201 || len(rr.pc.hotels["a"].creates())-creates0 != 1 {
				t.Fatalf("new key with the flag off: %d %s, want today's cold 201", cold.status, cold.body)
			}
			if n := rr.claimCalls(); n != 1 {
				t.Fatalf("claim path called %d times, want 1", n)
			}
		})
	}
}

// While the claim journal cannot be read, a keyed create of a guest with
// ready_rooms on is held back even off the phase 2 path (count 2): its key
// may have a claim outcome the broker has not read. Once the journal is read
// that body gets 422. A guest without ready_rooms is not held back: its
// keyed creates take today's steps whatever the claim journal's state.
func TestOffPathKeyWaitsForTheClaimRecords(t *testing.T) {
	rr := newRecoveryRig(t, 2)
	batch := mustMarshal(map[string]any{"template": "node-22", "lifetime_seconds": 600, "network": "deny_all", "sealed": true,
		"labels": map[string]string{"job": "a"}, "count": 2})
	_, run := rr.claimed("K")
	rr.install("sbx-1", run)
	old := poolOpenJournal
	poolOpenJournal = func(string) (*claimJournal, claimJournalHeads, error) {
		return nil, claimJournalHeads{}, errors.New("claim journal: a head file cannot be read: input/output error")
	}
	t.Cleanup(func() { poolOpenJournal = old })
	rr.restart()
	if s := rr.journalState(); s != "unavailable" {
		t.Fatalf("journal %s, want unavailable", s)
	}
	rr.pc.up("a") // a cold create could reach the hotel
	creates0 := len(rr.pc.hotels["a"].creates())
	wait := rr.create("K", batch)
	if wait.status != 503 || wait.code() != "sold_out" || wait.hdr.Get("Retry-After") != "1" {
		t.Fatalf("count 2 under K before the journal is read: %d %v %s, want 503 sold_out with Retry-After: 1", wait.status, wait.hdr, wait.body)
	}
	if n := len(rr.pc.hotels["a"].creates()) - creates0; n != 0 {
		t.Fatalf("count 2 under K made %d hotel creates before the journal was read", n)
	}
	plain := postCreate(context.Background(), t, rr.pc.srv.URL, "key2", "K", claimCreateBody("a"))
	if plain.status != 201 || len(rr.pc.hotels["a"].creates())-creates0 != 1 {
		t.Fatalf("g2 (no ready_rooms) keyed create while the journal is unread: %d %s, want today's cold 201", plain.status, plain.body)
	}
	poolOpenJournal = old
	j, _, err := openClaimJournal(rr.pc.stateDir)
	rr.pc.b.noteJournalOpen(j, err) // the retry's late open
	other := rr.create("K", batch)
	if other.status != 422 || other.code() != "idempotency_key_reused" {
		t.Fatalf("count 2 under K once the journal is read: %d %s, want 422 idempotency_key_reused", other.status, other.body)
	}
	if n := len(rr.pc.hotels["a"].creates()) - creates0; n != 1 {
		t.Fatalf("%d hotel creates, want g2's one", n)
	}
}

// Slice A's cancel path deletes the claimed room through the front once and
// never again. A room whose delete failed is set aside in this process, and
// recovery deletes it on the trusted cancel's evidence. When the won itself
// did not survive, the cancel ties no room to its run: the room is set aside
// by its receipts and never deleted.
func TestCancelledClaimRoomAtRecovery(t *testing.T) {
	cases := []struct {
		name      string
		disk      func(slow, fail *atomic.Bool) claimJournalDisk
		wantAfter int // deletes of the room after the restart, the failed one included
	}{
		{"won and cancel durable", func(slow, _ *atomic.Bool) claimJournalDisk {
			return claimJournalDisk{sync: func(f *os.File) error {
				if slow.Load() {
					time.Sleep(600 * time.Millisecond) // the won is acknowledged after the handler's wait
				}
				return f.Sync()
			}}
		}, 2},
		{"won voided, cancel durable", func(_, fail *atomic.Bool) claimJournalDisk {
			return claimJournalDisk{syncHead: func(f *os.File) error {
				if fail.CompareAndSwap(true, false) {
					return errors.New("injected head fsync failure")
				}
				return f.Sync()
			}}
		}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rr := newRecoveryRig(t, 2)
			var slow, fail atomic.Bool
			old := poolOpenJournal
			poolOpenJournal = func(dir string) (*claimJournal, claimJournalHeads, error) {
				return openClaimJournalWith(dir, claimJournalOptions{disk: c.disk(&slow, &fail)})
			}
			oldWon, oldCancel := claimWonWait, claimCancelWait
			claimWonWait, claimCancelWait = 200*time.Millisecond, 3*time.Second
			t.Cleanup(func() { poolOpenJournal, claimWonWait, claimCancelWait = old, oldWon, oldCancel })
			rr.restart()
			rr.settle()
			rr.mh.mu.Lock()
			rr.mh.delFail["sbx-1"] = 500
			rr.mh.mu.Unlock()
			slow.Store(true)
			fail.Store(true)
			r := rr.create("K", claimCreateBody("a"))
			slow.Store(false)
			if r.status != 503 || r.code() != "sold_out" {
				t.Fatalf("claim with its won not acknowledged in time: %d %s, want 503 sold_out", r.status, r.body)
			}
			rr.pc.b.claimDeletes.Wait()
			if n := rr.deletes("sbx-1"); n != 1 {
				t.Fatalf("%d deletes of the cancelled claim's room, want the one failed attempt", n)
			}
			rr.settle()
			if st, why := rr.poolStateOf("sbx-1"); st != poolQuarantined || rr.deletes("sbx-1") != 1 {
				t.Fatalf("in this process the room is %q (%s) with %d deletes, want set aside, not deleted again", st, why, rr.deletes("sbx-1"))
			}
			rr.mh.mu.Lock()
			delete(rr.mh.delFail, "sbx-1")
			rr.mh.mu.Unlock()
			rr.restart()
			rr.settle()
			if n := rr.deletes("sbx-1"); n != c.wantAfter {
				t.Fatalf("%d deletes of the room after the restart, want %d", n, c.wantAfter)
			}
			if c.wantAfter == 1 {
				if st, why := rr.poolStateOf("sbx-1"); st != poolQuarantined {
					t.Fatalf("the room with no won is %q (%s), want set aside", st, why)
				}
				return
			}
			f := rr.pc.hotels["a"]
			f.mu.Lock()
			_, there := f.rooms["sbx-1"]
			f.mu.Unlock()
			if there || rr.guestOf("sbx-1") == "g1" {
				t.Fatalf("after recovery's delete: on the hotel %v, guest %q; want gone, never adopted", there, rr.guestOf("sbx-1"))
			}
		})
	}
}

// claimsDirState is every entry under the claims directory (the directory
// itself included) with its kind, size and mtime, and claims.id's.
func claimsDirState(t *testing.T, stateDir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	stat := func(rel string, fi fs.FileInfo) {
		out[rel] = fmt.Sprintf("%v %d %d", fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
	}
	dir := filepath.Join(stateDir, claimJournalDirName)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		stat(rel, fi)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(stateDir, claimJournalIDName))
	if err != nil {
		t.Fatal(err)
	}
	stat("../"+claimJournalIDName, fi)
	return out
}

// Design 2.6 as amended 2 Dec: the 409 request_outcome_unknown of a key a
// readable record of an incomplete journal names is rebuilt at every start
// and writes nothing. Over the same incomplete journal, a retry, a restart
// and the retry again get byte-identical 409s, and no file or directory under
// the claims directory changes: not a size, not an mtime, not the listing.
func TestIncompleteJournal409IsStableAndWritesNothing(t *testing.T) {
	rr := newRecoveryRig(t, 3)
	body := claimCreateBody("a")
	_, run0 := rr.claimed("K0")
	rr.install("sbx-1", run0)
	_, run1 := rr.claimed("K1")
	rr.install("sbx-2", run1)
	rr.pc.b.pool.close()
	segs := rr.segments()
	cutLastLines(t, segs[len(segs)-1], 1) // K1's acknowledged won is lost; K0's stays readable
	before := claimsDirState(t, rr.pc.stateDir)
	if _, ok := before[strings.TrimPrefix(segs[len(segs)-1], filepath.Join(rr.pc.stateDir, claimJournalDirName)+"/")]; !ok {
		t.Fatalf("the snapshot misses the cut segment: %v", before)
	}
	var answers []claimReply
	for i := 0; i < 2; i++ {
		rr.restart()
		if s := rr.journalState(); s != "incomplete" {
			t.Fatalf("start %d: journal %s, want incomplete", i+1, s)
		}
		rr.settle()
		a := rr.create("K0", body)
		wantUnknown(t, fmt.Sprintf("start %d: same-key retry", i+1), a)
		answers = append(answers, a)
	}
	if !bytes.Equal(answers[0].body, answers[1].body) {
		t.Fatalf("the 409 changed across a restart:\n%s\n%s", answers[0].body, answers[1].body)
	}
	if n := rr.claimCalls(); n != 2 {
		t.Fatalf("claim path called %d times, want 2 (K0 and K1 before the loss)", n)
	}
	after := claimsDirState(t, rr.pc.stateDir)
	for rel, was := range before {
		if now, ok := after[rel]; !ok || now != was {
			t.Fatalf("claims directory changed: %s was %q, now %q (present %v)", rel, was, now, ok)
		}
	}
	for rel, now := range after {
		if _, ok := before[rel]; !ok {
			t.Fatalf("claims directory changed: new entry %s (%s)", rel, now)
		}
	}
}
