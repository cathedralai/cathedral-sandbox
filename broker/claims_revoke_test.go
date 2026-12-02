package main

// Tests of delete for claimed rooms (AB#894 phase 2 PR 7; design 4): the
// revoke, the fence, the cleanup until the hotel GET answers 404, and that
// rooms without a mapping keep today's paths. The rig is the mapped chain
// (claims_state_test.go): one hotel "a" behind a mappedHotel, rooms mapped
// as a won claim leaves them.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// setDur sets *p to v for the test. Call it before the chain is built, so
// the restore runs after the chain's workers have stopped.
func setDur(t *testing.T, p *time.Duration, v time.Duration) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// setHook sets *v to f for the test; as setDur, before the chain.
func setHook[T any](t *testing.T, v *T, f T) {
	old := *v
	*v = f
	t.Cleanup(func() { *v = old })
}

// fastRevoke shortens the revoke's bounds: the hotel delete's wait, the
// record's wait and the cleanup's backoff.
func fastRevoke(t *testing.T) {
	setDur(t, &revokeHotelWait, 400*time.Millisecond)
	setDur(t, &revokeRecordWait, 2*time.Second)
	setDur(t, &revokeRetryFirst, 50*time.Millisecond)
	setDur(t, &revokeRetryMax, 200*time.Millisecond)
	old := revokeShortBackoff
	revokeShortBackoff = []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond}
	t.Cleanup(func() { revokeShortBackoff = old })
}

// revokeDisk is a claim journal disk that keeps the lines it wrote and can
// hold the writes of revoked records (a held Sync).
type revokeDisk struct {
	mu    sync.Mutex
	hold  chan struct{}
	lines []string
}

// withRevokeDisk opens every claim journal of the test over a revokeDisk.
func withRevokeDisk(t *testing.T) *revokeDisk {
	d := &revokeDisk{}
	old := poolOpenJournal
	poolOpenJournal = func(dir string) (*claimJournal, claimJournalHeads, error) {
		return openClaimJournalWith(dir, claimJournalOptions{disk: claimJournalDisk{write: d.write}})
	}
	t.Cleanup(func() { poolOpenJournal = old })
	t.Cleanup(d.release)
	return d
}

func (d *revokeDisk) write(f *os.File, p []byte) error {
	if bytes.Contains(p, []byte(`"kind":"revoked"`)) {
		d.mu.Lock()
		h := d.hold
		d.mu.Unlock()
		if h != nil {
			<-h
		}
	}
	_, err := f.Write(p)
	if err == nil {
		d.mu.Lock()
		d.lines = append(d.lines, strings.Split(strings.TrimSpace(string(p)), "\n")...)
		d.mu.Unlock()
	}
	return err
}

// holdRevoked holds every revoked write until release.
func (d *revokeDisk) holdRevoked() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.hold == nil {
		d.hold = make(chan struct{})
	}
}

func (d *revokeDisk) release() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.hold != nil {
		close(d.hold)
		d.hold = nil
	}
}

// records is the bodies of the records of kind written so far.
func (d *revokeDisk) records(kind string) []map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []map[string]any
	for _, l := range d.lines {
		var rec struct {
			Kind string         `json:"kind"`
			Body map[string]any `json:"body"`
		}
		if json.Unmarshal([]byte(l), &rec) == nil && rec.Kind == kind {
			out = append(out, rec.Body)
		}
	}
	return out
}

// newRevokeChain is a mapped chain with its claim journal over a
// revokeDisk. Bounds and hooks a test changes are set before it.
func newRevokeChain(t *testing.T, rooms int, mutate func(c *config)) (*poolChain, *mappedHotel, *revokeDisk) {
	t.Helper()
	d := withRevokeDisk(t)
	pc, mh := newMappedChainWith(t, rooms, mutate)
	return pc, mh, d
}

// mapClaimed maps ready room hid of hotel a to g1 with labels and writes
// its won, as a won claim leaves it, then syncs. It returns the run.
func mapClaimed(pc *poolChain, hid string, labels map[string]string) string {
	pc.t.Helper()
	wonAt := time.Now()
	run := pc.mapRoom(hid, "g1", labels, wonAt)
	pc.writeWon("g1", hid, run, labels, wonAt)
	pc.sync("a")
	return run
}

type revReply struct {
	status int
	hdr    http.Header
	body   []byte
}

func (r revReply) doc() map[string]any {
	var doc map[string]any
	_ = json.Unmarshal(r.body, &doc)
	return doc
}

// code is the error code of a native or a compat error answer.
func (r revReply) code() string {
	doc := r.doc()
	if c := errCode(doc); c != "" {
		return c
	}
	d, _ := doc["detail"].(map[string]any)
	s, _ := d["error"].(string)
	return s
}

// revCall calls pc's broker with key1; compat: as a compat client. It is
// safe off the test goroutine: a call that failed is status 0.
func revCall(pc *poolChain, method, path string, compat bool, body any) revReply {
	var rd io.Reader = http.NoBody
	switch v := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(v)
	default:
		rd = bytes.NewReader(mustMarshal(v))
	}
	req, _ := http.NewRequest(method, pc.srv.URL+path, rd)
	req.Header.Set("Authorization", "Bearer key1")
	req.Header.Set("Content-Type", "application/json")
	if compat {
		req.Header.Set("User-Agent", "ctcli/test")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return revReply{body: []byte(err.Error())}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return revReply{resp.StatusCode, resp.Header, raw}
}

func revokedAtOf(pc *poolChain, bid string) time.Time {
	pc.b.mu.Lock()
	defer pc.b.mu.Unlock()
	if r := pc.b.revocationOf(bid); r != nil {
		return r.at
	}
	return time.Time{}
}

// roomHeld reports whether hotel a's room map holds hid.
func roomHeld(pc *poolChain, hid string) bool {
	pc.b.mu.Lock()
	defer pc.b.mu.Unlock()
	return pc.b.hotelByID("a").rooms[hid] != nil
}

func waitRemoved(t *testing.T, pc *poolChain, hid string) {
	t.Helper()
	waitFor(t, "room "+hid+" removed", func() bool { return !roomHeld(pc, hid) })
}

// capCount is the rooms g1's cap counts (allowance.go).
func capCount(pc *poolChain) int {
	pc.b.mu.Lock()
	defer pc.b.mu.Unlock()
	return pc.b.meteredLiveLocked(pc.b.guests["g1"])
}

// callsOn is the calls registered on room bid.
func callsOn(pc *poolChain, bid string) int {
	pc.b.mu.Lock()
	defer pc.b.mu.Unlock()
	return len(pc.b.pool.calls[bid])
}

// allReadings is every reading in pc's usage log.
func allReadings(pc *poolChain) []usageReading {
	pc.t.Helper()
	mustFlush(pc.t, pc.b.usageMeter)
	return logReadings(pc.t, filepath.Join(pc.stateDir, usageDirName))
}

// cleanupNeverBilled fails when a reading of bid's cleanup run is not the
// pool's, not billable.
func cleanupNeverBilled(t *testing.T, pc *poolChain, bid string) []usageReading {
	t.Helper()
	rs := pc.readingsOfRun(bid + ".cleanup")
	for _, r := range rs {
		if r.Guest != poolGuestID || !notBillable(r) {
			t.Fatalf("a reading of %s's cleanup run is billed: %+v", bid, r)
		}
	}
	return rs
}

// holdingHotel answers a delete of sbx-1 with 204 but keeps the room: out of
// its lists, its GET 409 sandbox_deleting, as the hotel does while its
// removal has not finished. removed lets it finish.
func holdingHotel(mh *mappedHotel) (removed func()) {
	var done atomic.Bool
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/sandboxes/sbx-1" || done.Load() {
			return false
		}
		switch r.Method {
		case "DELETE":
			mh.mu.Lock()
			mh.hidden["sbx-1"] = true
			mh.mu.Unlock()
			w.WriteHeader(204)
			return true
		case "GET":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(409)
			_, _ = w.Write([]byte(`{"error":{"code":"sandbox_deleting"}}`))
			return true
		}
		return false
	})
	return func() {
		f := mh.f
		f.mu.Lock()
		delete(f.rooms, "sbx-1")
		f.mu.Unlock()
		mh.mu.Lock()
		delete(mh.hidden, "sbx-1")
		mh.mu.Unlock()
		done.Store(true)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

const wsPath = "/v1/sandboxes/a.sbx-1/terminals/t1/ws"

// Blocker 3 sequence: an open terminal on a claimed room is closed by the
// revoke, both sockets, and no byte goes through after it.
func TestRevokeClosesAnOpenTerminal(t *testing.T) {
	fastRevoke(t)
	pc, mh, _ := newRevokeChain(t, 1, func(c *config) { c.TerminalHotels = []string{"a"} })
	mapClaimed(pc, "sbx-1", jobA)
	upstreamDone := make(chan struct{})
	ws := &termWSHotel{serve: func(conn net.Conn, rd *bufio.Reader) {
		_, _ = io.Copy(conn, rd)
		close(upstreamDone)
	}}
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if !isWebSocketUpgrade(r) {
			return false
		}
		ws.handle(w, r)
		return true
	})
	conn, rd, resp := termWSDial(t, pc.srv, wsPath, nil, "")
	if resp.StatusCode != 101 {
		t.Fatalf("handshake: %d %v", resp.StatusCode, termErrBody(t, resp))
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if got := termReadN(t, rd, 5); got != "hello" {
		t.Fatalf("echo %q", got)
	}
	if del := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); del.status != 204 {
		t.Fatalf("delete: %d %s", del.status, del.body)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("after"))
	buf := make([]byte, 64)
	if n, err := rd.Read(buf); n != 0 || err == nil || isTimeout(err) {
		t.Fatalf("the guest socket after the revoke: %d bytes %q, err %v; want it closed with no byte", n, buf[:n], err)
	}
	select {
	case <-upstreamDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the hotel socket stayed open after the revoke")
	}
}

// The same for a guest-port WebSocket (guest_port_ws.go, merged from main
// after #899): a revoke closes both sockets and no byte goes through after it.
func TestRevokeClosesAnOpenPortSocket(t *testing.T) {
	fastRevoke(t)
	pc, mh, _ := newRevokeChain(t, 1, nil)
	mapClaimed(pc, "sbx-1", jobA)
	// The pool's fake hotel does not advertise the port WebSocket; set the
	// capability the last health answer would have stored (no sync follows).
	pc.b.hotelByID("a").guestPortWS.Store(guestPortWSVersion1)
	upstreamDone := make(chan struct{})
	ws := &portWSHotel{serve: func(conn net.Conn, rd *bufio.Reader) {
		_, _ = io.Copy(conn, rd)
		close(upstreamDone)
	}}
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if !isWebSocketUpgrade(r) {
			return false
		}
		ws.handle(w, r)
		return true
	})
	conn, rd, resp := portWSDial(t, pc.srv, "/v1/sandboxes/a.sbx-1/ports/8080/ws", nil, "")
	if resp.StatusCode != 101 {
		t.Fatalf("handshake: %d %v", resp.StatusCode, termErrBody(t, resp))
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if got := termReadN(t, rd, 5); got != "hello" {
		t.Fatalf("echo %q", got)
	}
	if del := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); del.status != 204 {
		t.Fatalf("delete: %d %s", del.status, del.body)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("after"))
	buf := make([]byte, 64)
	if n, err := rd.Read(buf); n != 0 || err == nil || isTimeout(err) {
		t.Fatalf("the guest socket after the revoke: %d bytes %q, err %v; want it closed with no byte", n, buf[:n], err)
	}
	select {
	case <-upstreamDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the hotel socket stayed open after the revoke")
	}
}

// Blocker 3 sequence: a revoke while the hotel holds the terminal handshake
// cancels it: the guest gets 409 sandbox_deleting, never a 101, and a new
// handshake is refused before the hotel.
func TestRevokeDuringTerminalHandshake(t *testing.T) {
	fastRevoke(t)
	pc, mh, _ := newRevokeChain(t, 1, func(c *config) { c.TerminalHotels = []string{"a"} })
	mapClaimed(pc, "sbx-1", jobA)
	reached := make(chan struct{}, 1)
	var upgrades atomic.Int32
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if !isWebSocketUpgrade(r) {
			return false
		}
		upgrades.Add(1)
		reached <- struct{}{}
		<-r.Context().Done() // the hotel holds the handshake until the broker gives up
		return true
	})
	del := make(chan revReply, 1)
	go func() {
		<-reached
		del <- revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil)
	}()
	_, _, resp := termWSDial(t, pc.srv, wsPath, nil, "")
	if doc := termErrBody(t, resp); resp.StatusCode != 409 || errCode(doc) != "sandbox_deleting" {
		t.Fatalf("handshake across the revoke: %d %v, want 409 sandbox_deleting", resp.StatusCode, doc)
	}
	if d := <-del; d.status != 204 {
		t.Fatalf("delete: %d %s", d.status, d.body)
	}
	// Refused before the hotel: 409 while the room is revoked, 410 once the
	// hotel's GET answered 404.
	_, _, resp = termWSDial(t, pc.srv, wsPath, nil, "")
	doc := termErrBody(t, resp)
	refused := (resp.StatusCode == 409 && errCode(doc) == "sandbox_deleting") || (resp.StatusCode == 410 && errCode(doc) == "sandbox_gone")
	if !refused || upgrades.Load() != 1 {
		t.Fatalf("a handshake after the revoke: %d %v, %d upgrades at the hotel; want refused and none", resp.StatusCode, doc, upgrades.Load()-1)
	}
}

// Blocker 3 sequence: a call that passed the ownership check and waits on
// the hotel is cancelled by the revoke and answers 409 sandbox_deleting,
// native and compat.
func TestRevokeFencesACallPastTheOwnershipCheck(t *testing.T) {
	for _, compat := range []bool{false, true} {
		t.Run(map[bool]string{false: "native", true: "compat"}[compat], func(t *testing.T) {
			fastRevoke(t)
			pc, mh, _ := newRevokeChain(t, 1, nil)
			run := mapClaimed(pc, "sbx-1", jobA)
			reached := make(chan struct{}, 1)
			mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != "POST" || r.URL.Path != "/v1/sandboxes/sbx-1/exec" {
					return false
				}
				reached <- struct{}{}
				_, _ = io.Copy(io.Discard, r.Body) // the server sees the broker go only once the body is read
				<-r.Context().Done()
				return true
			})
			id := "a.sbx-1"
			if compat {
				id = run
			}
			del := make(chan revReply, 1)
			go func() {
				<-reached
				del <- revCall(pc, "DELETE", "/v1/sandboxes/"+id, compat, nil)
			}()
			got := revCall(pc, "POST", "/v1/sandboxes/"+id+"/exec", compat, map[string]any{"cmd": []string{"sleep", "60"}})
			if got.status != 409 || got.code() != "sandbox_deleting" {
				t.Fatalf("call in flight across the revoke: %d %s, want 409 sandbox_deleting", got.status, got.body)
			}
			if d, want := <-del, map[bool]int{false: 204, true: 200}[compat]; d.status != want {
				t.Fatalf("delete: %d %s, want %d", d.status, d.body, want)
			}
		})
	}
}

// Blocker 3 sequence and design 4 step 9: background commands that finished
// before the revoke keep their results; unfinished ones read
// cancelled_by_delete with no output, native and compat; after a broker
// restart the native ones read the same, and a command re-attached after
// the restart is cancelled by a revoke and its later hotel answer dropped.
func TestRevokeStopsBackgroundExecResults(t *testing.T) {
	fastRevoke(t)
	setDur(t, &nativeExecResumeGap, 50*time.Millisecond)
	setDur(t, &nativeExecResumeFirst, 50*time.Millisecond)
	pc, mh, _ := newRevokeChain(t, 2, nil)
	run1 := mapClaimed(pc, "sbx-1", jobA)
	mapClaimed(pc, "sbx-2", map[string]string{"job": "b"})
	var hold, late atomic.Bool
	var held atomic.Int32
	// The broker restarted below still waits on its held command; the end of
	// the test lets it go, before the hotel's server closes.
	unhold := make(chan struct{})
	var before *broker // the broker before the restart
	t.Cleanup(func() {
		close(unhold)
		if before != nil {
			before.nexec.wg.Wait() // its worker saves the exec file: done before the state dir goes
		}
	})
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		switch {
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/exec") && hold.Load():
			held.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			select { // the hotel has not answered by the revoke
			case <-r.Context().Done():
			case <-unhold:
				w.WriteHeader(503)
			}
			return true
		case r.Method == "GET" && r.URL.Path == "/v1/sandboxes/sbx-2/exec/result":
			w.Header().Set("Content-Type", "application/json")
			if late.Load() { // the hotel's answer comes after the revoke
				w.Header().Set(nativeExecStateHeader, "done")
				_, _ = w.Write([]byte(`{"exit_code":0,"stdout":"late","stderr":""}`))
				return true
			}
			w.Header().Set(nativeExecStateHeader, "running")
			_, _ = w.Write([]byte(`{}`))
			return true
		}
		return false
	})
	cmd := map[string]any{"cmd": []string{"echo", "ok"}}
	start := func(id string, compat bool) string {
		t.Helper()
		r := revCall(pc, "POST", "/v1/sandboxes/"+id+"/execs", compat, cmd)
		s, _ := r.doc()["exec_id"].(string)
		if r.status != 202 || s == "" {
			t.Fatalf("background exec on %s: %d %s", id, r.status, r.body)
		}
		return s
	}
	poll := func(id, exec string, compat bool) map[string]any {
		t.Helper()
		r := revCall(pc, "GET", "/v1/sandboxes/"+id+"/execs/"+exec+"?wait=5", compat, nil)
		if r.status != 200 {
			t.Fatalf("poll %s on %s: %d %s", exec, id, r.status, r.body)
		}
		return r.doc()
	}
	finished := func(doc map[string]any) bool { return doc["state"] == "exited" && doc["stdout"] == "ok" }
	cancelled := func(doc map[string]any) bool {
		return doc["state"] == execCancelledByDelete && doc["stdout"] == nil && doc["exit_code"] == nil
	}
	nDone := start("a.sbx-1", false)
	cDone := start(run1, true)
	if a, b := poll("a.sbx-1", nDone, false), poll(run1, cDone, true); !finished(a) || !finished(b) {
		t.Fatalf("commands before the revoke: native %v, compat %v; want exited with ok", a, b)
	}
	hold.Store(true)
	nOpen := start("a.sbx-1", false)
	cOpen := start(run1, true)
	reattached := start("a.sbx-2", false)
	waitFor(t, "three commands at the hotel", func() bool { return held.Load() == 3 })
	if d := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); d.status != 204 {
		t.Fatalf("delete: %d %s", d.status, d.body)
	}
	for _, c := range []struct {
		id, exec string
		compat   bool
		want     func(map[string]any) bool
	}{{"a.sbx-1", nDone, false, finished}, {run1, cDone, true, finished}, {"a.sbx-1", nOpen, false, cancelled}, {run1, cOpen, true, cancelled}} {
		if doc := poll(c.id, c.exec, c.compat); !c.want(doc) {
			t.Fatalf("command %s (compat %v) after the revoke: %v", c.exec, c.compat, doc)
		}
	}
	waitRemoved(t, pc, "sbx-1")
	if doc := poll(run1, cDone, true); !finished(doc) {
		t.Fatalf("compat result after the room was removed: %v, want it kept", doc)
	}
	mustFlush(t, pc.b.usageMeter) // the runs' readings on disk: the restart maps only open runs
	before = pc.b
	pc.start()
	pc.b.loadNativeExecs() // as main does after the load
	pc.up("a")
	pc.b.resumeNativeExecs()
	if a, b := poll("a.sbx-1", nDone, false), poll("a.sbx-1", nOpen, false); !finished(a) || !cancelled(b) {
		t.Fatalf("after a restart: finished %v, unfinished %v", a, b)
	}
	waitFor(t, "the re-attached command registered on its room", func() bool { return callsOn(pc, "a.sbx-2") > 0 })
	if d := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-2", false, nil); d.status != 204 {
		t.Fatalf("delete of a.sbx-2: %d %s", d.status, d.body)
	}
	late.Store(true)
	time.Sleep(300 * time.Millisecond) // a resume still reading would get the late answer now
	if doc := poll("a.sbx-2", reattached, false); !cancelled(doc) {
		t.Fatalf("re-attached command after the revoke: %v, want cancelled_by_delete with no output", doc)
	}
}

// Blocker 3 sequence: while the revoked record is syncing (its write held),
// syncs and checkpoints add nothing to the customer's run: its time stops at
// revoked_at, its one ended reading is at revoked_at, and the room's later
// sightings are the cleanup run's, the pool's, never billed.
func TestBillingCutoffHoldsWhileRevokedIsSyncing(t *testing.T) {
	fastRevoke(t)
	setDur(t, &revokeRecordWait, 10*time.Second)
	pc, mh, d := newRevokeChain(t, 1, nil)
	wonAt := time.Now()
	run := mapClaimed(pc, "sbx-1", jobA)
	time.Sleep(1100 * time.Millisecond)
	pc.sync("a")
	mh.mu.Lock()
	mh.delFail["sbx-1"] = 500 // the hotel keeps listing the room while the record syncs
	mh.mu.Unlock()
	d.holdRevoked()
	done := make(chan revReply, 1)
	go func() { done <- revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil) }()
	waitFor(t, "the revoke", func() bool { return !revokedAtOf(pc, "a.sbx-1").IsZero() })
	at := revokedAtOf(pc, "a.sbx-1")
	limit := int64(at.Sub(wonAt) / time.Second)
	for i := 0; i < 2; i++ {
		time.Sleep(1100 * time.Millisecond)
		pc.sync("a")
		pc.b.usageMeter.checkpoint(time.Now())
	}
	for _, r := range pc.readingsOfRun(run) {
		if r.Seconds > limit || r.State == "ended" {
			t.Fatalf("while revoked syncs: reading %+v; want nothing past revoked_at (%d s) and no end before the record", r, limit)
		}
	}
	d.release()
	if r := <-done; r.status != 202 {
		t.Fatalf("delete: %d %s, want 202 (the hotel did not accept)", r.status, r.body)
	}
	rs := pc.readingsOfRun(run)
	last := rs[len(rs)-1]
	if endedCount(rs) != 1 || last.State != "ended" || last.At != at.Unix() || last.Seconds > limit {
		t.Fatalf("customer's run: %+v; want one ended reading at revoked_at %d with at most %d s", rs, at.Unix(), limit)
	}
	if len(cleanupNeverBilled(t, pc, "a.sbx-1")) == 0 {
		t.Fatal("no reading of the cleanup run: the syncs while revoked synced sighted nothing")
	}
	if billable(allReadings(pc))["a.sbx-1.cleanup"] {
		t.Fatal("the cleanup run is billable")
	}
}

// Round 2: a hotel answer read before the revoke is written (it finished
// while billed), one that arrived after revoked_at becomes 409
// sandbox_deleting, native and compat.
func TestBufferedAnswerPausedAcrossRevoke(t *testing.T) {
	for _, compat := range []bool{false, true} {
		for _, after := range []bool{false, true} {
			name := map[bool]string{false: "native", true: "compat"}[compat] + map[bool]string{false: " read before", true: " arrived after"}[after]
			t.Run(name, func(t *testing.T) { bufferedAnswerCase(t, compat, after) })
		}
	}
}

func bufferedAnswerCase(t *testing.T, compat, after bool) {
	fastRevoke(t)
	var pc *poolChain
	reached, release, answerRead := make(chan struct{}, 1), make(chan struct{}), make(chan struct{}, 1)
	var once sync.Once
	setHook(t, &roomAnswerReady, func(bid string) {
		if bid != "a.sbx-1" {
			return
		}
		if after {
			select {
			case answerRead <- struct{}{}:
			default:
			}
			return
		}
		once.Do(func() { // the answer is read; the revoke lands before it is written
			pc.b.mu.Lock()
			rm := pc.b.hotelByID("a").rooms["sbx-1"]
			pc.b.mu.Unlock()
			pc.b.revokeClaimed(rm, nil)
		})
	})
	setHook(t, &revokeAfterCut, func(bid string) {
		if !after || bid != "a.sbx-1" {
			return
		}
		close(release) // the hotel answers after revoked_at, before the cancels
		select {
		case <-answerRead:
		case <-time.After(5 * time.Second):
		}
	})
	pc, mh, _ := newRevokeChain(t, 1, nil)
	run := mapClaimed(pc, "sbx-1", jobA)
	if after {
		mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == "POST" && r.URL.Path == "/v1/sandboxes/sbx-1/exec" {
				reached <- struct{}{}
				<-release
			}
			return false
		})
	}
	id := "a.sbx-1"
	if compat {
		id = run
	}
	del := make(chan revReply, 1)
	if after {
		go func() {
			<-reached
			del <- revCall(pc, "DELETE", "/v1/sandboxes/"+id, compat, nil)
		}()
	}
	got := revCall(pc, "POST", "/v1/sandboxes/"+id+"/exec", compat, map[string]any{"cmd": []string{"echo", "ok"}})
	if after {
		if got.status != 409 || got.code() != "sandbox_deleting" {
			t.Fatalf("an answer that arrived after revoked_at: %d %s, want 409 sandbox_deleting", got.status, got.body)
		}
		if d := <-del; d.status != map[bool]int{false: 204, true: 200}[compat] {
			t.Fatalf("delete: %d %s", d.status, d.body)
		}
		return
	}
	if got.status != 200 || got.doc()["stdout"] != "ok" || revokedAtOf(pc, "a.sbx-1").IsZero() {
		t.Fatalf("an answer read before the revoke: %d %s (revoked %v), want it written", got.status, got.body, !revokedAtOf(pc, "a.sbx-1").IsZero())
	}
}

// Revision 6: the hotel answers the delete 503, then 204: the broker
// retries inside the wait, counts only the 204 as acceptance, records it
// so and answers 204.
func TestHotel5xxIsRetriedNotAccepted(t *testing.T) {
	fastRevoke(t)
	pc, mh, d := newRevokeChain(t, 1, nil)
	mapClaimed(pc, "sbx-1", jobA)
	var deletes atomic.Int32
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "DELETE" && r.URL.Path == "/v1/sandboxes/sbx-1" && deletes.Add(1) == 1 {
			w.WriteHeader(503)
			return true
		}
		return false
	})
	if got := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); got.status != 204 {
		t.Fatalf("delete over a 503 then a 204: %d %s, want 204", got.status, got.body)
	}
	recs := d.records("revoked")
	if deletes.Load() != 2 || len(recs) != 1 || recs[0]["hotel_accepted"] != true {
		t.Fatalf("%d hotel deletes, revoked records %v; want 2 deletes and one record with hotel_accepted true", deletes.Load(), recs)
	}
}

// Revision 6: the hotel accepts the delete (204), its removal does not
// finish: the room leaves the hotel's lists, its GET answers 409
// sandbox_deleting. The cap slot stays held, nothing bills, no removed, an
// alarm after the bound; at the hotel GET's 404 the slot is released.
func TestAcceptedButNotRemovedKeepsTheObligation(t *testing.T) {
	fastRevoke(t)
	setDur(t, &revokeAlarmAfter, 500*time.Millisecond)
	var alarms atomic.Int32
	setHook(t, &revokeAlarm, func(bid string, _ time.Duration) {
		if bid == "a.sbx-1" {
			alarms.Add(1)
		}
	})
	pc, mh, d := newRevokeChain(t, 1, nil)
	run := mapClaimed(pc, "sbx-1", jobA)
	removed := holdingHotel(mh)
	if del := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); del.status != 204 {
		t.Fatalf("delete: %d %s, want 204 (accepted)", del.status, del.body)
	}
	pc.letGo("a") // the syncs let go of rooms their lists no longer show
	waitFor(t, "the alarm", func() bool { return alarms.Load() > 0 })
	pc.sync("a")
	if !roomHeld(pc, "sbx-1") || capCount(pc) != 1 || len(d.records("removed")) != 0 {
		t.Fatalf("before the hotel's 404: room held %v, cap count %d, removed records %d; want held, 1, none",
			roomHeld(pc, "sbx-1"), capCount(pc), len(d.records("removed")))
	}
	if got := revCall(pc, "GET", "/v1/sandboxes/a.sbx-1", false, nil); got.status != 409 || got.code() != "sandbox_deleting" {
		t.Fatalf("GET of the revoked room: %d %s", got.status, got.body)
	}
	if list := revCall(pc, "GET", "/v1/sandboxes", false, nil); listIDs(list.doc())["a.sbx-1"] != nil {
		t.Fatalf("the revoked room is listed: %s", list.body)
	}
	rs := pc.readingsOfRun(run)
	if endedCount(rs) != 1 || rs[len(rs)-1].State != "ended" {
		t.Fatalf("customer's run: %+v, want ended once, last", rs)
	}
	cleanupNeverBilled(t, pc, "a.sbx-1")
	removed()
	waitRemoved(t, pc, "sbx-1")
	waitFor(t, "the removed record", func() bool { return len(d.records("removed")) > 0 }) // written after the room leaves the map
	if capCount(pc) != 0 || len(d.records("removed")) != 1 || endedCount(pc.readingsOfRun(run)) != 1 {
		t.Fatalf("after the hotel's 404: cap count %d, removed records %d, run %+v; want 0, 1, ended once",
			capCount(pc), len(d.records("removed")), pc.readingsOfRun(run))
	}
}

// Revision 6: the exact answers of design 4's table, for the native, the
// compat and the bulk delete (native and compat clients): the hotel
// accepted in time; not in time; the revoked write timed out (held).
func TestRepliesForEachDeleteBranch(t *testing.T) {
	for _, path := range []string{"native", "compat", "bulk", "bulk compat"} {
		t.Run(path, func(t *testing.T) {
			fastRevoke(t)
			setDur(t, &revokeRecordWait, time.Second)
			pc, mh, d := newRevokeChain(t, 3, nil)
			runs := map[string]string{}
			for i, hid := range []string{"sbx-1", "sbx-2", "sbx-3"} {
				runs[hid] = mapClaimed(pc, hid, map[string]string{"job": fmt.Sprintf("r%d", i+1)})
			}
			mh.mu.Lock()
			mh.delFail["sbx-2"] = 500
			mh.mu.Unlock()
			compat := strings.HasSuffix(path, "compat")
			idOf := func(hid string) string {
				if compat {
					return runs[hid]
				}
				return "a." + hid
			}
			del := func(hid string) revReply {
				switch path {
				case "native":
					return revCall(pc, "DELETE", "/v1/sandboxes/a."+hid, false, nil)
				case "compat":
					return revCall(pc, "DELETE", "/v1/sandboxes/"+runs[hid], true, nil)
				}
				job := "r" + strings.TrimPrefix(hid, "sbx-")
				return revCall(pc, "DELETE", "/v1/sandboxes?label="+url.QueryEscape("job="+job), compat, nil)
			}
			accepted, late := del("sbx-1"), del("sbx-2")
			d.holdRevoked()
			unrecorded := del("sbx-3")
			d.release()
			same := func(what string, got revReply, status int, want map[string]any) {
				t.Helper()
				if got.status != status || !reflect.DeepEqual(got.doc(), want) {
					t.Fatalf("%s: %d %s, want %d %v", what, got.status, got.body, status, want)
				}
			}
			unrecordedCode := "delete_not_recorded"
			switch path {
			case "native":
				if accepted.status != 204 || len(accepted.body) != 0 {
					t.Fatalf("accepted: %d %q, want 204 with no body", accepted.status, accepted.body)
				}
				same("not accepted", late, 202, map[string]any{"id": "a.sbx-2", "state": "deleting", "cleanup_state": "pending"})
			case "compat":
				same("accepted", accepted, 200, map[string]any{"id": runs["sbx-1"], "state": "deleted", "cleanup_state": "confirmed"})
				same("not accepted", late, 200, map[string]any{"id": runs["sbx-2"], "state": "deleted", "cleanup_state": "pending"})
			default:
				hotels := map[string]any{"a": 200.0}
				same("accepted", accepted, 200, map[string]any{"hotels": hotels, "claimed": map[string]any{idOf("sbx-1"): "deleted"}})
				same("not accepted", late, 200, map[string]any{"hotels": hotels, "claimed": map[string]any{idOf("sbx-2"): "deleting"}})
				unrecordedCode = "bulk_delete_not_recorded"
				// A compat client gets every broker error in the compat
				// envelope (status, code, Retry-After), as today.
				if c, _ := unrecorded.doc()["claimed"].(map[string]any); !compat && (c[idOf("sbx-3")] != "not_recorded" || unrecorded.doc()["hotels"] == nil) {
					t.Fatalf("not recorded: %s, want hotels and claimed %s not_recorded", unrecorded.body, idOf("sbx-3"))
				}
			}
			if unrecorded.status != 503 || unrecorded.code() != unrecordedCode || unrecorded.hdr.Get("Retry-After") != "1" {
				t.Fatalf("not recorded: %d %s (Retry-After %q), want 503 %s with Retry-After 1",
					unrecorded.status, unrecorded.body, unrecorded.hdr.Get("Retry-After"), unrecordedCode)
			}
		})
	}
}

// Revision 6: a second DELETE of a revoked room answers what the first
// would answer now, enqueues again a revoked that is not durable, and never
// fences or cuts again: revoked_at, the one ended reading and the one
// accepted hotel delete stay.
func TestRepeatedDeleteIsIdempotent(t *testing.T) {
	fastRevoke(t)
	setDur(t, &revokeRecordWait, 500*time.Millisecond)
	pc, mh, d := newRevokeChain(t, 1, nil)
	run := mapClaimed(pc, "sbx-1", jobA)
	var deletes atomic.Int32
	var done atomic.Bool
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/sandboxes/sbx-1" {
			return false
		}
		switch {
		case r.Method == "DELETE":
			deletes.Add(1)
			w.WriteHeader(204)
			return true
		case r.Method == "GET" && !done.Load(): // removal not finished yet
			w.WriteHeader(409)
			return true
		}
		return false
	})
	d.holdRevoked()
	first := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil)
	at := revokedAtOf(pc, "a.sbx-1")
	if first.status != 503 || first.code() != "delete_not_recorded" || endedCount(pc.readingsOfRun(run)) != 0 {
		t.Fatalf("first delete with the record held: %d %s, run %+v; want 503 delete_not_recorded, not ended yet", first.status, first.body, pc.readingsOfRun(run))
	}
	d.release()
	waitFor(t, "the held revoked written", func() bool { return len(d.records("revoked")) == 1 })
	for i, want := range []int{2, 2} {
		got := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil)
		rs := pc.readingsOfRun(run)
		if got.status != 204 || len(d.records("revoked")) != want || !revokedAtOf(pc, "a.sbx-1").Equal(at) ||
			endedCount(rs) != 1 || rs[len(rs)-1].At != at.Unix() || deletes.Load() != 1 {
			t.Fatalf("delete %d: %d %s, %d revoked records (want %d), revoked_at moved %v, run %+v, %d hotel deletes; want 204, ended once at revoked_at, one hotel delete",
				i+2, got.status, got.body, len(d.records("revoked")), want, !revokedAtOf(pc, "a.sbx-1").Equal(at), rs, deletes.Load())
		}
	}
	done.Store(true)
	mh.f.mu.Lock()
	delete(mh.f.rooms, "sbx-1")
	mh.f.mu.Unlock()
	waitRemoved(t, pc, "sbx-1")
	if got := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); got.status != 204 || endedCount(pc.readingsOfRun(run)) != 1 {
		t.Fatalf("delete after the removal: %d %s, run %+v", got.status, got.body, pc.readingsOfRun(run))
	}
}

// Revision 7: a bulk delete that matches no claimed room answers today's
// status and body byte for byte, with no claimed field, native and compat.
func TestBulkDeleteWithoutClaimedRoomsIsUnchanged(t *testing.T) {
	for _, compat := range []bool{false, true} {
		t.Run(map[bool]string{false: "native", true: "compat"}[compat], func(t *testing.T) {
			fastRevoke(t)
			pc, _, d := newRevokeChain(t, 1, nil)
			path := "/v1/sandboxes?label=" + url.QueryEscape("job=a")
			before := revCall(pc, "DELETE", path, compat, nil) // no claimed room at all
			mapClaimed(pc, "sbx-1", map[string]string{"job": "b"})
			after := revCall(pc, "DELETE", path, compat, nil) // one the filter does not match
			if before.status != 200 || after.status != before.status || !bytes.Equal(after.body, before.body) ||
				after.hdr.Get("Content-Type") != before.hdr.Get("Content-Type") || string(after.body) != "{\"hotels\":{\"a\":200}}\n" {
				t.Fatalf("bulk delete: without claimed rooms %d %q, with one not matched %d %q; want both today's 200 {\"hotels\":{\"a\":200}}",
					before.status, before.body, after.status, after.body)
			}
			if !roomHeld(pc, "sbx-1") || !revokedAtOf(pc, "a.sbx-1").IsZero() || len(d.records("revoked")) != 0 {
				t.Fatal("the bulk delete touched the claimed room it did not match")
			}
		})
	}
}

// Revision 7: after the hotel GET answered 404, a DELETE of the revoked
// room answers from the completion (native 204, compat 200 deleted with
// cleanup_state confirmed), not the gone-room answer, after a restart too.
func TestRepeatedDeleteAfterRemovalAnswersFromCompletion(t *testing.T) {
	fastRevoke(t)
	pc, _, _ := newRevokeChain(t, 2, nil)
	mapClaimed(pc, "sbx-1", jobA)
	run2 := mapClaimed(pc, "sbx-2", map[string]string{"job": "b"})
	if got := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); got.status != 204 {
		t.Fatalf("native delete: %d %s", got.status, got.body)
	}
	if got := revCall(pc, "DELETE", "/v1/sandboxes/"+run2, true, nil); got.status != 200 {
		t.Fatalf("compat delete: %d %s", got.status, got.body)
	}
	waitRemoved(t, pc, "sbx-1")
	waitRemoved(t, pc, "sbx-2")
	check := func(when string) {
		t.Helper()
		if got := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); got.status != 204 || len(got.body) != 0 {
			t.Fatalf("%s: native delete again: %d %s, want 204", when, got.status, got.body)
		}
		want := map[string]any{"id": run2, "state": "deleted", "cleanup_state": "confirmed"}
		if got := revCall(pc, "DELETE", "/v1/sandboxes/"+run2, true, nil); got.status != 200 || !reflect.DeepEqual(got.doc(), want) {
			t.Fatalf("%s: compat delete again: %d %s, want 200 %v", when, got.status, got.body, want)
		}
	}
	check("after the removal")
	if err := pc.b.saveCompat(); err != nil {
		t.Fatal(err)
	}
	pc.start()
	pc.up("a")
	check("after a restart")
}

// Revision 7: a set-aside claimed room (the pool's label) survives a
// customer bulk delete whose labels match its former customer labels.
func TestCustomerBulkDeleteNeverMatchesASetAsideRoom(t *testing.T) {
	pc, _ := newMappedChain(t, 1)
	setAsideAfterDelete(t, pc)
	f := pc.hotels["a"]
	for _, compat := range []bool{false, true} {
		got := revCall(pc, "DELETE", "/v1/sandboxes?label="+url.QueryEscape("job=a"), compat, nil)
		if _, has := got.doc()["claimed"]; got.status != 200 || has {
			t.Fatalf("bulk delete (compat %v): %d %s, want 200 with no claimed", compat, got.status, got.body)
		}
	}
	pc.sync("a")
	pc.b.mu.Lock()
	rm := pc.b.hotelByID("a").rooms["sbx-1"]
	pool := rm != nil && rm.guest == poolGuestID
	pc.b.mu.Unlock()
	if !pc.hotels["a"].roomCountHas("sbx-1") || !pool || len(f.callsOf("DELETE", "/v1/sandboxes/sbx-1")) != 0 {
		t.Fatalf("set-aside room after the bulk deletes: on the hotel %v, the pool's %v, %d deletes; want kept, untouched",
			f.roomCountHas("sbx-1"), pool, len(f.callsOf("DELETE", "/v1/sandboxes/sbx-1")))
	}
}

func (f *fakePoolHotel) roomCountHas(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rooms[id] != nil
}

// Revision 7: a cold fallback create caught by a bulk delete's tombstone is
// reaped before its 409, as today: no revoke, no claimed field.
func TestColdCancelIsToday(t *testing.T) {
	fastRevoke(t)
	pc, _, d := newRevokeChain(t, 0, func(c *config) { c.Guests[0].ReadyRooms = true })
	f := pc.hotels["a"]
	gate := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(open)
	f.set(func(f *fakePoolHotel) { f.createGate = gate })
	created := make(chan revReply, 1)
	go func() { created <- revCall(pc, "POST", "/v1/sandboxes", false, json.RawMessage(claimCreateBody("a"))) }()
	waitFor(t, "the cold create at the hotel", func() bool { return len(f.creates()) == 1 })
	f.mu.Lock()
	cold := fmt.Sprintf("sbx-%d", f.n)
	f.mu.Unlock()
	bulk := revCall(pc, "DELETE", "/v1/sandboxes?label="+url.QueryEscape("job=a"), false, nil)
	if _, has := bulk.doc()["claimed"]; bulk.status != 200 || has {
		t.Fatalf("bulk delete: %d %s, want today's 200 with no claimed", bulk.status, bulk.body)
	}
	open()
	got := <-created
	if got.status != 409 || got.code() != "deleted_during_create" {
		t.Fatalf("cold create: %d %s, want 409 deleted_during_create", got.status, got.body)
	}
	reaped := 0
	for _, c := range f.callsOf("DELETE", "/v1/sandboxes/"+cold) {
		if c.path == "/v1/sandboxes/"+cold {
			reaped++
		}
	}
	pc.b.mu.Lock()
	revocations := len(pc.b.pool.revocations)
	pc.b.mu.Unlock()
	if reaped != 1 || f.roomCountHas(cold) || revocations != 0 || len(d.records("revoked")) != 0 {
		t.Fatalf("cold room %s: %d reaping deletes, on the hotel %v, %d revocations, %d revoked records; want reaped once, gone, no revoke",
			cold, reaped, f.roomCountHas(cold), revocations, len(d.records("revoked")))
	}
}

// Revision 6: the hotel accepts the delete and keeps the room deleting; the
// revoked record is lost to a rollback of the claims folder. After the
// restart the won maps the room again, but the hotel keeps it out of its
// lists, so nothing bills.
func TestHotelAcceptedThenClaimsRollbackNoBilling(t *testing.T) {
	fastRevoke(t)
	pc, mh, _ := newRevokeChain(t, 1, nil)
	run := mapClaimed(pc, "sbx-1", jobA)
	time.Sleep(1100 * time.Millisecond)
	pc.sync("a")
	claims := filepath.Join(pc.stateDir, claimJournalDirName)
	saved := filepath.Join(t.TempDir(), "claims")
	copyTree(t, claims, saved)
	holdingHotel(mh)
	if del := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); del.status != 204 {
		t.Fatalf("delete: %d %s", del.status, del.body)
	}
	before := pc.readingsOfRun(run)
	if endedCount(before) != 1 {
		t.Fatalf("customer's run: %+v, want ended", before)
	}
	pc.b.pool.close()
	if err := os.RemoveAll(claims); err != nil {
		t.Fatal(err)
	}
	copyTree(t, saved, claims) // the rollback: the revoked is lost
	restart := time.Now().Unix()
	pc.start()
	pc.up("a")
	for i := 0; i < 2; i++ {
		time.Sleep(1100 * time.Millisecond)
		pc.sync("a")
		pc.b.usageMeter.checkpoint(time.Now())
	}
	if after := pc.readingsOfRun(run); len(after) != len(before) {
		t.Fatalf("customer's run after the rollback: %+v, want no reading past %+v", after, before)
	}
	for _, r := range allReadings(pc) {
		if r.At > restart && r.Billable == nil && r.Guest != poolGuestID {
			t.Fatalf("a billable reading after the rollback: %+v", r)
		}
	}
}

// Work order: the hotel delete is dropped (no answer, ever). The answer is
// 202 deleting; the room keeps its cap slot while the hotel still lists it;
// the customer's run ended at revoked_at and nothing more bills: the
// listings are the cleanup run's, the pool's. The cleanup keeps retrying.
func TestDroppedHotelDeleteKeepsTheCapAndStopsBilling(t *testing.T) {
	fastRevoke(t)
	pc, mh, _ := newRevokeChain(t, 1, nil)
	run := mapClaimed(pc, "sbx-1", jobA)
	var deletes atomic.Int32
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "DELETE" && r.URL.Path == "/v1/sandboxes/sbx-1" {
			deletes.Add(1)
			<-r.Context().Done()
			return true
		}
		return false
	})
	del := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil)
	if want := map[string]any{"id": "a.sbx-1", "state": "deleting", "cleanup_state": "pending"}; del.status != 202 || !reflect.DeepEqual(del.doc(), want) {
		t.Fatalf("delete with the hotel's answer dropped: %d %s, want 202 %v", del.status, del.body, want)
	}
	at := revokedAtOf(pc, "a.sbx-1")
	for i := 0; i < 2; i++ {
		time.Sleep(1100 * time.Millisecond)
		pc.sync("a")
		pc.b.usageMeter.checkpoint(time.Now())
	}
	if !roomHeld(pc, "sbx-1") || capCount(pc) != 1 {
		t.Fatalf("room held %v, cap count %d; want the slot held", roomHeld(pc, "sbx-1"), capCount(pc))
	}
	rs := pc.readingsOfRun(run)
	if last := rs[len(rs)-1]; endedCount(rs) != 1 || last.State != "ended" || last.At != at.Unix() {
		t.Fatalf("customer's run: %+v, want one ended reading at revoked_at %d, last", rs, at.Unix())
	}
	if len(cleanupNeverBilled(t, pc, "a.sbx-1")) == 0 || billable(allReadings(pc))["a.sbx-1.cleanup"] {
		t.Fatal("the listed room's sightings are not the cleanup run's, or it bills")
	}
	waitFor(t, "the cleanup retrying the delete", func() bool { return deletes.Load() >= 2 })
}

// Work order: a revocation survives a restart: before the first sync the
// room is revoked again (fenced, its run still ended, no new reading), its
// cap slot held, and the cleanup resumes until the hotel GET's 404.
func TestRevokeSurvivesRestart(t *testing.T) {
	fastRevoke(t)
	pc, mh, d := newRevokeChain(t, 1, nil)
	run := mapClaimed(pc, "sbx-1", jobA)
	mh.mu.Lock()
	mh.delFail["sbx-1"] = 500
	mh.mu.Unlock()
	if del := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); del.status != 202 {
		t.Fatalf("delete: %d %s, want 202", del.status, del.body)
	}
	at := revokedAtOf(pc, "a.sbx-1")
	before := pc.readingsOfRun(run)
	pc.start()
	pc.b.mu.Lock()
	rm := pc.b.hotelByID("a").rooms["sbx-1"]
	revoked := rm != nil && rm.revoke != nil && rm.guest == "g1" && rm.revoke.at.UnixMilli() == at.UnixMilli()
	pc.b.mu.Unlock()
	if !revoked {
		t.Fatalf("before the first sync after the restart: %+v, want g1's room revoked at %v", rm, at)
	}
	if got := revCall(pc, "GET", "/v1/sandboxes/a.sbx-1", false, nil); got.status != 409 || got.code() != "sandbox_deleting" {
		t.Fatalf("GET after the restart: %d %s", got.status, got.body)
	}
	pc.up("a")
	time.Sleep(1100 * time.Millisecond)
	pc.sync("a")
	pc.b.usageMeter.checkpoint(time.Now())
	if after := pc.readingsOfRun(run); len(after) != len(before) || endedCount(after) != 1 || capCount(pc) != 1 {
		t.Fatalf("after the restart: run %+v (before %+v), cap count %d; want no new reading and the slot held", after, before, capCount(pc))
	}
	cleanupNeverBilled(t, pc, "a.sbx-1")
	mh.mu.Lock()
	delete(mh.delFail, "sbx-1")
	mh.mu.Unlock()
	waitRemoved(t, pc, "sbx-1")
	waitFor(t, "the removed record", func() bool { return len(d.records("removed")) > 0 }) // written after the room leaves the map
	if capCount(pc) != 0 || len(d.records("removed")) != 1 {
		t.Fatalf("after the hotel's 404: cap count %d, %d removed records; want 0 and 1", capCount(pc), len(d.records("removed")))
	}
}

// HOLD finding 1 (70c531a1): TestRevokeSurvivesRestart on a hotel that joined
// at runtime. Such a hotel is not in the config, so loadBroker installs the
// replayed revocations before the hotel is in the set: the hotel comes back
// from hotels.json at start (loadRuntimeHotels), or joins again after start
// (POST /v1/broker/hotels). Either way its revoked room is held revoked
// before the hotel's first sync, a sync does not take it as the pool's, and
// only its GET 404 releases it and writes removed.
func TestRevokeSurvivesRestartOnARuntimeHotel(t *testing.T) {
	for _, joinAfterStart := range []bool{false, true} {
		name := "loaded at start"
		if joinAfterStart {
			name = "joined after start"
		}
		t.Run(name, func(t *testing.T) {
			fastRevoke(t)
			pc, mh, d := newRevokeChain(t, 1, nil)
			run := mapClaimed(pc, "sbx-1", jobA)
			mh.mu.Lock()
			mh.delFail["sbx-1"] = 500
			mh.mu.Unlock()
			if del := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); del.status != 202 {
				t.Fatalf("delete: %d %s, want 202", del.status, del.body)
			}
			at := revokedAtOf(pc, "a.sbx-1")
			hc := moveHotelToRuntime(t, pc, "a", !joinAfterStart)
			pc.start()
			if pc.b.hotelByID("a") != nil {
				t.Fatal("hotel a is in the set before it joined")
			}
			if joinAfterStart {
				mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path != "/v1/status" {
						return false
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{}`))
					return true
				})
				if status, doc := pc.operator("POST", "/v1/broker/hotels", map[string]any{"id": "a", "api": hc.API, "key": joinKey, "sealed": true}); status != 201 {
					t.Fatalf("join a: %d %v", status, doc)
				}
				// The test drives the syncs: stop the loop the join started.
				h := pc.b.hotelByID("a")
				h.stop()
				<-h.syncDone
			} else if err := pc.b.loadRuntimeHotels(); err != nil {
				t.Fatal(err)
			}
			revokedForG1 := func() bool {
				pc.b.mu.Lock()
				defer pc.b.mu.Unlock()
				rm := pc.b.hotelByID("a").rooms["sbx-1"]
				return rm != nil && rm.revoke != nil && rm.guest == "g1" && rm.mapping != nil && rm.mapping.run == run && rm.revoke.at.UnixMilli() == at.UnixMilli()
			}
			if !revokedForG1() {
				t.Fatalf("hotel a in the set: room sbx-1 is not g1's revoked room at %v", at)
			}
			pc.up("a")
			pc.sync("a")
			if !revokedForG1() {
				t.Fatal("after hotel a's syncs: room sbx-1 is not g1's revoked room; the sync took it")
			}
			if got := revCall(pc, "GET", "/v1/sandboxes/a.sbx-1", false, nil); got.status != 409 || got.code() != "sandbox_deleting" {
				t.Fatalf("GET after the restart: %d %s, want 409 sandbox_deleting", got.status, got.body)
			}
			cleanupNeverBilled(t, pc, "a.sbx-1")
			mh.mu.Lock()
			delete(mh.delFail, "sbx-1")
			mh.mu.Unlock()
			waitRemoved(t, pc, "sbx-1")
			waitFor(t, "the removed record", func() bool { return len(d.records("removed")) > 0 })
			if capCount(pc) != 0 || len(d.records("removed")) != 1 {
				t.Fatalf("after the hotel's 404: cap count %d, %d removed records; want 0 and 1", capCount(pc), len(d.records("removed")))
			}
		})
	}
}

// moveHotelToRuntime takes hotel id out of pc's config, as a hotel that
// joined at runtime is, and returns its config. inList: hotels.json in
// state_dir names it, as after a join that a restart reloads.
func moveHotelToRuntime(t *testing.T, pc *poolChain, id string, inList bool) hotelConfig {
	t.Helper()
	raw, err := os.ReadFile(pc.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	var moved hotelConfig
	kept := cfg.Hotels[:0]
	for _, hc := range cfg.Hotels {
		if hc.ID == id {
			moved = hc
			continue
		}
		kept = append(kept, hc)
	}
	if moved.ID == "" {
		t.Fatalf("no hotel %s in the config", id)
	}
	cfg.Hotels = kept
	if raw, err = json.Marshal(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pc.cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if inList {
		list, _ := json.Marshal([]hotelConfig{moved})
		if err := os.WriteFile(filepath.Join(pc.stateDir, runtimeHotelsFile), list, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return moved
}

// Work order: every room route of a revoked room answers 409
// sandbox_deleting and nothing reaches the hotel, native, compat and the
// terminal; only a DELETE of the room is answered (idempotent).
func TestEveryRoomRouteGoesThroughEnterRoom(t *testing.T) {
	fastRevoke(t)
	pc, mh, _ := newRevokeChain(t, 1, func(c *config) { c.TerminalHotels = []string{"a"} })
	run := mapClaimed(pc, "sbx-1", jobA)
	mh.mu.Lock()
	mh.delFail["sbx-1"] = 500 // the room stays revoked, not removed
	mh.mu.Unlock()
	if del := revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil); del.status != 202 {
		t.Fatalf("delete: %d %s", del.status, del.body)
	}
	var mu sync.Mutex
	var reached []string
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/v1/sandboxes/sbx-1") && !(r.Method == "DELETE" && r.URL.Path == "/v1/sandboxes/sbx-1") {
			mu.Lock()
			reached = append(reached, r.Method+" "+r.URL.Path)
			mu.Unlock()
		}
		return false
	})
	cmd := map[string]any{"cmd": []string{"true"}}
	routes := []struct {
		method, tail string
		body         any
	}{
		{"GET", "", nil}, {"POST", "exec", cmd}, {"POST", "execs", cmd}, {"GET", "files?path=/tmp/x", nil},
		{"PUT", "files?path=/tmp/x", "x"}, {"GET", "terminals", nil}, {"POST", "terminals", map[string]any{}},
		{"PUT", "network", map[string]any{"network": "internet"}}, {"POST", "heartbeat", map[string]any{"ttl_seconds": 60}},
		{"POST", "lifetime", map[string]any{"lifetime_seconds": 60}}, {"POST", "snapshot", map[string]any{}},
		{"GET", "release-proof", nil}, {"GET", "receipts", nil}, {"POST", "freeze", nil}, {"GET", "ports", nil},
	}
	for _, compat := range []bool{false, true} {
		id := "a.sbx-1"
		if compat {
			id = run
		}
		for _, rt := range routes {
			path := "/v1/sandboxes/" + id
			if rt.tail != "" {
				path += "/" + rt.tail
			}
			if got := revCall(pc, rt.method, path, compat, rt.body); got.status != 409 || got.code() != "sandbox_deleting" {
				t.Fatalf("%s %s (compat %v) on a revoked room: %d %s, want 409 sandbox_deleting", rt.method, path, compat, got.status, got.body)
			}
		}
	}
	_, _, resp := termWSDial(t, pc.srv, wsPath, nil, "")
	if doc := termErrBody(t, resp); resp.StatusCode != 409 || errCode(doc) != "sandbox_deleting" {
		t.Fatalf("terminal handshake on a revoked room: %d %v", resp.StatusCode, doc)
	}
	for _, compat := range []bool{false, true} {
		id := map[bool]string{false: "a.sbx-1", true: run}[compat]
		if got := revCall(pc, "DELETE", "/v1/sandboxes/"+id, compat, nil); got.status != map[bool]int{false: 202, true: 200}[compat] {
			t.Fatalf("delete again (compat %v): %d %s", compat, got.status, got.body)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reached) != 0 {
		t.Fatalf("calls of a revoked room reached the hotel: %v", reached)
	}
}

// Scope (revision 7): a room without a mapping keeps today's paths on every
// route PR 7 changed: native and compat routes, the terminal, background
// commands native and compat, and the native and compat delete. Nothing is
// registered on it, no answer of it is fenced, nothing is revoked, and its
// delete is released by the sync as today.
func TestUnclaimedRoomRoutesAreToday(t *testing.T) {
	fastRevoke(t)
	var fences atomic.Int32
	setHook(t, &roomAnswerReady, func(string) { fences.Add(1) })
	pc, mh, d := newRevokeChain(t, 1, func(c *config) { c.TerminalHotels = []string{"a"} })
	f := pc.hotels["a"]
	f.addCustomerRooms(2)
	pc.sync("a")
	var cold []string
	uuids := map[string]string{}
	pc.b.mu.Lock()
	for hid, rm := range pc.b.hotelByID("a").rooms {
		if strings.HasPrefix(hid, "cust-") && rm.guest == "g1" && rm.mapping == nil {
			cold = append(cold, hid)
			uuids[hid] = rm.uuid
		}
	}
	pc.b.mu.Unlock()
	if len(cold) != 2 {
		t.Fatalf("cold rooms of g1: %v, want 2", cold)
	}
	a, b := cold[0], cold[1]
	registered := func() int {
		pc.b.mu.Lock()
		defer pc.b.mu.Unlock()
		n := 0
		for _, s := range pc.b.pool.calls {
			n += len(s)
		}
		return n
	}
	upstream := make(chan struct{}, 1)
	release := make(chan struct{})
	ws := &termWSHotel{serve: echoBytes}
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if isWebSocketUpgrade(r) {
			ws.handle(w, r)
			return true
		}
		if r.Method == "POST" && r.URL.Path == "/v1/sandboxes/"+a+"/exec" && r.Header.Get(nativeExecHandleHeader) == "" {
			select {
			case upstream <- struct{}{}:
			default:
			}
			<-release // a call held at the hotel
		}
		return false
	})
	cmd := map[string]any{"cmd": []string{"echo", "ok"}}
	t.Run("native routes", func(t *testing.T) {
		if got := revCall(pc, "GET", "/v1/sandboxes/a."+a, false, nil); got.status != 200 {
			t.Fatalf("GET: %d %s", got.status, got.body)
		}
		done := make(chan revReply, 1)
		go func() { done <- revCall(pc, "POST", "/v1/sandboxes/a."+a+"/exec", false, cmd) }()
		<-upstream
		if n := registered(); n != 0 {
			t.Fatalf("%d calls registered for a call on a room without a mapping, want none", n)
		}
		close(release)
		if got := <-done; got.status != 200 || got.doc()["stdout"] != "ok" {
			t.Fatalf("exec: %d %s", got.status, got.body)
		}
		bg := revCall(pc, "POST", "/v1/sandboxes/a."+a+"/execs", false, cmd)
		exec, _ := bg.doc()["exec_id"].(string)
		if got := revCall(pc, "GET", "/v1/sandboxes/a."+a+"/execs/"+exec+"?wait=5", false, nil); bg.status != 202 || got.doc()["state"] != "exited" || got.doc()["stdout"] != "ok" {
			t.Fatalf("background exec: %d %s, poll %s", bg.status, bg.body, got.body)
		}
	})
	t.Run("compat routes", func(t *testing.T) {
		id := uuids[a]
		if got := revCall(pc, "GET", "/v1/sandboxes/"+id, true, nil); got.status != 200 || got.doc()["id"] != id {
			t.Fatalf("compat GET: %d %s", got.status, got.body)
		}
		if got := revCall(pc, "POST", "/v1/sandboxes/"+id+"/exec", true, cmd); got.status != 200 || got.doc()["stdout"] != "ok" {
			t.Fatalf("compat exec: %d %s", got.status, got.body)
		}
		bg := revCall(pc, "POST", "/v1/sandboxes/"+id+"/execs", true, cmd)
		exec, _ := bg.doc()["exec_id"].(string)
		if got := revCall(pc, "GET", "/v1/sandboxes/"+id+"/execs/"+exec+"?wait=5", true, nil); bg.status != 202 || got.doc()["state"] != "exited" {
			t.Fatalf("compat background exec: %d %s, poll %s", bg.status, bg.body, got.body)
		}
	})
	t.Run("terminal", func(t *testing.T) {
		conn, rd, resp := termWSDial(t, pc.srv, "/v1/sandboxes/a."+a+"/terminals/t1/ws", nil, "")
		if resp.StatusCode != 101 {
			t.Fatalf("handshake: %d %v", resp.StatusCode, termErrBody(t, resp))
		}
		_, _ = conn.Write([]byte("hi"))
		if got := termReadN(t, rd, 2); got != "hi" || registered() != 0 {
			t.Fatalf("echo %q, %d calls registered; want hi and none", got, registered())
		}
	})
	t.Run("delete", func(t *testing.T) {
		if got := revCall(pc, "DELETE", "/v1/sandboxes/a."+a, false, nil); got.status != 204 {
			t.Fatalf("native delete: %d %s", got.status, got.body)
		}
		want := map[string]any{"id": uuids[b], "state": "deleted", "cleanup_state": "confirmed"}
		if got := revCall(pc, "DELETE", "/v1/sandboxes/"+uuids[b], true, nil); got.status != 200 || !reflect.DeepEqual(got.doc(), want) {
			t.Fatalf("compat delete: %d %s, want 200 %v", got.status, got.body, want)
		}
		if !roomHeld(pc, a) {
			t.Fatal("the deleted room left the room map before the sync, unlike today")
		}
		pc.letGo("a")
		if roomHeld(pc, a) || roomHeld(pc, b) {
			t.Fatal("the sync did not let the deleted rooms go")
		}
	})
	pc.b.mu.Lock()
	revocations := len(pc.b.pool.revocations)
	pc.b.mu.Unlock()
	if fences.Load() != 0 || revocations != 0 || len(d.records("revoked")) != 0 {
		t.Fatalf("%d fence checks, %d revocations, %d revoked records for rooms without a mapping; want none", fences.Load(), revocations, len(d.records("revoked")))
	}
}

// The answer check on every route that writes a hotel answer, native and
// compat: an answer that arrives after revoked_at (the hotel holds it until
// the revoke's first step is done) becomes 409 sandbox_deleting, never the
// hotel's answer. The snapshot also shows the other side: an answer complete
// before the revoke is written.
func TestFenceCoversEveryAnsweringRoute(t *testing.T) {
	execAnswer := `{"exit_code":0,"stdout":"ZmlsZQ==","stderr":""}`
	routes := []struct {
		name, method, tail string
		compat             bool
		body               any
		hotelMethod, hotel string // the hotel call the route makes
	}{
		{"native get", "GET", "", false, nil, "GET", "/v1/sandboxes/sbx-1"},
		{"native exec", "POST", "exec", false, map[string]any{"cmd": []string{"true"}}, "POST", "/v1/sandboxes/sbx-1/exec"},
		{"native heartbeat", "POST", "heartbeat", false, map[string]any{"ttl_seconds": 60}, "POST", "/v1/sandboxes/sbx-1/heartbeat"},
		{"native snapshot", "POST", "snapshot", false, map[string]any{}, "POST", "/v1/sandboxes/sbx-1/snapshot"},
		{"native release-proof", "POST", "release-proof", false, map[string]any{"nonce": "n1"}, "POST", "/room/release-proof"},
		{"compat get", "GET", "", true, nil, "GET", "/v1/sandboxes/sbx-1"},
		{"compat exec", "POST", "exec", true, map[string]any{"cmd": []string{"true"}}, "POST", "/v1/sandboxes/sbx-1/exec"},
		{"compat lifetime", "POST", "lifetime", true, map[string]any{"lifetime_seconds": 60}, "POST", "/v1/sandboxes/sbx-1/heartbeat"},
		{"compat put file", "PUT", "files?path=/tmp/x", true, "hi", "POST", "/v1/sandboxes/sbx-1/exec"},
		{"compat get file", "GET", "files?path=/tmp/x", true, nil, "POST", "/v1/sandboxes/sbx-1/exec"},
		{"compat put tar", "PUT", "tar?path=/tmp/d", true, "hi", "POST", "/v1/sandboxes/sbx-1/exec"},
		{"compat get tar", "GET", "tar?path=/tmp/d", true, nil, "POST", "/v1/sandboxes/sbx-1/exec"},
		{"compat stat", "GET", "stat?path=/tmp/x", true, nil, "POST", "/v1/sandboxes/sbx-1/exec"},
		{"compat passthrough", "GET", "processes", true, nil, "GET", "/v1/sandboxes/sbx-1/processes"},
	}
	for _, rt := range routes {
		t.Run(rt.name, func(t *testing.T) {
			fastRevoke(t)
			reached, release, answerRead := make(chan struct{}, 1), make(chan struct{}), make(chan struct{}, 1)
			setHook(t, &roomAnswerReady, func(bid string) {
				if bid == "a.sbx-1" {
					select {
					case answerRead <- struct{}{}:
					default:
					}
				}
			})
			setHook(t, &revokeAfterCut, func(bid string) {
				if bid != "a.sbx-1" {
					return
				}
				close(release) // the hotel answers after revoked_at, before the cancels
				select {
				case <-answerRead:
				case <-time.After(5 * time.Second):
				}
			})
			pc, mh, _ := newRevokeChain(t, 1, nil)
			run := mapClaimed(pc, "sbx-1", jobA)
			mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != rt.hotelMethod || r.URL.Path != rt.hotel {
					return false
				}
				select {
				case reached <- struct{}{}:
				default:
				}
				_, _ = io.Copy(io.Discard, r.Body)
				select {
				case <-release:
				case <-time.After(10 * time.Second):
				}
				w.Header().Set("Content-Type", "application/json")
				if strings.HasSuffix(r.URL.Path, "/exec") {
					_, _ = w.Write([]byte(execAnswer))
				} else {
					_, _ = w.Write([]byte(`{"id":"sbx-1","state":"running","result":{"snapshot_id":"snap-1"}}`))
				}
				return true
			})
			id := "a.sbx-1"
			if rt.compat {
				id = run
			}
			del := make(chan revReply, 1)
			go func() {
				<-reached
				del <- revCall(pc, "DELETE", "/v1/sandboxes/"+id, rt.compat, nil)
			}()
			path := "/v1/sandboxes/" + id
			if rt.tail != "" {
				path += "/" + rt.tail
			}
			got := revCall(pc, rt.method, path, rt.compat, rt.body)
			if got.status != 409 || got.code() != "sandbox_deleting" {
				t.Fatalf("%s %s: an answer that arrived after revoked_at: %d %s, want 409 sandbox_deleting", rt.method, path, got.status, got.body)
			}
			if d := <-del; d.status != map[bool]int{false: 204, true: 200}[rt.compat] {
				t.Fatalf("delete: %d %s", d.status, d.body)
			}
		})
	}
	t.Run("native snapshot read before", func(t *testing.T) {
		fastRevoke(t)
		var pc *poolChain
		var once sync.Once
		setHook(t, &roomAnswerReady, func(bid string) {
			if bid != "a.sbx-1" {
				return
			}
			once.Do(func() { // the answer is complete; the revoke lands before it is written
				pc.b.mu.Lock()
				rm := pc.b.hotelByID("a").rooms["sbx-1"]
				pc.b.mu.Unlock()
				pc.b.revokeClaimed(rm, nil)
			})
		})
		pc, mh, _ := newRevokeChain(t, 1, nil)
		mapClaimed(pc, "sbx-1", jobA)
		mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != "POST" || r.URL.Path != "/v1/sandboxes/sbx-1/snapshot" {
				return false
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"result":{"snapshot_id":"snap-1"}}`))
			return true
		})
		got := revCall(pc, "POST", "/v1/sandboxes/a.sbx-1/snapshot", false, map[string]any{})
		if got.status != 200 || revokedAtOf(pc, "a.sbx-1").IsZero() {
			t.Fatalf("a snapshot answer complete before the revoke: %d %s (revoked %v), want it written", got.status, got.body, !revokedAtOf(pc, "a.sbx-1").IsZero())
		}
	})
}

// snapshotDeletes is the snapshot deletes hotel a's fake recorded, as
// "<path> <guest header>".
func snapshotDeletes(pc *poolChain) []string {
	f := pc.hotels["a"]
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if c.method == "DELETE" && strings.HasPrefix(c.path, "/v1/snapshots/") {
			out = append(out, c.path+" "+c.header.Get(guestHeader))
		}
	}
	return out
}

// The hotel finishes a snapshot after revoked_at: the client gets 409
// sandbox_deleting and never learns its id, so the broker deletes it at the
// hotel as the guest, retried past a 503 as the cleanup retries.
func TestFencedSnapshotIsDeletedAtTheHotel(t *testing.T) {
	fastRevoke(t)
	reached, release, answerRead := make(chan struct{}, 1), make(chan struct{}), make(chan struct{}, 1)
	setHook(t, &roomAnswerReady, func(bid string) {
		if bid == "a.sbx-1" {
			select {
			case answerRead <- struct{}{}:
			default:
			}
		}
	})
	setHook(t, &revokeAfterCut, func(bid string) {
		if bid != "a.sbx-1" {
			return
		}
		close(release) // the hotel answers after revoked_at, before the cancels
		select {
		case <-answerRead:
		case <-time.After(5 * time.Second):
		}
	})
	pc, mh, _ := newRevokeChain(t, 1, nil)
	mapClaimed(pc, "sbx-1", jobA)
	var deletes atomic.Int32
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/sandboxes/sbx-1/snapshot":
			_, _ = io.Copy(io.Discard, r.Body)
			reached <- struct{}{}
			select {
			case <-release:
			case <-time.After(10 * time.Second):
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"operation_id":"op-1","status":"succeeded","result":{"snapshot_id":"snap-1"}}`))
			return true
		case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/v1/snapshots/"):
			mh.record(r)
			w.Header().Set("Content-Type", "application/json")
			if deletes.Add(1) == 1 {
				w.WriteHeader(503)
				_, _ = w.Write([]byte(`{"error":{"code":"busy"}}`))
				return true
			}
			_, _ = w.Write([]byte(`{"deleted":true}`))
			return true
		}
		return false
	})
	del := make(chan revReply, 1)
	go func() {
		<-reached
		del <- revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil)
	}()
	got := revCall(pc, "POST", "/v1/sandboxes/a.sbx-1/snapshot", false, map[string]any{})
	if got.status != 409 || got.code() != "sandbox_deleting" {
		t.Fatalf("a snapshot that finished after revoked_at: %d %s, want 409 sandbox_deleting", got.status, got.body)
	}
	if d := <-del; d.status != 204 {
		t.Fatalf("delete: %d %s", d.status, d.body)
	}
	waitFor(t, "the withheld snapshot deleted after a 503", func() bool { return deletes.Load() >= 2 })
	want := "/v1/snapshots/snap-1 g1"
	for _, d := range snapshotDeletes(pc) {
		if d != want {
			t.Fatalf("snapshot deletes %q, want each %q", snapshotDeletes(pc), want)
		}
	}
	time.Sleep(300 * time.Millisecond) // the 200 ends the retries
	if n := deletes.Load(); n != 2 {
		t.Fatalf("%d snapshot deletes, want 2 (a 503, then the 200 that ends them)", n)
	}
}

// The hotel's snapshot answer arrives only after the revoke cancelled the
// room's calls (the hotel sees the room's delete first), as the hotel
// finishes a capture whatever the broker does: the call is not cancelled, so
// the answer is read, withheld (409) and the snapshot deleted at the hotel.
func TestSnapshotInFlightAcrossTheCancelsIsDeleted(t *testing.T) {
	fastRevoke(t)
	pc, mh, _ := newRevokeChain(t, 1, nil)
	mapClaimed(pc, "sbx-1", jobA)
	reached, cancelsDone := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		switch {
		case r.Method == "DELETE" && r.URL.Path == "/v1/sandboxes/sbx-1":
			once.Do(func() { close(cancelsDone) }) // finishRevoke sends it after the cancels
			return false
		case r.Method == "POST" && r.URL.Path == "/v1/sandboxes/sbx-1/snapshot":
			_, _ = io.Copy(io.Discard, r.Body)
			reached <- struct{}{}
			select { // the capture runs on, broker gone or not
			case <-cancelsDone:
			case <-time.After(10 * time.Second):
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"operation_id":"op-1","status":"succeeded","result":{"snapshot_id":"snap-1"}}`))
			return true
		case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/v1/snapshots/"):
			mh.record(r)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"deleted":true}`))
			return true
		}
		return false
	})
	del := make(chan revReply, 1)
	go func() {
		<-reached
		del <- revCall(pc, "DELETE", "/v1/sandboxes/a.sbx-1", false, nil)
	}()
	got := revCall(pc, "POST", "/v1/sandboxes/a.sbx-1/snapshot", false, map[string]any{})
	if got.status != 409 || got.code() != "sandbox_deleting" {
		t.Fatalf("a snapshot answered after the revoke's cancels: %d %s, want 409 sandbox_deleting", got.status, got.body)
	}
	if d := <-del; d.status != 204 {
		t.Fatalf("delete: %d %s", d.status, d.body)
	}
	want := []string{"/v1/snapshots/snap-1 g1"}
	waitFor(t, "the snapshot answered after the cancels deleted at the hotel", func() bool { return len(snapshotDeletes(pc)) > 0 })
	if d := snapshotDeletes(pc); !reflect.DeepEqual(d, want) {
		t.Fatalf("snapshot deletes %q, want %q", d, want)
	}
}

// A snapshot answered before revoked_at is the client's: written with its
// id, and never deleted, also after the room's cleanup is done.
func TestUnfencedSnapshotIsKept(t *testing.T) {
	fastRevoke(t)
	var pc *poolChain
	var once sync.Once
	setHook(t, &roomAnswerReady, func(bid string) {
		if bid != "a.sbx-1" {
			return
		}
		once.Do(func() { // the answer is complete; the revoke lands before it is written
			pc.b.mu.Lock()
			rm := pc.b.hotelByID("a").rooms["sbx-1"]
			pc.b.mu.Unlock()
			pc.b.revokeClaimed(rm, nil)
		})
	})
	pc, mh, _ := newRevokeChain(t, 1, nil)
	mapClaimed(pc, "sbx-1", jobA)
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != "POST" || r.URL.Path != "/v1/sandboxes/sbx-1/snapshot" {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(202)
		_, _ = w.Write([]byte(`{"operation_id":"op-1","status":"succeeded","result":{"snapshot_id":"snap-1"}}`))
		return true
	})
	got := revCall(pc, "POST", "/v1/sandboxes/a.sbx-1/snapshot", false, map[string]any{})
	res, _ := got.doc()["result"].(map[string]any)
	if got.status != 202 || res["snapshot_id"] != "a.snap-1" || revokedAtOf(pc, "a.sbx-1").IsZero() {
		t.Fatalf("a snapshot answered before revoked_at: %d %s (revoked %v), want it written with a.snap-1", got.status, got.body, !revokedAtOf(pc, "a.sbx-1").IsZero())
	}
	waitRemoved(t, pc, "sbx-1")
	time.Sleep(300 * time.Millisecond)
	if d := snapshotDeletes(pc); len(d) != 0 {
		t.Fatalf("snapshot deletes %q of a snapshot the client got, want none", d)
	}
}
