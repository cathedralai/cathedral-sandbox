package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A restart must not hold the listener down for long: the stop path is
// srv.Shutdown (waits for in-flight requests) then drainNativeExecs.

// A running exec the hotel front holds (it answers the re-attach read) does not
// hold the stop: the drain returns at once, with the default bound, and the
// exec is saved running with its handle.
func TestStopDrainDoesNotWaitForReattachableExec(t *testing.T) {
	tc, ff := frontChain(t, t.TempDir())
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	eid := startBGToken(t, tc, ff, bid, "job", tokenN(0), 600)
	tc.b.stopNativeResume()
	start := time.Now()
	tc.b.drainNativeExecs(nativeExecDrain) // the default bound: 60 s
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("drain waited %v on an exec the front holds", d)
	}
	assertSavedRunning(t, tc.b.cfg.StateDir, eid)
}

// A running exec the front does not confirm (a front without the result route)
// holds the stop until it ends: only this process can deliver its answer.
func TestStopDrainWaitsForNonReattachableExecUntilItEnds(t *testing.T) {
	dir := t.TempDir()
	tc, release := execChain(t, dir) // this hotel has no exec/result route
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	eid := startBG(t, tc, "key1", bid, "job")
	tc.b.stopNativeResume()
	go func() { time.Sleep(600 * time.Millisecond); release() }()
	start := time.Now()
	tc.b.drainNativeExecs(30 * time.Second)
	if d := time.Since(start); d < 500*time.Millisecond || d > 5*time.Second {
		t.Fatalf("drain took %v; want it to end with the exec (about 600ms)", d)
	}
	tc.restart(t)
	if _, _, doc := tc.rawCall(t, "key1", "GET", "/v1/sandboxes/"+bid+"/execs/"+eid, nil); doc["state"] != "exited" || doc["stdout"] != "out-job" {
		t.Fatalf("after the drain and a restart: %v", doc)
	}
}

// ...and is bounded by the drain limit when it never ends.
func TestStopDrainOfNonReattachableExecEndsAtTheBound(t *testing.T) {
	dir := t.TempDir()
	tc, _ := execChain(t, dir)
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	eid := startBG(t, tc, "key1", bid, "job")
	tc.b.stopNativeResume()
	start := time.Now()
	tc.b.drainNativeExecs(700 * time.Millisecond)
	if d := time.Since(start); d < 600*time.Millisecond || d > 4*time.Second {
		t.Fatalf("drain took %v with a 700ms bound", d)
	}
	assertSavedRunning(t, tc.b.cfg.StateDir, eid)
}

// A front that answers 404 exec_unknown (it could not track this exec) is not a
// confirmation either.
func TestStopDrainWaitsWhenFrontForgotTheExec(t *testing.T) {
	fastResume(t)
	tc, ff := frontChain(t, t.TempDir())
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	startBGToken(t, tc, ff, bid, "job", tokenN(0), 600)
	ff.mu.Lock()
	ff.forget = true
	ff.mu.Unlock()
	tc.b.stopNativeResume()
	start := time.Now()
	tc.b.drainNativeExecs(700 * time.Millisecond)
	if d := time.Since(start); d < 600*time.Millisecond {
		t.Fatalf("drain returned after %v on an exec the front says it does not hold", d)
	}
}

func assertSavedRunning(t *testing.T, stateDir, eid string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, nativeExecFile))
	if err != nil {
		t.Fatal(err)
	}
	var saved []map[string]any
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	for _, e := range saved {
		if e["id"] == eid {
			if e["state"] != "running" || e["hotel_handle"] == nil || e["hotel_handle"] == "" {
				t.Fatalf("saved exec: %v (want running with a hotel_handle)", e)
			}
			return
		}
	}
	t.Fatalf("exec %s not in %s", eid, nativeExecFile)
}

// A long poll (?wait=) must end when the broker starts to stop, with the exec
// still reported running, so Shutdown is not held for the poll's whole wait.
func TestStopEndsLongPollAtOnce(t *testing.T) {
	dir := t.TempDir()
	tc, _ := execChain(t, dir)
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	eid := startBG(t, tc, "key1", bid, "job")
	type res struct {
		status int
		doc    map[string]any
		took   time.Duration
	}
	out := make(chan res, 1)
	go func() {
		start := time.Now()
		status, _, doc := tc.rawCall(t, "key1", "GET", "/v1/sandboxes/"+bid+"/execs/"+eid+"?wait=25", nil)
		out <- res{status, doc, time.Since(start)}
	}()
	time.Sleep(300 * time.Millisecond) // the poll is parked
	tc.b.stopNativeResume()
	select {
	case r := <-out:
		if r.status != 200 || r.doc["state"] != "running" {
			t.Fatalf("poll at stop: %d %v (want 200 running, not an empty or finished state)", r.status, r.doc)
		}
		if r.took > 5*time.Second {
			t.Fatalf("poll held %v after stop", r.took)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("long poll still parked 8 s after stop")
	}
}

// The whole stop, in order: stop signal, drain with the default-sized bound
// (scaled down), process gone. An exec still running keeps running in the
// hotel and the next broker delivers its full output and exit code. Also the
// finished-but-not-yet-collected case: the hotel front holds the answer.
func TestStopThenRestartDeliversRunningExecFullResult(t *testing.T) {
	fastResume(t)
	for _, finishBeforeRestart := range []bool{false, true} {
		name := "still running at exit"
		if finishBeforeRestart {
			name = "finished in the hotel before the new broker reads it"
		}
		t.Run(name, func(t *testing.T) {
			tc, ff := frontChain(t, t.TempDir())
			bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
			eid := startBGToken(t, tc, ff, bid, "job", tokenN(0), 600)
			path := "/v1/sandboxes/" + bid + "/execs/" + eid
			tc.b.stopNativeResume()
			start := time.Now()
			tc.b.drainNativeExecs(nativeExecDrain) // the front holds the running exec: no wait
			if d := time.Since(start); d > 3*time.Second {
				t.Fatalf("drain took %v", d)
			}
			if finishBeforeRestart {
				ff.release()
			}
			crashRestart(t, tc) // the old process is gone; the new one reads the file the drain wrote
			ff.release()
			status, hdr, doc := tc.rawCall(t, "key1", "GET", path+"?wait=10", nil)
			if status != 200 || doc["state"] != "exited" || doc["exit_code"] != float64(3) || doc["stdout"] != "out-job" || doc["stderr"] != "err-job" {
				t.Fatalf("after stop and restart: %d %v", status, doc)
			}
			if hdr.Get("X-Room-Receipt") != "signed-job" {
				t.Errorf("receipt %q", hdr.Get("X-Room-Receipt"))
			}
			if n := ff.execs.Load(); n != 1 {
				t.Errorf("hotel execs: %d, want 1", n)
			}
		})
	}
}

// The live event stream ends at stop, so Shutdown does not wait out its grace
// on an open page. The page's EventSource reconnects to the next broker.
func TestStopEndsLiveEventStream(t *testing.T) {
	tc := newChain(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.PostForm(tc.srv.URL+"/g1/live/sign-in", url.Values{"token": {"view1"}})
	if err != nil || len(resp.Cookies()) != 1 {
		t.Fatalf("sign-in: %v", err)
	}
	resp.Body.Close()
	req, _ := http.NewRequest("GET", tc.srv.URL+"/g1/live/events", nil)
	req.AddCookie(resp.Cookies()[0])
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rd := bufio.NewReader(resp.Body)
	if _, err := rd.ReadString('\n'); err != nil { // the first snapshot arrived: the stream is open
		t.Fatal(err)
	}
	tc.b.stopNativeResume()
	ended := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, rd); close(ended) }()
	select {
	case <-ended:
	case <-time.After(4 * time.Second):
		t.Fatal("event stream still open 4 s after stop")
	}
}

// The older in-memory exec poll ends at stop too, with the exec still running.
func TestStopEndsCompatExecPoll(t *testing.T) {
	tc, id, _ := compatExecChain(t, t.TempDir())
	held, err := tc.b.answers.reserve(context.Background(), "g1", answerPoolGuestBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer held()
	status, doc := compatStart(t, tc, id, "big", "100")
	if status != 202 {
		t.Fatalf("start: %d %v", status, doc)
	}
	eid := doc["exec_id"].(string)
	out := make(chan map[string]any, 1)
	go func() { out <- compatPoll(t, tc, "key1", id, eid+"?wait=25") }()
	time.Sleep(300 * time.Millisecond)
	tc.b.stopNativeResume()
	select {
	case d := <-out:
		if d["state"] != "running" {
			t.Fatalf("poll at stop: %v; want running", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("compat poll still parked 5 s after stop")
	}
}
