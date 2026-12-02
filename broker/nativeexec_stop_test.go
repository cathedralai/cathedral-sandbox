package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A restart must not hold the listener down for long: the stop path is
// srv.Shutdown (waits for in-flight requests) then drainNativeExecs.

func TestStopDefaultDrainIsShort(t *testing.T) {
	if nativeExecDrain > 5*time.Second {
		t.Fatalf("nativeExecDrain = %v; every restart keeps the listener down this long", nativeExecDrain)
	}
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

// A drain that times out with an exec still running saves it as running with
// its hotel handle, which is what the next broker re-attaches.
func TestStopDrainTimeoutKeepsRunningExecOnDisk(t *testing.T) {
	dir := t.TempDir()
	tc, _ := execChain(t, dir)
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	eid := startBG(t, tc, "key1", bid, "job")
	tc.b.stopNativeResume()
	start := time.Now()
	tc.b.drainNativeExecs(300 * time.Millisecond)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("drain took %v with a 300ms bound", d)
	}
	raw, err := os.ReadFile(filepath.Join(dir, nativeExecFile))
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
